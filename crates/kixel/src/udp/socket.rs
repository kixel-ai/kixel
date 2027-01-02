//! One receive slab per executor thread, borrowed only for the syscall and
//! synchronous dispatch. No packet or task can pin the slab across an await.
use std::{cell::RefCell, io, net::SocketAddr};

use bytes::Bytes;
use tokio::net::UdpSocket;

use super::fits_packet;

// A Linux UDP aggregate fits in the 16-bit IP length space. Receive even
// the IPv6 payloads above our portable limit in full so we can reject them.
const SLOT: usize = 1 << 16;
// 16 slots occupy 1 MiB of the 3 MiB private L2 on the Neoverse V3.
// This sizes one syscall, never the number of queued packets or clients.
#[cfg(target_os = "linux")]
pub(super) const WIDTH: usize = 16;
#[cfg(not(target_os = "linux"))]
pub(super) const WIDTH: usize = 1;

thread_local! {
    static SLAB: RefCell<Vec<u8>> = RefCell::new(vec![0; SLOT * WIDTH]);
}

pub(super) struct Socket {
    pub(super) io: UdpSocket,
    #[cfg(target_os = "linux")]
    gso: bool,
}

impl Socket {
    pub(super) fn new(io: UdpSocket) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let gso = linux::setup(&io)?;
        Ok(Self {
            io,
            #[cfg(target_os = "linux")]
            gso,
        })
    }

    pub(super) async fn receive(
        &self,
        mut dispatch: impl FnMut(SocketAddr, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut deliver = |addr, packet: &[u8]| {
            if !fits_packet(packet.len()) {
                tracing::warn!(size = packet.len(), "dropping oversized local UDP datagram");
                return Ok(());
            }
            dispatch(addr, packet)
        };
        loop {
            // ICMP often reports EPOLLERR alone on a connected UDP socket.
            // Clear only the event we acted on if the syscall would block.
            use tokio::io::Interest;
            let ready =
                tokio::task::coop::cooperative(self.io.ready(Interest::READABLE | Interest::ERROR))
                    .await?;
            #[cfg(target_os = "linux")]
            let result = {
                let interest = if ready.is_error() {
                    Interest::ERROR
                } else {
                    Interest::READABLE
                };
                self.io.try_io(interest, || {
                    SLAB.with_borrow_mut(|slab| linux::receive(&self.io, slab, &mut deliver))
                })
            };
            #[cfg(not(target_os = "linux"))]
            let result = if ready.is_error() {
                self.io.try_io(Interest::ERROR, || {
                    Err(self
                        .io
                        .take_error()?
                        .unwrap_or_else(|| io::ErrorKind::WouldBlock.into()))
                })
            } else {
                SLAB.with_borrow_mut(|slab| {
                    let (size, addr) = self.io.try_recv_from(slab)?;
                    deliver(addr, &slab[..size])
                })
            };
            match result {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }

    /// Return the sent prefix. A short sendmmsg leaves the next error or
    /// readiness transition for the caller, with the unsent suffix intact.
    pub(super) async fn send(
        &self,
        packets: &[Bytes],
        addr: Option<SocketAddr>,
    ) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if packets.len() > 1 {
            return self
                .io
                .async_io(tokio::io::Interest::WRITABLE, || {
                    linux::send(&self.io, self.gso, packets, addr)
                })
                .await;
        }
        match addr {
            Some(addr) => self.io.send_to(&packets[0], addr).await?,
            None => self.io.send(&packets[0]).await?,
        };
        Ok(1)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use arrayvec::ArrayVec;
    use nix::sys::socket::{
        ControlMessage, ControlMessageOwned, MsgFlags, MultiHeaders, SockaddrStorage, getsockopt,
        recvmmsg, sendmsg, setsockopt, sockopt,
    };
    use rustix::net::{MMsgHdr, SendAncillaryBuffer, SendFlags, SocketAddrAny, sendmmsg};
    use std::{
        io::{IoSlice, IoSliceMut},
        os::fd::AsRawFd,
    };

    pub(super) fn setup(socket: &UdpSocket) -> io::Result<bool> {
        use nix::errno::Errno;
        match setsockopt(socket, sockopt::UdpGroSegment, &true) {
            Ok(()) | Err(Errno::ENOPROTOOPT) => (),
            Err(e) => return Err(e.into()),
        }
        match getsockopt(socket, sockopt::UdpGsoSegment) {
            Ok(_) => Ok(true),
            Err(Errno::ENOPROTOOPT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub(super) fn receive(
        socket: &UdpSocket,
        slab: &mut [u8],
        deliver: &mut impl FnMut(SocketAddr, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut slots = slab.chunks_exact_mut(SLOT);
        let mut buffers: [_; WIDTH] =
            std::array::from_fn(|_| [IoSliceMut::new(slots.next().unwrap())]);
        // The kernel overwrites msg_controllen and msg_namelen. Fresh
        // headers prevent a plain datagram from disabling GRO metadata on
        // the next call, or IPv4 from truncating a later IPv6 address.
        let mut headers =
            MultiHeaders::<SockaddrStorage>::preallocate(WIDTH, Some(nix::cmsg_space!(i32)));
        let received = recvmmsg(
            socket.as_raw_fd(),
            &mut headers,
            &mut buffers,
            MsgFlags::MSG_DONTWAIT,
            None,
        )?;
        for msg in received {
            if msg
                .flags
                .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
            {
                return Err(io::Error::other("truncated UDP batch"));
            }
            let src = msg.address.expect("recvmmsg requests source addresses");
            let addr = src
                .as_sockaddr_in()
                .copied()
                .map(SocketAddr::from)
                .or_else(|| src.as_sockaddr_in6().copied().map(SocketAddr::from))
                .ok_or_else(|| io::Error::other("missing UDP source"))?;
            let packet = msg.iovs().next().unwrap_or_default();
            let stride = msg.cmsgs()?.find_map(|cmsg| match cmsg {
                ControlMessageOwned::UdpGroSegments(n) => Some(n as usize),
                _ => None,
            });
            if let Some(stride) = stride.filter(|n| *n != 0) {
                for segment in packet.chunks(stride) {
                    deliver(addr, segment)?;
                }
            } else {
                deliver(addr, packet)?;
            }
        }
        Ok(())
    }

    pub(super) fn send(
        socket: &UdpSocket,
        gso: bool,
        packets: &[Bytes],
        addr: Option<SocketAddr>,
    ) -> io::Result<usize> {
        let slices: ArrayVec<_, WIDTH> =
            packets.iter().map(|packet| IoSlice::new(packet)).collect();
        let size = packets[0].len();
        // UDP_SEGMENT needs a nonzero stride and a single IP-sized
        // aggregate. Scatter/gather avoids concatenating packet bodies.
        if gso
            && size != 0
            && fits_packet(size * packets.len())
            && packets.iter().all(|p| p.len() == size)
        {
            let destination = addr.map(SockaddrStorage::from);
            sendmsg(
                socket.as_raw_fd(),
                &slices,
                &[ControlMessage::UdpGsoSegments(&(size as u16))],
                MsgFlags::MSG_DONTWAIT,
                destination.as_ref(),
            )?;
            return Ok(packets.len());
        }
        let destination = addr.map(SocketAddrAny::from);
        let mut controls: [SendAncillaryBuffer; WIDTH] =
            std::array::from_fn(|_| SendAncillaryBuffer::default());
        let mut msgs: ArrayVec<_, WIDTH> = slices
            .iter()
            .zip(&mut controls)
            .map(|(buf, control)| {
                let iov = std::slice::from_ref(buf);
                match &destination {
                    Some(addr) => MMsgHdr::new_with_addr(addr, iov, control),
                    None => MMsgHdr::new(iov, control),
                }
            })
            .collect();
        Ok(sendmmsg(socket, &mut msgs, SendFlags::DONTWAIT)?)
    }
}
