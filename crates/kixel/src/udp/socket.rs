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
    state: kuic_sock::udp::UdpSocketState,
    #[cfg(target_os = "linux")]
    connected_loopback: bool,
}

impl Socket {
    pub(super) fn new(io: UdpSocket) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let state = linux::setup(&io)?;
        Ok(Self {
            #[cfg(target_os = "linux")]
            connected_loopback: io.peer_addr().is_ok_and(|addr| addr.ip().is_loopback()),
            io,
            #[cfg(target_os = "linux")]
            state,
        })
    }

    pub(super) async fn receive(
        &self,
        mut dispatch: impl FnMut(SocketAddr, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        loop {
            let mut delivered = false;
            let mut deliver = |addr, packet: &[u8]| {
                if !fits_packet(packet.len()) {
                    tracing::warn!(size = packet.len(), "dropping oversized local UDP datagram");
                    return Ok(());
                }
                delivered = true;
                dispatch(addr, packet)
            };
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
                    SLAB.with_borrow_mut(|slab| {
                        linux::receive(&self.state, &self.io, slab, &mut deliver)
                    })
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
                Ok(()) if !delivered => continue,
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
                    linux::send(
                        &self.io,
                        // UDP_SEGMENT cannot fragment a segment above path MTU.
                        // Use sendmmsg on routed paths with unknown/changing MTU.
                        self.state.max_gso_segments() >= packets.len()
                            && addr.map_or(self.connected_loopback, |a| a.ip().is_loopback()),
                        packets,
                        addr,
                    )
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
pub(super) mod linux {
    use super::*;
    use arrayvec::ArrayVec;
    use nix::sys::socket::{
        ControlMessage, MsgFlags, SockaddrStorage, sendmsg, setsockopt, sockopt,
    };
    use rustix::net::{MMsgHdr, SendAncillaryBuffer, SendFlags, SocketAddrAny, sendmmsg};
    use std::{
        io::{IoSlice, IoSliceMut},
        os::fd::AsRawFd,
    };

    use kuic_sock::udp::{RecvMeta, UdpSocketState};

    pub(super) fn setup(socket: &UdpSocket) -> io::Result<UdpSocketState> {
        use rustix::net::sockopt as ip;
        // kuic-sock uses probe/DF for QUIC. A transparent UDP socket must
        // keep the kernel's original fragmentation and path MTU policy.
        let v4 = ip::ip_mtu_discover(socket)?;
        let v6 = socket
            .local_addr()?
            .is_ipv6()
            .then(|| ip::ipv6_mtu_discover(socket))
            .transpose()?;
        let state = UdpSocketState::new(socket.into())?;
        ip::set_ip_mtu_discover(socket, v4)?;
        if let Some(v6) = v6 {
            ip::set_ipv6_mtu_discover(socket, v6)?;
            setsockopt(socket, sockopt::Ipv6DontFrag, &false)?;
        }
        Ok(state)
    }

    pub(super) fn receive(
        state: &UdpSocketState,
        socket: &UdpSocket,
        slab: &mut [u8],
        deliver: &mut impl FnMut(SocketAddr, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut slots = slab.as_chunks_mut::<SLOT>().0.iter_mut();
        let mut buffers: [_; WIDTH] =
            std::array::from_fn(|_| IoSliceMut::new(slots.next().unwrap()));
        let mut meta = [RecvMeta::default(); WIDTH];
        let count = state.recv(socket.into(), &mut buffers, &mut meta)?;
        for (buf, info) in buffers.iter().zip(&meta[..count]) {
            deliver_message(info, buf, deliver)?;
        }
        Ok(())
    }

    pub(in crate::udp) fn deliver_message(
        info: &RecvMeta,
        buf: &[u8],
        deliver: &mut impl FnMut(SocketAddr, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        // kuic-sock reports source port zero as a discarded message with
        // len zero. A real zero-byte packet from a replyable port is valid.
        if info.addr.port() == 0 {
            return Ok(());
        }
        let packet = &buf[..info.len];
        if info.stride < info.len && info.stride != 0 {
            for segment in packet.chunks(info.stride) {
                deliver(info.addr, segment)?;
            }
        } else {
            deliver(info.addr, packet)?;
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
