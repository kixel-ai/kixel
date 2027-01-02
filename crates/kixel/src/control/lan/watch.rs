//! Event-driven OS address, link, and route change notifications, plus Linux
//! netlink bridge classification and wall-clock deadline waits.
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::pin::Pin;
use std::task::{Context, Poll};
#[cfg(not(target_os = "linux"))]
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use anyhow::Context as _;
use anyhow::Result;
use kio::clock::Wall;

use super::Watcher;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::control::api;

// Linux UAPI netlink constants (<linux/netlink.h>, <linux/rtnetlink.h>, <linux/if_link.h>).
#[cfg(any(target_os = "linux", test))]
pub(crate) const NLMSG_NOOP: u16 = 1;
#[cfg(any(target_os = "linux", test))]
pub(crate) const NLMSG_ERROR: u16 = 2;
#[cfg(any(target_os = "linux", test))]
pub(crate) const NLMSG_DONE: u16 = 3;
#[cfg(any(target_os = "linux", test))]
pub(crate) const NLMSG_OVERRUN: u16 = 4;

#[cfg(any(target_os = "linux", test))]
pub(crate) const RTM_NEWLINK: u16 = 16;
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTM_DELLINK: u16 = 17;
#[cfg(target_os = "linux")]
pub(crate) const RTM_GETLINK: u16 = 18;
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTM_NEWADDR: u16 = 20;
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTM_DELADDR: u16 = 21;
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTM_NEWROUTE: u16 = 24;
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTM_DELROUTE: u16 = 25;
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTM_NEWRULE: u16 = 32;
#[cfg(any(target_os = "linux", test))]
pub(crate) const RTM_DELRULE: u16 = 33;

#[cfg(target_os = "linux")]
const NLM_F_REQUEST: u16 = 0x0001;
#[cfg(target_os = "linux")]
const NLM_F_DUMP: u16 = 0x0300;

#[cfg(any(target_os = "linux", test))]
pub(crate) const IFLA_IFNAME: u16 = 3;
#[cfg(any(target_os = "linux", test))]
pub(crate) const IFLA_LINKINFO: u16 = 18;
#[cfg(any(target_os = "linux", test))]
pub(crate) const IFLA_INFO_KIND: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const NLA_TYPE_MASK: u16 = 0x3fff;

// macOS/Darwin <net/route.h> wire constants.
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_ROUTE_VERSION: u8 = 5;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_ADD: u8 = 0x01;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_DELETE: u8 = 0x02;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_CHANGE: u8 = 0x03;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_REDIRECT: u8 = 0x06;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_OLDADD: u8 = 0x09;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_OLDDEL: u8 = 0x0a;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_NEWADDR: u8 = 0x0c;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_DELADDR: u8 = 0x0d;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_IFINFO: u8 = 0x0e;
#[cfg(any(target_os = "macos", test))]
pub(crate) const PF_RTM_IFINFO2: u8 = 0x12;

#[cfg(any(target_os = "linux", target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecvOutcome {
    Bytes(usize),
    WouldBlock,
    Interrupted,
    Overflow,
    Error,
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DrainResult {
    pub wake: bool,
    #[cfg(test)]
    pub clear_ready: bool,
    pub overflow: bool,
    pub need_reopen: bool,
}

/// Coalesce a burst of routing/netlink packets in one non-blocking drain pass.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub(crate) fn drain_events<F, P>(mut recv: F, is_relevant: P) -> DrainResult
where
    F: FnMut(&mut [u8]) -> RecvOutcome,
    P: Fn(&[u8]) -> bool,
{
    const MAX_DRAIN: usize = 256;
    let mut buf = [0u8; 16 * 1024];
    let mut wake = false;
    #[cfg(test)]
    let mut clear_ready = false;
    let mut overflow = false;
    let mut need_reopen = false;
    let mut drained = 0usize;

    loop {
        match recv(&mut buf) {
            RecvOutcome::Bytes(0) => {
                need_reopen = true;
                wake = true;
                break;
            }
            RecvOutcome::Bytes(n) => {
                drained += 1;
                if is_relevant(&buf[..n]) {
                    wake = true;
                }
                if drained >= MAX_DRAIN {
                    wake = true;
                    break;
                }
            }
            RecvOutcome::WouldBlock => {
                #[cfg(test)]
                {
                    clear_ready = true;
                }
                break;
            }
            RecvOutcome::Interrupted => continue,
            RecvOutcome::Overflow => {
                overflow = true;
                wake = true;
                drained += 1;
                if drained >= MAX_DRAIN {
                    break;
                }
            }
            RecvOutcome::Error => {
                need_reopen = true;
                wake = true;
                break;
            }
        }
    }

    DrainResult {
        wake,
        #[cfg(test)]
        clear_ready,
        overflow,
        need_reopen,
    }
}

/// Return true if a Linux `NETLINK_ROUTE` datagram carries a link, address,
/// route, or overrun notification (or is truncated/malformed, failing open to
/// trigger a full re-detect).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn netlink_payload_is_relevant(mut buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    while !buf.is_empty() {
        if buf.len() < 16 {
            return true;
        }
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        if len < 16 || len > buf.len() {
            return true;
        }
        match msg_type {
            RTM_NEWLINK | RTM_DELLINK | RTM_NEWADDR | RTM_DELADDR | RTM_NEWROUTE | RTM_DELROUTE
            | RTM_NEWRULE | RTM_DELRULE | NLMSG_OVERRUN => return true,
            NLMSG_NOOP | NLMSG_DONE | NLMSG_ERROR => {}
            _ => {}
        }
        let step = (len + 3) & !3;
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    false
}

/// Return true if a macOS `PF_ROUTE` datagram carries an address, interface,
/// or route notification (or is truncated/unrecognized, failing open to trigger
/// a full re-detect).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn pf_route_payload_is_relevant(mut buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    while !buf.is_empty() {
        if buf.len() < 4 {
            return true;
        }
        let len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
        let version = buf[2];
        let msg_type = buf[3];
        if len < 4 || len > buf.len() {
            return true;
        }
        if version != PF_ROUTE_VERSION {
            return true;
        }
        if matches!(
            msg_type,
            PF_RTM_ADD
                | PF_RTM_DELETE
                | PF_RTM_CHANGE
                | PF_RTM_REDIRECT
                | PF_RTM_OLDADD
                | PF_RTM_OLDDEL
                | PF_RTM_NEWADDR
                | PF_RTM_DELADDR
                | PF_RTM_IFINFO
                | PF_RTM_IFINFO2
        ) {
            return true;
        }
        buf = &buf[len..];
    }
    false
}

#[cfg(any(target_os = "linux", test))]
#[derive(Default, Debug)]
pub(crate) struct NetlinkLinks {
    pub by_index: std::collections::HashMap<u32, bool>,
    pub by_name: std::collections::HashMap<String, bool>,
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_netlink_links(mut buf: &[u8], out: &mut NetlinkLinks) -> Result<bool> {
    while !buf.is_empty() {
        anyhow::ensure!(buf.len() >= 16, "truncated netlink message header");
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let msg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        anyhow::ensure!(len >= 16 && len <= buf.len(), "invalid netlink length");
        let payload = &buf[16..len];
        match msg_type {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                if payload.len() >= 4 {
                    let code = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    anyhow::ensure!(code == 0, "netlink RTM_GETLINK error: {code}");
                    return Ok(true);
                }
            }
            RTM_NEWLINK if payload.len() >= 16 => {
                let index = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
                let mut name = None;
                let mut is_bridge = false;
                let mut attrs = &payload[16..];
                while attrs.len() >= 4 {
                    let attr_len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
                    let attr_type = u16::from_ne_bytes([attrs[2], attrs[3]]) & NLA_TYPE_MASK;
                    if attr_len < 4 || attr_len > attrs.len() {
                        break;
                    }
                    let val = &attrs[4..attr_len];
                    if attr_type == IFLA_IFNAME {
                        let trimmed = val.split(|b| *b == 0).next().unwrap_or(val);
                        if let Ok(parsed) = std::str::from_utf8(trimmed) {
                            name = Some(parsed.to_owned());
                        }
                    } else if attr_type == IFLA_LINKINFO {
                        is_bridge = parse_linkinfo_is_bridge(val);
                    }
                    let step = (attr_len + 3) & !3;
                    if step >= attrs.len() {
                        break;
                    }
                    attrs = &attrs[step..];
                }
                out.by_index.insert(index, is_bridge);
                if let Some(name) = name {
                    out.by_name.insert(name, is_bridge);
                }
            }
            _ => {}
        }
        let step = (len + 3) & !3;
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    Ok(false)
}

#[cfg(any(target_os = "linux", test))]
fn parse_linkinfo_is_bridge(mut attrs: &[u8]) -> bool {
    while attrs.len() >= 4 {
        let attr_len = usize::from(u16::from_ne_bytes([attrs[0], attrs[1]]));
        let attr_type = u16::from_ne_bytes([attrs[2], attrs[3]]) & NLA_TYPE_MASK;
        if attr_len < 4 || attr_len > attrs.len() {
            break;
        }
        let val = &attrs[4..attr_len];
        if attr_type == IFLA_INFO_KIND {
            let kind = val.split(|b| *b == 0).next().unwrap_or(val);
            return kind == b"bridge";
        }
        let step = (attr_len + 3) & !3;
        if step >= attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }
    false
}

/// Query Linux `NETLINK_ROUTE` `RTM_GETLINK` for every link in the current
/// network namespace so bridge classification is namespace-accurate even when
/// `/sys/class/net` is absent or belongs to another namespace.
#[cfg(target_os = "linux")]
pub(crate) fn netlink_links() -> Result<NetlinkLinks> {
    use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

    let fd = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .context("open netlink link-query socket")?;

    // Build nlmsghdr (16 bytes) + ifinfomsg (16 bytes).
    let mut req = [0u8; 32];
    req[0..4].copy_from_slice(&32u32.to_ne_bytes());
    req[4..6].copy_from_slice(&RTM_GETLINK.to_ne_bytes());
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    rustix::net::send(&fd, &req, SendFlags::empty()).context("send RTM_GETLINK")?;

    let mut out = NetlinkLinks::default();
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let (n, _) = match rustix::net::recv(&fd, buf.as_mut_slice(), RecvFlags::empty()) {
            Ok(res) => res,
            Err(rustix::io::Errno::INTR) => continue,
            Err(err) => return Err(err).context("recv RTM_GETLINK"),
        };
        if n == 0 || parse_netlink_links(&buf[..n], &mut out)? {
            break;
        }
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct SocketWatcher {
    rx: Option<tokio::net::unix::pipe::Receiver>,
    retry: Option<Pin<Box<tokio::time::Sleep>>>,
    backoff: Option<std::time::Duration>,
    reopen: fn() -> Result<tokio::net::unix::pipe::Receiver>,
    is_relevant: fn(&[u8]) -> bool,
    kind: &'static str,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl SocketWatcher {
    fn new(
        reopen: fn() -> Result<tokio::net::unix::pipe::Receiver>,
        is_relevant: fn(&[u8]) -> bool,
        kind: &'static str,
    ) -> Result<Self> {
        let rx = reopen()?;
        Ok(Self {
            rx: Some(rx),
            retry: None,
            backoff: None,
            reopen,
            is_relevant,
            kind,
        })
    }

    fn reopen_now(&mut self) {
        self.rx = None;
        match (self.reopen)() {
            Ok(rx) => {
                self.rx = Some(rx);
                self.retry = None;
                self.backoff = None;
            }
            Err(error) => {
                let delay = api::backoff(self.backoff);
                self.backoff = Some(delay);
                self.retry = Some(Box::pin(tokio::time::sleep(delay)));
                tracing::warn!(
                    kind = self.kind,
                    %error,
                    ?delay,
                    "failed to reopen LAN watcher socket, retrying"
                );
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Watcher for SocketWatcher {
    fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        loop {
            if let Some(sleep) = self.retry.as_mut() {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.retry = None;
                self.reopen_now();
                // Trigger a full re-detect whenever the watcher recovers or
                // retries after a socket outage so missed events are never lost.
                return Poll::Ready(());
            }
            let Some(rx) = self.rx.as_ref() else {
                self.reopen_now();
                return Poll::Ready(());
            };
            match rx.poll_read_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => {
                    tracing::warn!(
                        kind = self.kind,
                        %error,
                        "LAN watcher readiness error; reopening and triggering full re-detect"
                    );
                    self.reopen_now();
                    return Poll::Ready(());
                }
                Poll::Pending => return Poll::Pending,
            }

            let result = drain_events(
                |buf| match rx.try_read(buf) {
                    Ok(n) => RecvOutcome::Bytes(n),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        RecvOutcome::WouldBlock
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                        RecvOutcome::Interrupted
                    }
                    Err(err) if err.raw_os_error() == Some(libc::ENOBUFS) => RecvOutcome::Overflow,
                    Err(_) => RecvOutcome::Error,
                },
                self.is_relevant,
            );

            if result.overflow {
                tracing::warn!(
                    kind = self.kind,
                    "LAN watcher socket overflow (ENOBUFS); triggering full re-detect"
                );
            }
            if result.need_reopen {
                tracing::warn!(
                    kind = self.kind,
                    "LAN watcher socket error; reopening and triggering full re-detect"
                );
                self.reopen_now();
            }
            if result.wake {
                return Poll::Ready(());
            }
            // All drained packets were irrelevant and `try_read` cleared
            // readiness on WouldBlock; loop to re-register the waker.
        }
    }
}

#[cfg(target_os = "linux")]
fn open_netlink_watcher() -> Result<tokio::net::unix::pipe::Receiver> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, netlink::SocketAddrNetlink};
    use tokio::net::unix::pipe::Receiver;

    let fd = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .context("open NETLINK_ROUTE watcher socket")?;
    let groups = (libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_LINK
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV6_ROUTE
        | libc::RTMGRP_IPV4_RULE) as u32
        | (1u32 << (libc::RTNLGRP_IPV6_RULE - 1));
    rustix::net::bind(&fd, &SocketAddrNetlink::new(0, groups))
        .context("bind NETLINK_ROUTE multicast groups")?;
    // `Receiver::from_owned_fd_unchecked` is safe and registers READABLE-only
    // epoll interest on an owned non-blocking fd without unsafe_code.
    Receiver::from_owned_fd_unchecked(fd).context("register NETLINK_ROUTE watcher")
}

#[cfg(target_os = "macos")]
fn open_pf_route_watcher() -> Result<tokio::net::unix::pipe::Receiver> {
    use rustix::net::{AddressFamily, SocketType};
    use tokio::net::unix::pipe::Receiver;

    let fd = rustix::net::socket(AddressFamily::ROUTE, SocketType::RAW, None)
        .context("open PF_ROUTE watcher socket")?;
    rustix::io::ioctl_fioclex(&fd).context("set CLOEXEC on PF_ROUTE socket")?;
    rustix::io::ioctl_fionbio(&fd, true).context("set NONBLOCK on PF_ROUTE socket")?;
    Receiver::from_owned_fd_unchecked(fd).context("register PF_ROUTE watcher")
}

#[cfg(target_os = "linux")]
pub(super) fn system_watcher() -> Result<Box<dyn Watcher>> {
    Ok(Box::new(SocketWatcher::new(
        open_netlink_watcher,
        netlink_payload_is_relevant,
        "netlink",
    )?))
}

#[cfg(target_os = "macos")]
pub(super) fn system_watcher() -> Result<Box<dyn Watcher>> {
    Ok(Box::new(SocketWatcher::new(
        open_pf_route_watcher,
        pf_route_payload_is_relevant,
        "pf_route",
    )?))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
struct FallbackWatcher(tokio::time::Interval);

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl Watcher for FallbackWatcher {
    fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.0.poll_tick(cx).map(|_| ())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn system_watcher() -> Result<Box<dyn Watcher>> {
    let period = Duration::from_secs(5);
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    Ok(Box::new(FallbackWatcher(interval)))
}

/// Sleep until wall-clock `deadline` without periodic polling.
///
/// On Linux, `timerfd(CLOCK_REALTIME, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)`
/// wakes immediately when the wall clock reaches `deadline`, including across OS
/// suspend/resume and NTP steps.
#[cfg(target_os = "linux")]
pub(crate) async fn sleep_until_wall(deadline: Wall) {
    use rustix::time::{Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};
    use tokio::net::unix::pipe::Receiver;

    while Wall::now() < deadline {
        let unix = deadline.saturating_duration_since(Wall::UNIX_EPOCH);
        if unix.is_zero() {
            return;
        }
        let Ok(fd) = rustix::time::timerfd_create(
            TimerfdClockId::Realtime,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        ) else {
            tokio::time::sleep(deadline.saturating_duration_since(Wall::now())).await;
            continue;
        };
        let Ok(tv_sec) = i64::try_from(unix.as_secs()) else {
            tokio::time::sleep(deadline.saturating_duration_since(Wall::now())).await;
            continue;
        };
        let spec = Itimerspec {
            it_interval: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: Timespec {
                tv_sec,
                tv_nsec: i64::from(unix.subsec_nanos()),
            },
        };
        if rustix::time::timerfd_settime(
            &fd,
            TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET,
            &spec,
        )
        .is_err()
        {
            tokio::time::sleep(deadline.saturating_duration_since(Wall::now())).await;
            continue;
        }
        let Ok(rx) = Receiver::from_owned_fd_unchecked(fd) else {
            tokio::time::sleep(deadline.saturating_duration_since(Wall::now())).await;
            continue;
        };
        loop {
            if rx.readable().await.is_err() {
                break;
            }
            let mut expirations = [0u8; 8];
            match rx.try_read(&mut expirations) {
                Ok(_) => break,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(err) if err.raw_os_error() == Some(libc::ECANCELED) => {
                    // Wall clock stepped; loop and re-check `Wall::now() < deadline`.
                    break;
                }
                Err(_) => break,
            }
        }
    }
}

/// Sleep until wall-clock `deadline` without polling `getifaddrs`.
///
/// On non-Linux targets (such as macOS where monotonic `tokio::time::sleep`
/// pauses during system sleep), cap each monotonic step to `WALL_RECHECK` so
/// overdue wall-clock deadlines after suspend or NTP steps are noticed promptly
/// with zero interface or network queries.
#[cfg(not(target_os = "linux"))]
pub(crate) async fn sleep_until_wall(deadline: Wall) {
    const WALL_RECHECK: Duration = Duration::from_secs(30);

    while Wall::now() < deadline {
        let remaining = deadline.saturating_duration_since(Wall::now());
        if remaining.is_zero() {
            return;
        }
        tokio::time::sleep(remaining.min(WALL_RECHECK)).await;
    }
}
