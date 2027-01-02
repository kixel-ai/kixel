use std::{net::SocketAddr, time::Duration};

use swole::{Counter, bench};
use tokio::{net::UdpSocket, runtime::Runtime, time::timeout};

use super::{LOCAL, PER_MAPPING, Proxy, ProxyProtocol, delivered, runtime};

#[path = "../../src/test/udp_warnings.rs"]
mod udp_warnings;

static PACKETS: Counter = Counter::new("packets");
static FLOWS: Counter = Counter::new("flows");

// Keep one burst below both the 64-entry mailbox and the kernel receive
// queue (32 near-MTU packets even with a page per skb on Linux loopback).
const BURST: usize = 32;

// Allow a whole local burst the proxy's target connection budget.
fn receive_budget() -> Duration {
    Duration::from_secs(kixel_proxy::timeouts().target)
}

struct Udp {
    clients: Vec<UdpSocket>,
    sources: Vec<SocketAddr>,
    target: UdpSocket,
    payloads: Vec<Vec<u8>>,
    proxy: Option<Proxy>,
    rt: Runtime,
}

#[derive(Clone, Copy)]
struct Case {
    flows: usize,
    size: usize,
}

impl std::fmt::Display for Case {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}x{}", self.flows, self.size)
    }
}

fn cases() -> impl Iterator<Item = Case> {
    [1, 32, 256]
        .into_iter()
        .flat_map(|flows| [64, 1200, 1472].map(move |size| Case { flows, size }))
}

fn setup(case: Case, proxy: bool, workers: usize) -> Udp {
    super::prepare_sockets(case.flows);
    let rt = runtime(workers);
    let (clients, sources, target, proxy) = rt.block_on(async {
        let target = UdpSocket::bind(LOCAL).await.unwrap();
        let addr = target.local_addr().unwrap();
        let proxy = if proxy {
            Some(Proxy::new(ProxyProtocol::Udp, Some(addr), case.flows).await)
        } else {
            None
        };
        let mut clients = Vec::new();
        let mut sources = Vec::new();
        for i in 0..case.flows {
            let socket = UdpSocket::bind(LOCAL).await.unwrap();
            socket
                .connect(proxy.as_ref().map_or(addr, |p| p.addr(i)))
                .await
                .unwrap();
            let id = [i as u8];
            assert_eq!(socket.send(&id).await.unwrap(), 1);
            let mut packet = [0; 2];
            let (n, src) = timeout(receive_budget(), target.recv_from(&mut packet))
                .await
                .expect("missing UDP setup request")
                .unwrap();
            assert_eq!(&packet[..n], id);
            // Resolve the target and leave pre-reply failover before measuring.
            assert_eq!(target.send_to(&id, src).await.unwrap(), 1);
            let n = timeout(receive_budget(), socket.recv(&mut packet))
                .await
                .expect("missing UDP setup reply")
                .unwrap();
            assert_eq!(&packet[..n], id);
            assert!(!sources.contains(&src));
            sources.push(src);
            clients.push(socket);
        }
        (clients, sources, target, proxy)
    });
    let payloads = (0..case.flows.max(BURST))
        .map(|i| (0..case.size).map(|j| (i ^ j) as u8).collect())
        .collect();
    Udp {
        clients,
        sources,
        target,
        payloads,
        proxy,
        rt,
    }
}

fn transfer<const REPLY: bool>(udp: &mut Udp, drops: usize) {
    let flows = udp.clients.len();
    let mut checksum = 0;
    udp.rt.block_on(async {
        let mut received = [0; 1473];
        for (batch, payloads) in udp.payloads.chunks_mut(BURST).enumerate() {
            for (i, payload) in payloads.iter_mut().enumerate() {
                payload[1] = payload[1].wrapping_add(1);
                let flow = (batch * BURST + i) % flows;
                let sent = if REPLY {
                    udp.target
                        .send_to(payload, udp.sources[flow])
                        .await
                        .unwrap()
                } else {
                    udp.clients[flow].send(payload).await.unwrap()
                };
                assert_eq!(sent, payload.len());
            }
            let mut seen = [false; BURST];
            let result = timeout(receive_budget(), async {
                for i in 0..payloads.len() {
                    let flow = (batch * BURST + i) % flows;
                    let n = if REPLY {
                        // The connected client filters the sender. Also verify that
                        // the reply reached the right client on this shared dial.
                        let n = udp.clients[flow].recv(&mut received).await.unwrap();
                        assert_eq!(received[0] as usize % flows, flow);
                        n
                    } else {
                        let (n, src) = udp.target.recv_from(&mut received).await.unwrap();
                        assert_eq!(src, udp.sources[received[0] as usize % flows]);
                        n
                    };
                    let id = received[0] as usize;
                    assert_eq!(id / BURST, batch);
                    assert!(!std::mem::replace(&mut seen[id % BURST], true));
                    assert_eq!(received[..n], payloads[id % BURST]);
                    checksum += u64::from(received[0]) + u64::from(received[n - 1]);
                }
            })
            .await;
            if result.is_err() {
                // A lost reply can block the sequential reader before other
                // clients' packets. Count those already queued at the deadline.
                if REPLY && flows > 1 {
                    for (i, arrived) in seen.iter_mut().enumerate() {
                        if !*arrived {
                            let client = &udp.clients[batch * BURST + i];
                            *arrived = client.try_recv(&mut received).is_ok();
                        }
                    }
                }
                let missing = seen.iter().filter(|&&arrived| !arrived).count();
                panic!("UDP batch {batch} timed out, missing {missing} of {BURST} packets");
            }
        }
    });
    PACKETS.add(udp.payloads.len() as u64);
    FLOWS.add(flows as u64);
    delivered(udp.payloads.len() * udp.payloads[0].len(), checksum, drops);
}

#[bench(args = cases(), setup = |c| setup(c, false, 1), items = |c: Case| c.flows.max(BURST))]
fn raw(udp: &mut Udp) {
    transfer::<false>(udp, 0);
}

#[bench(args = cases(), setup = |c| setup(c, true, 1), items = |c: Case| c.flows.max(BURST))]
fn proxy(udp: &mut Udp) {
    transfer::<false>(udp, 0);
}

#[bench(args = cases(), setup = |c| setup(c, false, 1), items = |c: Case| c.flows.max(BURST))]
fn raw_reply(udp: &mut Udp) {
    transfer::<true>(udp, 0);
}

#[bench(args = cases(), setup = |c| setup(c, true, 1), items = |c: Case| c.flows.max(BURST))]
fn proxy_reply(udp: &mut Udp) {
    transfer::<true>(udp, 0);
}

#[bench(args = [2,4], setup = |w| setup(Case {flows: 32, size: 1200}, false, w), items = BURST)]
fn raw_workers(udp: &mut Udp) {
    transfer::<false>(udp, 0);
}

#[bench(args = [2,4], setup = |w| setup(Case {flows: 32, size: 1200}, true, w), items = BURST)]
fn proxy_workers(udp: &mut Udp) {
    transfer::<false>(udp, 0);
}

struct Full {
    udp: Udp,
    excess: Vec<UdpSocket>,
}

fn full() -> Full {
    let udp = setup(
        Case {
            flows: PER_MAPPING,
            size: 64,
        },
        true,
        1,
    );
    let addr = udp.proxy.as_ref().unwrap().addr(0);
    let excess = udp.rt.block_on(async {
        let mut clients = Vec::new();
        for _ in 0..PER_MAPPING {
            let client = UdpSocket::bind(LOCAL).await.unwrap();
            client.connect(addr).await.unwrap();
            clients.push(client);
        }
        clients
    });
    Full { udp, excess }
}

#[bench(setup = full)]
fn capacity(full: &mut Full) {
    let (_guards, mut warnings) = udp_warnings::UdpWarnings::collect();
    full.udp.rt.block_on(async {
        for client in &full.excess {
            assert_eq!(client.send(&[0; 64]).await.unwrap(), 64);
            let mut packet = [0; 64];
            let warning = tokio::select! {
                warning = warnings.recv() => warning.unwrap(),
                result = full.udp.target.recv(&mut packet) => panic!("excess session reached target: {result:?}"),
            };
            assert!(
                warning.contains("session limit")
                    && warning.contains(&client.local_addr().unwrap().to_string()),
                "{warning}"
            );
        }
    });
    transfer::<false>(&mut full.udp, full.excess.len());
    assert!(warnings.try_recv().is_err());
}

// Hold the first DIAL unanswered so its worker can't drain the mailbox.
// A second DIAL is a FIFO barrier after the burst, independent of the clock.
struct Queue {
    _proxy: Proxy,
    acceptor: kixel_net::datagram::Acceptor,
    clients: [UdpSocket; 2],
    rt: Runtime,
}

fn queue() -> Queue {
    let rt = runtime(1);
    let (proxy, acceptor, clients) = rt.block_on(async {
        let proxy = Proxy::new(ProxyProtocol::Udp, None, 1).await;
        let flows = proxy.cluster.kixel().unwrap().flows();
        let acceptor = flows
            .accept(kixel_net::stream::Claim::new(
                moq_net::Path::new("bench/0").unwrap(),
            ))
            .unwrap();
        let clients = [
            UdpSocket::bind(LOCAL).await.unwrap(),
            UdpSocket::bind(LOCAL).await.unwrap(),
        ];
        for client in &clients {
            client.connect(proxy.addr(0)).await.unwrap();
        }
        (proxy, acceptor, clients)
    });
    Queue {
        _proxy: proxy,
        acceptor,
        clients,
        rt,
    }
}

#[bench(setup = queue)]
fn drop_tail(queue: Queue) -> Queue {
    let (_guards, mut warnings) = udp_warnings::UdpWarnings::collect();
    queue.rt.block_on(async {
        let [first, barrier] = &queue.clients;
        assert_eq!(first.send(&[0]).await.unwrap(), 1);
        let pending = queue.acceptor.accept().await;
        for i in 1..=65 {
            assert_eq!(first.send(&[i]).await.unwrap(), 1);
        }
        assert_eq!(barrier.send(&[0]).await.unwrap(), 1);
        let _barrier = queue.acceptor.accept().await;
        let warning = warnings.try_recv().unwrap();
        assert!(warning.contains("full proxy session queue"), "{warning}");
        let flow = pending.accept();
        let mut sum = 0;
        for i in 0..=64 {
            let packet = kio::wait(|w| flow.poll_recv(w)).await.unwrap().unwrap();
            assert_eq!(&packet[..], &[i]);
            sum += u64::from(packet[0]);
        }
        assert!(warnings.try_recv().is_err());
        PACKETS.add(65);
        FLOWS.add(1);
        delivered(65, sum, 1);
    });
    queue
}

// Isolate the switch and its byte-budgeted queue from both kernel hops.
// Use owned, exact-sized packets just as a socket receiver does.
struct Switch {
    pairs: Vec<(kixel_net::datagram::Flow, kixel_net::datagram::Flow)>,
    payloads: Vec<Vec<u8>>,
    rt: Runtime,
}

fn switch(case: Case) -> Switch {
    let rt = runtime(1);
    let pairs = rt.block_on(async {
        let cluster = super::cluster();
        let flows = cluster.kixel().unwrap().flows();
        let path = moq_net::Path::new("bench/local").unwrap();
        let acceptor = flows
            .accept(kixel_net::stream::Claim::new(path.clone()))
            .unwrap();
        let mut pairs = Vec::new();
        for _ in 0..case.flows {
            let dial = kixel_net::stream::Dial::new(path.clone()).with_protocol("udp");
            let mut dialing = flows.dial(dial, None).await.unwrap();
            let peer = acceptor.accept().await.accept();
            let local = kio::wait(|w| dialing.poll_accepted(w)).await.unwrap();
            pairs.push((local, peer));
        }
        pairs
    });
    let payloads = (0..case.flows.max(BURST))
        .map(|i| vec![i as u8; case.size])
        .collect();
    Switch {
        pairs,
        payloads,
        rt,
    }
}

#[bench(args = cases(), setup = switch, items = |c: Case| c.flows.max(BURST))]
fn flow(s: &mut Switch) {
    let mut sum = 0;
    let flows = s.pairs.len();
    s.rt.block_on(async {
        for (batch, payloads) in s.payloads.chunks_mut(BURST).enumerate() {
            for (i, packet) in payloads.iter_mut().enumerate() {
                packet[1] = packet[1].wrapping_add(1);
                s.pairs[(batch * BURST + i) % flows]
                    .0
                    .send(packet.clone())
                    .unwrap();
            }
            for (i, packet) in payloads.iter().enumerate() {
                let peer = &s.pairs[(batch * BURST + i) % flows].1;
                let received = kio::wait(|w| peer.poll_recv(w)).await.unwrap().unwrap();
                assert_eq!(received.as_ref(), packet);
                sum += u64::from(received[0]) + u64::from(received[1]);
            }
        }
    });
    PACKETS.add(s.payloads.len() as u64);
    FLOWS.add(flows as u64);
    delivered(s.payloads.len() * s.payloads[0].len(), sum, 0);
}
