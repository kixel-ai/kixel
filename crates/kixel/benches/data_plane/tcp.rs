use futures_util::future::join_all;
use kixel_net::stream;
use swole::{Counter, bench};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    runtime::Runtime,
};

use super::{LOCAL, PER_MAPPING, Proxy, ProxyProtocol, delivered, runtime};

static STREAMS: Counter = Counter::new("streams");
static IO: Counter = Counter::new("endpoint_io_calls");
static REFUSED: Counter = Counter::new("refused");

struct Pair {
    client: TcpStream,
    server: TcpStream,
    payload: Vec<u8>,
    received: Vec<u8>,
}

impl Pair {
    async fn transfer(&mut self, rpc: bool) -> (usize, u64) {
        let Self {
            client,
            server,
            payload,
            received,
        } = self;
        let (writes, reads) = tokio::join!(
            async {
                let (mut sent, mut calls) = (0, 0);
                while sent < payload.len() {
                    let n = client.write(&payload[sent..]).await.unwrap();
                    assert_ne!(n, 0);
                    sent += n;
                    calls += 1;
                }
                calls
            },
            async {
                let (mut read, mut calls) = (0, 0);
                while read < received.len() {
                    let n = server.read(&mut received[read..]).await.unwrap();
                    assert_ne!(n, 0);
                    read += n;
                    calls += 1;
                }
                calls
            }
        );
        if rpc {
            assert_eq!(received, payload);
            server.write_all(received).await.unwrap();
            client.read_exact(received).await.unwrap();
        }
        (
            writes + reads,
            u64::from(received[received.len() - 8]) + u64::from(received[received.len() - 1]),
        )
    }
}

struct Tcp {
    round: u32,
    pairs: Vec<Pair>,
    proxy: Option<Proxy>,
    rt: Runtime,
}

fn setup(count: usize, size: usize, proxy: bool, workers: usize) -> Tcp {
    assert!(size.is_multiple_of(8));
    super::prepare_sockets(count);
    let rt = runtime(workers);
    let (pairs, proxy) = rt.block_on(async {
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = if proxy {
            Some(Proxy::new(ProxyProtocol::Tcp, Some(addr), count).await)
        } else {
            None
        };
        let mut pairs = Vec::new();
        for i in 0..count {
            let client = TcpStream::connect(proxy.as_ref().map_or(addr, |p| p.addr(i)))
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            client.set_nodelay(true).unwrap();
            server.set_nodelay(true).unwrap();
            pairs.push(Pair {
                client,
                server,
                // Encode stream and word position so a repeated tunnel chunk
                // cannot replace a missing one undetected.
                payload: (0..size / 8)
                    .flat_map(|word| ((i as u64) << 56 | word as u64).to_le_bytes())
                    .collect(),
                received: vec![0; size],
            });
        }
        (pairs, proxy)
    });
    Tcp {
        round: 0,
        pairs,
        proxy,
        rt,
    }
}

impl Drop for Tcp {
    fn drop(&mut self) {
        // Drive both EOFs so even simulated sockets take the clean close path.
        self.rt.block_on(async {
            for pair in &mut self.pairs {
                pair.client.shutdown().await.unwrap();
                pair.server.shutdown().await.unwrap();
                assert_eq!(pair.server.read(&mut [0]).await.unwrap(), 0);
                assert_eq!(pair.client.read(&mut [0]).await.unwrap(), 0);
            }
        });
    }
}

// Stamp every tunnel chunk before timing. The low three bytes of each
// word hold its position and the high byte identifies the stream.
fn stamp(tcp: &mut Tcp) {
    tcp.round = tcp.round.wrapping_add(1);
    for pair in &mut tcp.pairs {
        for chunk in pair.payload.chunks_mut(16 * 1024) {
            chunk[3..7].copy_from_slice(&tcp.round.to_le_bytes());
        }
    }
}

// Full comparisons can dominate simulated bulk cycles. Swole still runs
// this for every call (including warm-up) before it accepts the sample.
fn verify(tcp: &mut Tcp) {
    for pair in &tcp.pairs {
        assert!(pair.received == pair.payload, "TCP payload mismatch");
    }
}

fn transfer(tcp: &mut Tcp, rpc: bool) {
    let pairs = &mut tcp.pairs;
    let (calls, sum) = tcp.rt.block_on(async {
        if let [pair] = pairs.as_mut_slice() {
            return pair.transfer(rpc).await;
        }
        join_all(pairs.iter_mut().map(|p| p.transfer(rpc)))
            .await
            .into_iter()
            .fold((0, 0), |(calls, sum), (n, s)| (calls + n, sum + s))
    });
    STREAMS.add(pairs.len() as u64);
    if !rpc {
        IO.add(calls as u64);
    }
    delivered(
        pairs.len() * pairs[0].payload.len() * if rpc { 2 } else { 1 },
        sum,
        0,
    );
}

fn size(n: usize) -> usize {
    if n == 1 { 1024 * 1024 } else { 64 * 1024 }
}

#[bench(args = [1,16,256], setup = |n| setup(n, size(n), false, 1), before = stamp, after = verify, bytes = |n| n * size(n))]
fn raw(tcp: &mut Tcp) {
    transfer(tcp, false);
}

#[bench(args = [1,16,256], setup = |n| setup(n, size(n), true, 1), before = stamp, after = verify, bytes = |n| n * size(n))]
fn proxy(tcp: &mut Tcp) {
    transfer(tcp, false);
}

#[bench(args = [2,4], setup = |w| setup(16, size(16), false, w), before = stamp, after = verify, bytes = 16 * size(16))]
fn raw_workers(tcp: &mut Tcp) {
    transfer(tcp, false);
}

#[bench(args = [2,4], setup = |w| setup(16, size(16), true, w), before = stamp, after = verify, bytes = 16 * size(16))]
fn proxy_workers(tcp: &mut Tcp) {
    transfer(tcp, false);
}

#[bench(setup = || setup(1, 64, false, 1), before = stamp, after = verify)]
fn raw_rpc(tcp: &mut Tcp) {
    transfer(tcp, true);
}

#[bench(setup = || setup(1, 64, true, 1), before = stamp, after = verify)]
fn proxy_rpc(tcp: &mut Tcp) {
    transfer(tcp, true);
}

// Probe the full expose mapping directly. Each refusal must come from the
// shared headroom guard, never a connect failure, a reset or an unanswered dial.
fn setup_capacity() -> Tcp {
    // 128 proxied streams hold 256 proxy sockets (128 dial + 128 expose).
    super::prepare_sockets(PER_MAPPING);
    let rt = runtime(1);
    let (pairs, proxy) = rt.block_on(async {
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = Proxy::with_headroom(
            ProxyProtocol::Tcp,
            Some(addr),
            PER_MAPPING,
            Some(2 * PER_MAPPING),
        )
        .await;
        let mut pairs = Vec::new();
        for i in 0..PER_MAPPING {
            let client = TcpStream::connect(proxy.addr(i)).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            client.set_nodelay(true).unwrap();
            server.set_nodelay(true).unwrap();
            pairs.push(Pair {
                client,
                server,
                payload: (0..64 / 8)
                    .flat_map(|word| ((i as u64) << 56 | word as u64).to_le_bytes())
                    .collect(),
                received: vec![0; 64],
            });
        }
        (pairs, Some(proxy))
    });
    Tcp {
        round: 0,
        pairs,
        proxy,
        rt,
    }
}

#[bench(setup = setup_capacity, before = stamp, after = verify)]
fn capacity(tcp: &mut Tcp) {
    let tunnels = tcp
        .proxy
        .as_ref()
        .unwrap()
        .cluster
        .kixel()
        .unwrap()
        .tunnels();
    tcp.rt.block_on(async {
        for _ in 0..PER_MAPPING {
            let dial = stream::Dial::new(moq_net::Path::new("bench/0").unwrap());
            let mut dialed = tunnels.dial(dial, None).await.unwrap();
            assert_eq!(
                dialed.answer.accepted().await.unwrap_err(),
                stream::Error::Refused(stream::RefuseCode::NO_CAPACITY)
            );
        }
    });
    REFUSED.add(PER_MAPPING as u64);
    transfer(tcp, false);
}
