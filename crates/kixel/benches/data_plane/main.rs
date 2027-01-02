//! Steady-state, verified payload delivery. See README.md for the measurement boundaries.

mod fanout;
mod tcp;
mod udp;

use std::net::SocketAddr;

use kixel::{DialMapping, ExposeMapping, Proxies, ProxyConfig, ProxyProtocol};
use moq_relay::{cluster, shutdown};
use swole::Counter;
use tokio::runtime::{Builder, Runtime};

const LOCAL: &str = "127.0.0.1:0";
const PER_MAPPING: usize = 128;

static BYTES: Counter = Counter::new("delivered").in_bytes();
static CHECKSUM: Counter = Counter::new("checksum");
static DROPS: Counter = Counter::new("drops");
static ERRORS: Counter = Counter::new("errors");

fn delivered(bytes: usize, checksum: u64, drops: usize) {
    BYTES.add(bytes as u64);
    CHECKSUM.add(checksum);
    DROPS.add(drops as u64);
    // Every unexpected error or mismatch aborts the sample.
    ERRORS.add(0);
}

// Four sockets per proxied TCP stream exhaust SwoleSim's 1024 fds at
// 256 streams. Leave room for listeners, the runtime and inherited fds.
// Even raw TCP and UDP can exceed a Unix soft limit of 256.
fn prepare_sockets(clients: usize) {
    #[cfg(unix)]
    if clients >= PER_MAPPING {
        use rustix::process::{Resource, getrlimit, setrlimit};
        let mut limit = getrlimit(Resource::Nofile);
        let budget = (4 * clients as u64 + 1).next_power_of_two();
        let target = budget.min(limit.maximum.unwrap_or(budget));
        if limit.current.is_some_and(|current| current < target) {
            limit.current = Some(target);
            setrlimit(Resource::Nofile, limit).unwrap();
        }
    }
}

fn runtime(workers: usize) -> Runtime {
    let mut builder = match workers {
        1 => Builder::new_current_thread(),
        n => {
            let mut builder = Builder::new_multi_thread();
            builder.worker_threads(n);
            builder
        }
    };
    builder.enable_all().build().unwrap()
}

fn tunnels() -> moq_relay::kixel::Config {
    let mut config = moq_relay::kixel::Config::default();
    config.enabled = Some(true);
    config
}

fn cluster() -> cluster::Cluster {
    let cache = moq_relay::cache::Cache::unbounded();
    cache.pool.resize(0);
    let mut options = cluster::Options::default().with_cache(cache);
    options.kixel = tunnels();
    let (cluster, driver) = cluster::Cluster::new(options).unwrap();
    tokio::spawn(driver.run());
    cluster
}

struct Proxy {
    cluster: cluster::Cluster,
    listeners: Proxies,
}

impl Proxy {
    async fn new(protocol: ProxyProtocol, target: Option<SocketAddr>, count: usize) -> Self {
        Self::with_headroom(protocol, target, count, None).await
    }

    async fn with_headroom(
        protocol: ProxyProtocol,
        target: Option<SocketAddr>,
        count: usize,
        fd_headroom: Option<usize>,
    ) -> Self {
        let cluster = cluster();
        let mut config = ProxyConfig {
            fd_headroom,
            ..Default::default()
        };
        for i in 0..count.div_ceil(PER_MAPPING) {
            let path = moq_net::Path::new(&format!("bench/{i}")).unwrap();
            if let Some(target) = target {
                config.expose.push(ExposeMapping {
                    protocol,
                    path: path.clone(),
                    target: target.to_string(),
                });
            }
            config.dial.push(DialMapping {
                protocol,
                path,
                bind: LOCAL.parse().unwrap(),
            });
        }
        let listeners = config
            .spawn(&cluster, &tunnels(), &shutdown::Observer::disabled())
            .await
            .unwrap();
        Self { cluster, listeners }
    }

    fn addr(&self, index: usize) -> SocketAddr {
        self.listeners.bound[index / PER_MAPPING]
    }
}

fn main() {
    swole::main();
}
