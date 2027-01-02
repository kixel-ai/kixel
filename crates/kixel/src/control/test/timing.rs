//! Release the node's scheduled waits one at a time. Only the panel's
//! issuance and snapshot planning use the stepped wall time. Real TLS,
//! sockets and watchdogs keep their host clocks.
use super::*;
use tokio::sync::oneshot;

pub(super) type Wake = oneshot::Sender<()>;

#[derive(Clone)]
pub(in crate::control) struct Timers {
    pub(super) enrollment: mpsc::UnboundedSender<(api::Wait, Wake)>,
    pub(super) reconnect: mpsc::UnboundedSender<(Duration, Wake)>,
    pub(super) now: watch::Sender<Option<Wall>>,
}

impl Timers {
    pub(in crate::control) fn now(&self) -> Wall {
        self.now.borrow().unwrap()
    }

    pub(in crate::control) async fn wait(&self, wait: api::Wait) {
        let (wake, ready) = oneshot::channel();
        match wait {
            api::Wait::Reconnect(_, delay) => self.reconnect.send((delay, wake)).unwrap(),
            _ => self.enrollment.send((wait, wake)).unwrap(),
        }
        ready.await.unwrap();
    }
}

pub(super) struct Steps {
    pub csr: mpsc::UnboundedReceiver<(api::Wait, Wake)>,
    pub stream: mpsc::UnboundedReceiver<(Duration, Wake)>,
    pub now: watch::Sender<Option<Wall>>,
}

impl Steps {
    pub fn at(&self) -> Wall {
        self.now.borrow().unwrap()
    }

    pub fn advance(&self, to: Wall) {
        assert!(to >= self.at());
        self.now.send_replace(Some(to));
    }

    pub async fn scheduled(&mut self, cert: &Value) -> (Wall, Wake) {
        let (wait, wake) = timeout(WAIT, self.csr.recv()).await.unwrap().unwrap();
        let api::Wait::Renewal(at) = wait else {
            panic!("expected scheduled renewal")
        };
        assert!(at > self.at() && at < expiry(cert));
        (at, wake)
    }

    pub async fn renew(&mut self, cert: &Value) {
        let (at, wake) = self.scheduled(cert).await;
        self.advance(at);
        wake.send(()).unwrap();
    }

    pub async fn retry(&mut self, expected: Duration) -> Wake {
        let (wait, wake) = timeout(WAIT, self.csr.recv()).await.unwrap().unwrap();
        let api::Wait::EnrollmentRetry(delay) = wait else {
            panic!("expected enrollment retry")
        };
        assert_eq!(delay, expected);
        self.advance(self.at() + delay);
        wake
    }

    pub async fn reconnect(&mut self, expected: Duration) -> Wake {
        let (delay, wake) = timeout(WAIT, self.stream.recv()).await.unwrap().unwrap();
        assert_eq!(delay, expected);
        self.advance(self.at() + delay);
        wake
    }
}

pub(super) fn timestamp(at: Wall) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + at.saturating_duration_since(Wall::UNIX_EPOCH)
}

pub(super) fn expiry(cert: &Value) -> Wall {
    Wall::from_unix_secs(cert["expires"].as_u64().unwrap())
}

pub(super) fn expired_at(pem: &str, ca: &str, ip: IpAddr, at: Wall) {
    use rustls::{
        client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        pki_types::UnixTime,
    };
    let chain = identity::certs(pem).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(identity::roots(ca).unwrap()),
        moq_tokio::crypto::provider(),
    )
    .build()
    .unwrap();
    let at = UnixTime::since_unix_epoch(at.saturating_duration_since(Wall::UNIX_EPOCH));
    let error = verifier
        .verify_server_cert(&chain[0], &chain[1..], &ip.into(), &[], at)
        .unwrap_err();
    assert!(
        matches!(
            error,
            rustls::Error::InvalidCertificate(rustls::CertificateError::ExpiredContext { .. })
        ),
        "{error:?}"
    );
}
