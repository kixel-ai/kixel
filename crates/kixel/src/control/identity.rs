//! Only a proof of possession and our advertised address leave the node.
use std::{
    fs::{self, File},
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::{Context, Result, ensure};
use base64::Engine;
use rcgen::{CertificateParams, KeyPair};
use rustls::{
    RootCertStore,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, UnixTime, pem::PemObject},
    server::WebPkiClientVerifier,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use x509_parser::prelude::{GeneralName, parse_x509_certificate};

use super::lan;
use crate::config::normalize_hash;

pub(super) fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || matches!(ip.octets(), [100, 64..=127, _, _]),
        IpAddr::V6(ip) => ip.is_unique_local(),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Csr {
    csr_pem: String,
    listen_port: u16,
    advertised_ip: IpAddr,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Identity {
    pub cert_pem: String,
    pub mesh_ca_pem: String,
    fingerprint: String,
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

pub(super) fn certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<_> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect::<Result<_, _>>()?;
    ensure!(!certs.is_empty(), "empty certificate chain");
    Ok(certs)
}

pub(super) fn roots(pem: &str) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for cert in certs(pem)? {
        store.add(cert)?;
    }
    Ok(store)
}

impl Identity {
    /// Verify both uses before publishing any files to the relay's TLS watchers.
    pub fn verify(&self, key: &KeyPair, ip: IpAddr, ca: &str) -> Result<Duration> {
        let chain = certs(&self.cert_pem)?;
        let leaf = &chain[0];
        let (_, cert) =
            parse_x509_certificate(leaf).map_err(|_| anyhow::anyhow!("invalid mesh leaf"))?;
        ensure!(
            cert.public_key().subject_public_key.data.as_ref() == key.public_key_raw(),
            "CSR key mismatch"
        );
        let san = cert.subject_alternative_name()?.context("missing IP SAN")?;
        let expected = match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        ensure!(
            san.value.general_names == [GeneralName::IPAddress(&expected)],
            "unexpected mesh certificate SAN"
        );
        let hashes =
            moq_tokio::tls::Certificates::from_pem(self.cert_pem.as_bytes())?.fingerprints();
        ensure!(
            hashes[0] == normalize_hash(&self.fingerprint)?,
            "CSR fingerprint mismatch"
        );
        let expiry = self.expires_at.unix_timestamp();
        ensure!(
            expiry == cert.validity().not_after.timestamp(),
            "CSR deadline mismatch"
        );
        let roots = std::sync::Arc::new(roots(ca)?);
        let now = UnixTime::now();
        WebPkiClientVerifier::builder_with_provider(roots.clone(), moq_tokio::crypto::provider())
            .build()?
            .verify_client_cert(leaf, &chain[1..], now)?;
        WebPkiServerVerifier::builder_with_provider(roots, moq_tokio::crypto::provider())
            .build()?
            .verify_server_cert(leaf, &chain[1..], &ip.into(), &[], now)?;
        let until = SystemTime::UNIX_EPOCH + Duration::from_secs(expiry.try_into()?);
        Ok(until.duration_since(SystemTime::now())?)
    }
}

pub(super) struct State {
    dir: PathBuf,
    _lock: File,
    pub key: KeyPair,
    pub reload: moq_tokio::tls::ReloadTrigger,
    pub bind: SocketAddr,
    pub detector: std::sync::Arc<dyn lan::Detector>,
}

impl State {
    pub fn open(
        dir: PathBuf,
        bind: SocketAddr,
        detector: std::sync::Arc<dyn lan::Detector>,
    ) -> Result<Self> {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = dir.symlink_metadata()?;
            ensure!(
                meta.is_dir() && meta.permissions().mode() & 0o077 == 0,
                "control state directory must be private"
            );
        }
        let mut options = File::options();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("lock"))?;
        lock.try_lock().context("control state already in use")?;
        let path = dir.join("key.pem");
        let key = if path.try_exists()? {
            KeyPair::from_pem(&fs::read_to_string(path)?)?
        } else {
            let key = KeyPair::generate()?;
            atomic(&dir, "key.pem", key.serialize_pem().as_bytes())?;
            key
        };
        Ok(Self {
            dir,
            _lock: lock,
            reload: Default::default(),
            key,
            bind,
            detector,
        })
    }

    pub fn advertised(&self) -> Result<lan::Selected> {
        lan::advertised(self.bind, &*self.detector)
    }

    pub fn advertised_for_renewal(
        &self,
        enrolled: Option<lan::Enrolled<'_>>,
    ) -> std::result::Result<lan::Selected, lan::SelectError> {
        lan::advertised_for_renewal(self.bind, &*self.detector, enrolled)
    }

    pub fn csr(&self, ip: IpAddr) -> Result<Csr> {
        let mut params = CertificateParams::new([ip.to_string()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        Ok(Csr {
            csr_pem: params.serialize_request(&self.key)?.pem()?,
            listen_port: self.bind.port(),
            advertised_ip: ip,
        })
    }

    pub fn cached(&self) -> Result<Identity> {
        let pem = fs::read(self.dir.join("leaf.pem"))?;
        let identity: Identity = self.read(&identity_name(&pem)?)?;
        ensure!(
            identity.cert_pem.as_bytes() == pem,
            "cached mesh identity mismatch"
        );
        Ok(identity)
    }

    // leaf.pem is both the relay's watched file and the commit point for
    // the cache. Its exact bytes name the already durable JSON, including
    // when the same leaf is reissued with a different intermediate chain.
    pub fn stage(&self, identity: &Identity) -> Result<String> {
        let name = identity_name(identity.cert_pem.as_bytes())?;
        self.write(&name, &serde_json::to_vec(identity)?)?;
        Ok(name)
    }

    pub fn publish(&self, identity: &Identity) -> Result<()> {
        let name = self.stage(identity)?;
        let pem = identity.cert_pem.as_bytes();
        self.write("leaf.pem", pem)?;
        self.reload.reload();
        // A crash before cleanup merely leaves an unreferenced generation.
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let file = entry.file_name();
            if let Some(old) = file.to_str()
                && let Some(id) = old
                    .strip_prefix("identity-")
                    .and_then(|s| s.strip_suffix(".json"))
                && base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(id)
                    .is_ok_and(|bytes| bytes.len() == 32)
                && old != name
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    pub fn configure(&self, config: &mut moq_relay::Config) {
        let listen = &mut config.cluster.listen;
        listen.cert = vec![self.dir.join("leaf.pem")];
        listen.key = vec![self.dir.join("key.pem")];
        listen.root = vec![self.dir.join("ca.pem")];
        let tls = &mut config.connect.tls;
        tls.cert = Some(listen.cert[0].clone());
        tls.key = Some(listen.key[0].clone());
        tls.root = listen.root.clone();
        tls.system_roots = Some(true);
    }

    pub fn read<T: serde::de::DeserializeOwned>(&self, name: &str) -> Result<T> {
        Ok(serde_json::from_reader(File::open(self.dir.join(name))?)?)
    }

    pub fn save_snapshot(&self, snapshot: &super::Snapshot) -> Result<()> {
        let save = || self.write("snapshot.json", &serde_json::to_vec(snapshot)?);
        if let Err(error) = save() {
            // A full volume can prevent staging a replacement. Never leave an
            // older, more permissive policy available for the next offline boot.
            let path = self.dir.join("snapshot.json");
            if path.is_file() {
                fs::remove_file(path).context("failed to invalidate stale control snapshot")?;
                #[cfg(unix)]
                File::open(&self.dir)?.sync_all()?;
            }
            return Err(error);
        }
        Ok(())
    }

    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        atomic(&self.dir, name, bytes)
    }
}

pub(super) fn identity_name(pem: &[u8]) -> Result<String> {
    let sha = moq_crypto::provider::Sha256::new(&moq_tokio::crypto::provider())
        .context("SHA-256 unavailable")?;
    let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha.hash(pem));
    Ok(format!("identity-{digest}.json"))
}

fn atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(dir.join(name))?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}
