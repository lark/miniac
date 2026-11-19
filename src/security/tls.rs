//! TLS profiles for the built-in EAP methods.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! EAP-TLS and PEAPv0 run TLS inside EAP. Two profiles are prepared: one for
//! PEAP (TLS 1.2 only, no client certificate) and one for EAP-TLS (TLS 1.2/1.3
//! with a client certificate). The identity is a self-signed certificate kept
//! under `certs/eap/`, because PEAP supplicants validate the server
//! certificate by default.
//!
//! EAP-TLS client certificates are checked against `certs/eap/client_ca.pem`
//! when present, then matched by SHA-256 fingerprint against a non-revoked,
//! unexpired row in `eap_certs`; the identity must also exist in `eap_users`
//! with `allow_tls`. Without `client_ca.pem` the CA check is skipped, but the
//! fingerprint, revocation and user checks still apply.
//!
//! Both profiles are rebuilt lazily: every new session stats the identity files
//! and reloads them when one changed, so a certificate issued through the web
//! plane applies without restarting the RADIUS listener.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, RwLockReadGuard};
use std::time::SystemTime;

use anyhow::{bail, Context, Result};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{DigitallySignedStruct, DistinguishedName, Error, RootCertStore, SignatureScheme};
use tracing::{info, warn};

/// Identity files whose timestamps decide whether a rebuild is needed.
const IDENTITY_FILES: [&str; 5] = [
    "server.pem",
    "server-key.pem",
    "cert.pem",
    "key.pem",
    "client_ca.pem",
];

/// Server TLS configurations handed to the EAP sessions.
pub struct EapTls {
    dir: PathBuf,
    state: RwLock<State>,
}

struct State {
    stamp: Stamp,
    /// EAP-TLS: TLS 1.2/1.3, client certificate requested.
    tls: Arc<rustls::ServerConfig>,
    /// PEAP/TTLS: TLS 1.2 only, no client certificate.
    peap: Arc<rustls::ServerConfig>,
}

/// Modification stamp of the identity files: `(mtime nanos, size)` per file,
/// `None` when absent.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct Stamp {
    files: [Option<(u128, u64)>; IDENTITY_FILES.len()],
}

impl Stamp {
    fn of(dir: &Path) -> Stamp {
        let mut files = [None; IDENTITY_FILES.len()];
        for (slot, name) in files.iter_mut().zip(IDENTITY_FILES) {
            *slot = file_stamp(&dir.join(name));
        }
        Stamp { files }
    }
}

fn file_stamp(path: &Path) -> Option<(u128, u64)> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    let nanos = mtime
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    Some((nanos, meta.len()))
}

impl EapTls {
    /// Load the server identity and client trust anchors, creating the
    /// self-signed identity on first use.
    pub fn load_or_create(dir: &Path) -> Result<Self> {
        let (tls, peap) = build(dir)?;
        Ok(EapTls {
            dir: dir.to_path_buf(),
            state: RwLock::new(State {
                stamp: Stamp::of(dir),
                tls,
                peap,
            }),
        })
    }

    /// EAP-TLS profile (client certificate requested).
    pub fn tls_config(&self) -> Result<Arc<rustls::ServerConfig>> {
        self.refresh()?;
        Ok(self.read().tls.clone())
    }

    /// PEAP/TTLS profile (server-only TLS).
    pub fn peap_config(&self) -> Result<Arc<rustls::ServerConfig>> {
        self.refresh()?;
        Ok(self.read().peap.clone())
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(|p| p.into_inner())
    }

    /// Rebuild both profiles when the identity files changed on disk.
    fn refresh(&self) -> Result<()> {
        let stamp = Stamp::of(&self.dir);
        if self.read().stamp == stamp {
            return Ok(());
        }
        let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
        // Another session may have rebuilt while this one waited for the lock.
        if state.stamp == stamp {
            return Ok(());
        }
        let before = Stamp::of(&self.dir);
        let (tls, peap) = build(&self.dir)?;
        let after = Stamp::of(&self.dir);
        state.tls = tls;
        state.peap = peap;
        // A file that changed while building leaves the older stamp in place, so
        // the next session rebuilds instead of serving a possibly mixed pair.
        state.stamp = if before == after { after } else { before };
        info!(
            "[*] 802.1X TLS identity reloaded from {}",
            self.dir.display()
        );
        Ok(())
    }
}

/// Build both profiles from the files currently on disk. A CA-issued
/// `server.pem`/`server-key.pem` pair takes precedence over the self-signed
/// identity, which is generated on first use.
fn build(dir: &Path) -> Result<(Arc<rustls::ServerConfig>, Arc<rustls::ServerConfig>)> {
    let issued_cert = dir.join("server.pem");
    let issued_key = dir.join("server-key.pem");
    let (cert_path, key_path) = if issued_cert.is_file() && issued_key.is_file() {
        (issued_cert, issued_key)
    } else {
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        if !cert.is_file() || !key.is_file() {
            generate_identity(&cert, &key)?;
        }
        (cert, key)
    };
    let certs = load_certs(&cert_path)?;
    let key = load_key(&key_path)?;
    let verifier = build_client_verifier(dir)?;

    let mut tls = rustls::ServerConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS12,
        &rustls::version::TLS13,
    ])
    .with_client_cert_verifier(verifier)
    .with_single_cert(certs.clone(), key.clone_key())
    .context("EAP-TLS server config")?;
    // Post-handshake tickets would require an extra EAP round trip after
    // the station's Finished, so none are issued.
    tls.send_tls13_tickets = 0;

    let mut peap = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("PEAP server config")?;
    peap.send_tls13_tickets = 0;

    Ok((Arc::new(tls), Arc::new(peap)))
}

fn build_client_verifier(dir: &Path) -> Result<Arc<dyn ClientCertVerifier>> {
    let ca_path = dir.join("client_ca.pem");
    if ca_path.is_file() {
        let mut roots = RootCertStore::empty();
        for cert in load_certs(&ca_path)? {
            roots
                .add(cert)
                .with_context(|| format!("add CA from {}", ca_path.display()))?;
        }
        let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .context("build EAP-TLS client verifier")?;
        Ok(verifier)
    } else {
        warn!(
            "[!] EAP-TLS: {} not found, accepting any client certificate \
             (identity is still checked against eap_users)",
            ca_path.display()
        );
        Ok(Arc::new(AcceptAnyClientCert))
    }
}

/// Accepts any syntactically valid client certificate without chaining it to a
/// trust anchor. Used until a CA is configured.
#[derive(Debug)]
struct AcceptAnyClientCert;

impl ClientCertVerifier for AcceptAnyClientCert {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algorithms())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        algorithms().supported_schemes()
    }
}

fn algorithms() -> WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

fn generate_identity(cert_path: &Path, key_path: &Path) -> Result<()> {
    let key = rcgen::KeyPair::generate().context("generate EAP TLS key")?;
    let mut params = rcgen::CertificateParams::new(vec!["miniac-eap".to_string()])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "miniac-eap");
    let cert = params.self_signed(&key)?;
    for path in [cert_path, key_path] {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        }
    }
    fs::write(cert_path, cert.pem()).with_context(|| format!("write {}", cert_path.display()))?;
    fs::write(key_path, key.serialize_pem())
        .with_context(|| format!("write {}", key_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod {}", key_path.display()))?;
    }
    Ok(())
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let blocks = pem::parse_many(&data).with_context(|| format!("parse PEM {}", path.display()))?;
    let mut out = Vec::new();
    for block in blocks {
        if block.tag() == "CERTIFICATE" {
            out.push(CertificateDer::from(block.into_contents()));
        }
    }
    if out.is_empty() {
        bail!("no CERTIFICATE block in {}", path.display());
    }
    Ok(out)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    use rustls::pki_types::{PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
    let data = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let blocks = pem::parse_many(&data).with_context(|| format!("parse PEM {}", path.display()))?;
    for block in blocks {
        let tag = block.tag().to_string();
        let der = block.into_contents();
        match tag.as_str() {
            "PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
            "RSA PRIVATE KEY" => return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der))),
            "EC PRIVATE KEY" => return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
            _ => {}
        }
    }
    bail!("no private key block in {}", path.display())
}

/// Path helper kept here so callers do not repeat the convention.
pub fn default_dir() -> PathBuf {
    PathBuf::from("certs/eap")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("miniac-tls-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write a `server.pem`/`server-key.pem` pair, the form `certs.rs` issues.
    fn write_issued_pair(dir: &Path, cn: &str) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let cert = params.self_signed(&key).unwrap();
        fs::write(dir.join("server.pem"), cert.pem()).unwrap();
        fs::write(dir.join("server-key.pem"), key.serialize_pem()).unwrap();
    }

    #[test]
    fn identity_reloads_when_files_change() {
        let dir = temp_dir("reload");
        let tls = EapTls::load_or_create(&dir).unwrap();
        let tls_before = tls.tls_config().unwrap();
        let peap_before = tls.peap_config().unwrap();
        // Unchanged files reuse the profiles that were already built.
        assert!(Arc::ptr_eq(&tls_before, &tls.tls_config().unwrap()));

        write_issued_pair(&dir, "ac.example");

        // The first session after the change rebuilds both profiles.
        let peap_after = tls.peap_config().unwrap();
        assert!(!Arc::ptr_eq(&peap_before, &peap_after));
        let tls_after = tls.tls_config().unwrap();
        assert!(!Arc::ptr_eq(&tls_before, &tls_after));
        // And only once.
        assert!(Arc::ptr_eq(&tls_after, &tls.tls_config().unwrap()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deleted_identity_is_regenerated() {
        let dir = temp_dir("regenerate");
        let tls = EapTls::load_or_create(&dir).unwrap();
        let before = tls.tls_config().unwrap();
        fs::remove_file(dir.join("cert.pem")).unwrap();
        fs::remove_file(dir.join("key.pem")).unwrap();
        assert!(!Arc::ptr_eq(&before, &tls.tls_config().unwrap()));
        assert!(dir.join("cert.pem").is_file() && dir.join("key.pem").is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}
