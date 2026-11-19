//! 802.1X certificate store: local CA, client/server certificate issuance and
//! download.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! X.509 layout follows RFC 5280. Issued certificates and their private keys
//! are kept in `eap_certs`; the CA certificate/key live under `certs/eap/` so
//! they survive restarts. Creating the CA also publishes it as
//! `certs/eap/client_ca.pem`, which `tls.rs` uses to verify EAP-TLS clients.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use rand::Rng;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, SerialNumber,
};
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::db::Db;
use crate::security::creds::{random_p12_password, LEGACY_P12_PASSWORD};

const CA_CERT: &str = "ca.pem";
const CA_KEY: &str = "ca-key.pem";
const CLIENT_CA: &str = "client_ca.pem";
const SERVER_CERT: &str = "server.pem";
const SERVER_KEY: &str = "server-key.pem";

const CA_CN: &str = "miniac EAP CA";
/// Upper bound for issued certificate validity, matching the 10-year CA.
pub const MAX_CERT_DAYS: u32 = 3650;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertKind {
    Client,
    Server,
}

impl CertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CertKind::Client => "client",
            CertKind::Server => "server",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "server" => CertKind::Server,
            _ => CertKind::Client,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CertRecord {
    pub serial: String,
    pub username: String,
    pub email: String,
    pub kind: CertKind,
    pub note: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// SHA-256 of the leaf DER, used to accept/revoke the certificate at
    /// EAP-TLS authentication time.
    pub fingerprint: String,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct IssuedCert {
    pub record: CertRecord,
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Download {
    Certificate,
    Key,
}

/// CA certificate and signing key loaded from `certs/eap/`.
struct Ca {
    cert_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

pub struct CertStore {
    db: Arc<Db>,
    dir: PathBuf,
}

impl CertStore {
    pub fn new(db: Arc<Db>, dir: PathBuf) -> Self {
        CertStore { db, dir }
    }

    pub fn default_dir() -> PathBuf {
        crate::security::tls::default_dir()
    }

    pub fn ca_pem(&self) -> Result<String> {
        Ok(self.load_or_create_ca()?.cert_pem)
    }

    /// Issue a client certificate for an EAP-TLS identity (CN = username).
    pub fn issue_client(
        &self,
        username: &str,
        email: &str,
        days: u32,
        note: &str,
    ) -> Result<IssuedCert> {
        if username.trim().is_empty() {
            bail!("username is required");
        }
        self.issue(
            username.trim(),
            email.trim(),
            CertKind::Client,
            days,
            note,
        )
    }

    /// Issue the AC's own TLS server certificate. When `server.pem` exists,
    /// `tls.rs` uses it in preference to the self-signed fallback and reloads
    /// it for the next EAP session, so no restart is needed.
    pub fn issue_server(&self, hostname: &str, days: u32, note: &str) -> Result<IssuedCert> {
        let name = if hostname.trim().is_empty() {
            "miniac-eap"
        } else {
            hostname.trim()
        };
        let issued = self.issue(name, "", CertKind::Server, days, note)?;
        // Publish the server identity where EapTls looks for it.
        self.write_secret(
            &self.dir.join(SERVER_CERT),
            issued.cert_pem.as_bytes(),
            false,
        )?;
        self.write_secret(&self.dir.join(SERVER_KEY), issued.key_pem.as_bytes(), true)?;
        Ok(issued)
    }

    fn issue(
        &self,
        name: &str,
        email: &str,
        kind: CertKind,
        days: u32,
        note: &str,
    ) -> Result<IssuedCert> {
        if days == 0 || days > MAX_CERT_DAYS {
            bail!("certificate validity must be between 1 and {MAX_CERT_DAYS} days");
        }
        let ca = self.load_or_create_ca()?;
        let created_at = unix_now();
        let expires_at = created_at + i64::from(days) * 86_400;

        let mut serial = [0u8; 16];
        rand::rng().fill_bytes(&mut serial);
        serial[0] &= 0x7f; // keep the DER INTEGER positive
        if serial[0] == 0 {
            serial[0] = 1;
        }
        let serial_hex = hex(&serial);

        let key = KeyPair::generate().context("generate certificate key")?;
        let san: Vec<String> = if kind == CertKind::Server {
            vec![name.to_string(), "miniac-eap".to_string()]
        } else {
            Vec::new()
        };
        let mut params = CertificateParams::new(san).context("certificate parameters")?;
        params.distinguished_name.push(DnType::CommonName, name);
        if !email.is_empty() && kind == CertKind::Client {
            let address = email
                .try_into()
                .map_err(|_| anyhow!("invalid e-mail address"))?;
            params.subject_alt_names.push(SanType::Rfc822Name(address));
        }
        params.serial_number = Some(SerialNumber::from(serial.to_vec()));
        let (y, m, d) = civil_from_days(created_at.div_euclid(86_400));
        params.not_before = rcgen::date_time_ymd(y, m, d);
        let (y, m, d) = civil_from_days(expires_at.div_euclid(86_400));
        params.not_after = rcgen::date_time_ymd(y, m, d);
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![match kind {
            CertKind::Client => ExtendedKeyUsagePurpose::ClientAuth,
            CertKind::Server => ExtendedKeyUsagePurpose::ServerAuth,
        }];

        let cert = params
            .signed_by(&key, &ca.issuer)
            .context("sign certificate")?;
        let fingerprint = sha256_hex(cert.der().as_ref());
        let cert_pem = cert.pem();
        let key_pem = key.serialize_pem();

        {
            let conn = self.db.lock();
            conn.execute(
                "INSERT INTO eap_certs
                    (serial,username,email,kind,cert_pem,key_pem,fingerprint,note,created_at,expires_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    serial_hex,
                    name,
                    email,
                    kind.as_str(),
                    cert_pem,
                    key_pem,
                    fingerprint,
                    note,
                    created_at,
                    expires_at
                ],
            )?;
        }

        Ok(IssuedCert {
            record: CertRecord {
                serial: serial_hex,
                username: name.to_string(),
                email: email.to_string(),
                kind,
                note: note.to_string(),
                created_at,
                expires_at,
                fingerprint,
                revoked_at: None,
            },
            cert_pem,
            key_pem,
        })
    }

    pub fn list(&self) -> Result<Vec<CertRecord>> {
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT serial,username,email,kind,note,created_at,expires_at,fingerprint,revoked_at
             FROM eap_certs ORDER BY created_at DESC, serial",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CertRecord {
                serial: r.get(0)?,
                username: r.get(1)?,
                email: r.get(2)?,
                kind: CertKind::parse(&r.get::<_, String>(3)?),
                note: r.get(4)?,
                created_at: r.get(5)?,
                expires_at: r.get(6)?,
                fingerprint: r.get(7)?,
                revoked_at: r.get(8)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn get(&self, serial: &str) -> Result<Option<IssuedCert>> {
        let conn = self.db.lock();
        let row = conn
            .query_row(
                "SELECT serial,username,email,kind,note,created_at,expires_at,fingerprint,revoked_at,cert_pem,key_pem
                 FROM eap_certs WHERE serial=?1",
                params![serial],
                |r| {
                    Ok(IssuedCert {
                        record: CertRecord {
                            serial: r.get(0)?,
                            username: r.get(1)?,
                            email: r.get(2)?,
                            kind: CertKind::parse(&r.get::<_, String>(3)?),
                            note: r.get(4)?,
                            created_at: r.get(5)?,
                            expires_at: r.get(6)?,
                            fingerprint: r.get(7)?,
                            revoked_at: r.get(8)?,
                        },
                        cert_pem: r.get(9)?,
                        key_pem: r.get(10)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Revoke an issued certificate. Returns false when the serial is unknown
    /// or already revoked.
    pub fn revoke(&self, serial: &str) -> Result<bool> {
        let conn = self.db.lock();
        let n = conn.execute(
            "UPDATE eap_certs SET revoked_at=?1 WHERE serial=?2 AND revoked_at IS NULL",
            params![unix_now(), serial],
        )?;
        Ok(n > 0)
    }

    /// Issued identity for a peer certificate fingerprint: `Some(username)`
    /// only when the certificate was issued here, is not revoked and is still
    /// valid. Unknown fingerprints are rejected so certificates signed by
    /// another CA cannot bypass revocation policy.
    pub fn cert_identity(&self, fingerprint: &str) -> Result<Option<String>> {
        if fingerprint.is_empty() {
            return Ok(None);
        }
        let conn = self.db.lock();
        let row: Option<String> = conn
            .query_row(
                "SELECT username FROM eap_certs \
                 WHERE fingerprint=?1 AND revoked_at IS NULL AND expires_at > ?2",
                params![fingerprint, unix_now()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row)
    }

    /// PEM bytes plus the file name to offer when downloading.
    pub fn download(&self, serial: &str, what: Download) -> Result<(String, Vec<u8>)> {
        let issued = self
            .get(serial)?
            .with_context(|| format!("certificate {serial} not found"))?;
        ensure_usable(&issued)?;
        let (name, body) = match what {
            Download::Certificate => (format!("{}.pem", issued.record.username), issued.cert_pem),
            Download::Key => (
                format!("{}-key.pem", issued.record.username),
                issued.key_pem,
            ),
        };
        Ok((name, body.into_bytes()))
    }

    pub fn download_ca(&self) -> Result<(String, Vec<u8>)> {
        Ok(("miniac-eap-ca.pem".to_string(), self.ca_pem()?.into_bytes()))
    }

    /// Current global import password for PKCS#12 bundles. Bundles are built on
    /// download, so changing this value immediately applies to every
    /// certificate already issued.
    pub fn p12_password(&self) -> Result<String> {
        let conn = self.db.lock();
        let stored: Option<String> = conn
            .query_row(
                "SELECT p12_password FROM dot1x_config WHERE id=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let value = stored.map(|v| v.trim().to_string()).unwrap_or_default();
        if !value.is_empty() && value != LEGACY_P12_PASSWORD {
            return Ok(value);
        }
        // No usable stored password: mint a random one and persist it.
        let password = random_p12_password();
        conn.execute(
            "UPDATE dot1x_config SET p12_password=?1 WHERE id=1",
            params![password],
        )?;
        Ok(password)
    }

    /// Build the PKCS#12 bundle handed to end users: leaf certificate, its
    /// private key and the issuing CA. It carries the current workspace-wide
    /// import password (see [`Self::p12_password`]); access to the file is
    /// controlled by the share link.
    pub fn bundle(&self, serial: &str) -> Result<(String, Vec<u8>)> {
        let issued = self
            .get(serial)?
            .with_context(|| format!("certificate {serial} not found"))?;
        ensure_usable(&issued)?;
        let leaf = pem_first_der(&issued.cert_pem)?;
        let ca = pem_first_der(&self.ca_pem()?)?;
        let key = KeyPair::from_pem(&issued.key_pem)
            .context("parse certificate key")?
            .serialize_der();
        let password = self.p12_password()?;
        let pfx = p12::PFX::new(&leaf, &key, Some(&ca), &password, &issued.record.username)
            .context("build PKCS#12 bundle")?;
        Ok((format!("{}.p12", issued.record.username), pfx.to_der()))
    }

    fn load_or_create_ca(&self) -> Result<Ca> {
        let cert_path = self.dir.join(CA_CERT);
        let key_path = self.dir.join(CA_KEY);
        if cert_path.is_file() && key_path.is_file() {
            let cert_pem = fs::read_to_string(&cert_path)
                .with_context(|| format!("read {}", cert_path.display()))?;
            let key_pem = fs::read_to_string(&key_path)
                .with_context(|| format!("read {}", key_path.display()))?;
            let key = KeyPair::from_pem(&key_pem).context("parse CA key")?;
            // The issuer parameters are reconstructed from the fixed CA profile
            // so no X.509 parser dependency is needed; the DN and key identifier
            // method must match how the CA was created below.
            let issuer = Issuer::new(ca_params()?, key);
            self.publish_client_ca(&cert_pem)?;
            return Ok(Ca { cert_pem, issuer });
        }

        let key = KeyPair::generate().context("generate CA key")?;
        let mut params = ca_params()?;
        let mut serial = [0u8; 16];
        rand::rng().fill_bytes(&mut serial);
        serial[0] = (serial[0] & 0x7f) | 1;
        params.serial_number = Some(SerialNumber::from(serial.to_vec()));
        let today = unix_now().div_euclid(86_400);
        let (y, m, d) = civil_from_days(today);
        params.not_before = rcgen::date_time_ymd(y, m, d);
        let (y, m, d) = civil_from_days(today + 3650);
        params.not_after = rcgen::date_time_ymd(y, m, d);
        let cert = params.self_signed(&key).context("create CA certificate")?;
        let cert_pem = cert.pem();

        self.write_secret(&cert_path, cert_pem.as_bytes(), false)?;
        self.write_secret(&key_path, key.serialize_pem().as_bytes(), true)?;
        self.publish_client_ca(&cert_pem)?;

        let issuer = Issuer::new(ca_params()?, key);
        Ok(Ca { cert_pem, issuer })
    }

    /// Keep `client_ca.pem` in sync with the issuing CA (RFC 5281/5216 trust
    /// anchor for EAP-TLS clients).
    fn publish_client_ca(&self, cert_pem: &str) -> Result<()> {
        self.write_secret(&self.dir.join(CLIENT_CA), cert_pem.as_bytes(), false)
    }

    fn write_secret(&self, path: &Path, data: &[u8], private: bool) -> Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
        }
        fs::write(path, data).with_context(|| format!("write {}", path.display()))?;
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("chmod {}", path.display()))?;
        }
        Ok(())
    }
}

/// Refuse to hand out material for a revoked or expired certificate.
fn ensure_usable(issued: &IssuedCert) -> Result<()> {
    if issued.record.revoked_at.is_some() {
        bail!("certificate {} is revoked", issued.record.serial);
    }
    if issued.record.expires_at <= unix_now() {
        bail!("certificate {} is expired", issued.record.serial);
    }
    Ok(())
}

fn ca_params() -> Result<CertificateParams> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(DnType::CommonName, CA_CN);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(params)
}

pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// First certificate in a PEM document, as DER.
fn pem_first_der(text: &str) -> Result<Vec<u8>> {
    let block = pem::parse(text).context("parse PEM certificate")?;
    Ok(block.contents().to_vec())
}

/// Days since the Unix epoch to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u8, d as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(db: &Arc<Db>, dir: &Path) -> CertStore {
        CertStore::new(db.clone(), dir.to_path_buf())
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "miniac-certs-{}-{}-{tag}",
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn issues_lists_and_downloads_client_cert() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let dir = temp_dir("client");
        let certs = store(&db, &dir);

        let issued = certs
            .issue_client("alice", "alice@example.com", 365, "laptop")
            .unwrap();
        assert!(issued.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(issued.key_pem.contains("PRIVATE KEY"));
        assert_eq!(issued.record.kind, CertKind::Client);
        assert_eq!(issued.record.email, "alice@example.com");
        assert_eq!(issued.record.fingerprint.len(), 64);
        let identity = certs.cert_identity(&issued.record.fingerprint).unwrap();
        assert_eq!(identity.as_deref(), Some("alice"));
        assert!(dir.join(CA_CERT).is_file());
        assert!(dir.join(CA_KEY).is_file());
        assert!(dir.join(CLIENT_CA).is_file());

        let list = certs.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].username, "alice");

        let (name, cert) = certs
            .download(&issued.record.serial, Download::Certificate)
            .unwrap();
        assert_eq!(name, "alice.pem");
        assert_eq!(cert, issued.cert_pem.as_bytes());
        let (name, key) = certs
            .download(&issued.record.serial, Download::Key)
            .unwrap();
        assert_eq!(name, "alice-key.pem");
        assert_eq!(key, issued.key_pem.as_bytes());

        let (ca_name, ca) = certs.download_ca().unwrap();
        assert_eq!(ca_name, "miniac-eap-ca.pem");
        assert!(String::from_utf8(ca).unwrap().contains("BEGIN CERTIFICATE"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ca_survives_reload_and_signs_again() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let dir = temp_dir("reload");
        let first = store(&db, &dir).issue_client("alice", "", 30, "").unwrap();
        let ca_before = fs::read_to_string(dir.join(CA_CERT)).unwrap();

        // A fresh store (same files and DB) must reuse the CA, not regenerate it.
        let certs = store(&db, &dir);
        let second = certs.issue_client("bob", "", 30, "").unwrap();
        assert_eq!(fs::read_to_string(dir.join(CA_CERT)).unwrap(), ca_before);
        assert_ne!(first.record.serial, second.record.serial);
        assert_eq!(certs.list().unwrap().len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revocation_and_bundle() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let dir = temp_dir("revoke");
        let certs = store(&db, &dir);
        let issued = certs.issue_client("carol", "", 30, "").unwrap();

        assert!(certs
            .cert_identity(&issued.record.fingerprint)
            .unwrap()
            .is_some());
        assert!(
            certs.cert_identity("deadbeef").unwrap().is_none(),
            "unissued cert"
        );

        // The bundle carries the leaf, key and CA, protected by a fixed password.
        let password = certs.p12_password().unwrap();
        assert!(!password.is_empty());
        assert_ne!(password, LEGACY_P12_PASSWORD);
        let (name, p12) = certs.bundle(&issued.record.serial).unwrap();
        assert_eq!(name, "carol.p12");
        assert_eq!(p12.first(), Some(&0x30));
        let parsed = p12::PFX::parse(&p12).unwrap();
        let bags = parsed.bags(&password).unwrap();
        assert!(bags.len() >= 2);

        assert!(certs.revoke(&issued.record.serial).unwrap());
        assert!(certs
            .cert_identity(&issued.record.fingerprint)
            .unwrap()
            .is_none());
        assert!(
            !certs.revoke(&issued.record.serial).unwrap(),
            "already revoked"
        );
        // Revoked material is no longer downloadable or bundleable.
        assert!(certs.bundle(&issued.record.serial).is_err());
        assert!(certs
            .download(&issued.record.serial, Download::Certificate)
            .is_err());
        assert!(certs
            .download(&issued.record.serial, Download::Key)
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn certificate_days_are_bounded() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let dir = temp_dir("days");
        let certs = store(&db, &dir);
        assert!(certs.issue_client("eve", "", 0, "").is_err());
        assert!(certs.issue_client("eve", "", MAX_CERT_DAYS + 1, "").is_err());
        assert!(certs.issue_client("eve", "", MAX_CERT_DAYS, "").is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn changing_p12_password_applies_to_issued_certs() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let dir = temp_dir("p12pw");
        let certs = store(&db, &dir);
        let issued = certs.issue_client("dave", "", 30, "").unwrap();
        let initial = certs.p12_password().unwrap();
        assert!(!initial.is_empty());
        assert_ne!(initial, LEGACY_P12_PASSWORD);

        let dot1x = crate::security::creds::Dot1xStore::new(db.clone());
        let mut cfg = dot1x.config().unwrap();
        cfg.p12_password = "newpass".into();
        dot1x.set_config(&cfg).unwrap();

        // Bundles are generated on download, so the already-issued certificate
        // is re-wrapped with the new password without any per-cert update.
        assert_eq!(certs.p12_password().unwrap(), "newpass");
        let (_, p12) = certs.bundle(&issued.record.serial).unwrap();
        let parsed = p12::PFX::parse(&p12).unwrap();
        assert!(parsed.verify_mac("newpass"));
        assert!(!parsed.verify_mac(&initial));
        assert!(parsed.bags("newpass").is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_cert_is_published_for_eap_tls() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let dir = temp_dir("server");
        let certs = store(&db, &dir);
        let issued = certs.issue_server("ac.example", 365, "").unwrap();
        assert_eq!(issued.record.kind, CertKind::Server);
        assert!(dir.join(SERVER_CERT).is_file());
        assert!(dir.join(SERVER_KEY).is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join(SERVER_KEY))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn civil_date_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }
}
