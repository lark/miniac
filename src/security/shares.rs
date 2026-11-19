//! Certificate distribution shares: unguessable link token, optional PIN,
//! expiry and a short-lived download session.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! Only hashes of the token, PIN and session are persisted. The PIN is a
//! six-digit code verified with PBKDF2-HMAC-SHA256 and a per-share salt.

use std::sync::Arc;

use anyhow::{Context, Result};
use rand::{Rng, RngExt};
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::db::Db;
use crate::security::certs::{sha256_hex, unix_now};

/// Default lifetime of a share link.
pub const DEFAULT_TTL: i64 = 24 * 3600;
/// Default number of wrong PIN attempts before the share is locked.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 5;
/// Lifetime of the cookie issued after a successful PIN unlock.
pub const SESSION_TTL: i64 = 600;

const PBKDF2_ITERATIONS: u32 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareMode {
    /// Admin is present: short-lived, one-shot, no PIN.
    Present,
    /// Admin is not present: optional PIN, configurable TTL and attempts.
    Remote,
}

impl ShareMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ShareMode::Present => "present",
            ShareMode::Remote => "remote",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "present" => Some(ShareMode::Present),
            "remote" => Some(ShareMode::Remote),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShareRecord {
    pub id: String,
    pub serial: String,
    pub username: String,
    pub mode: ShareMode,
    pub has_pin: bool,
    pub attempts: u32,
    pub max_attempts: u32,
    pub expires_at: i64,
    pub created_at: i64,
    pub revoked: bool,
    pub downloads: u32,
    pub last_download_at: Option<i64>,
}

#[derive(Debug)]
pub struct CreatedShare {
    pub record: ShareRecord,
    /// Plain URL token; only its hash is stored.
    pub token: String,
    /// Plain six-digit PIN for remote shares.
    pub pin: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Unlock {
    /// A download session token was issued.
    Session(String),
    WrongPin {
        attempts_left: u32,
    },
    Locked,
    /// Past its expiry or revoked: either way the link is no longer usable.
    Expired,
    NotFound,
}

pub struct ShareStore {
    db: Arc<Db>,
}

impl ShareStore {
    pub fn new(db: Arc<Db>) -> Self {
        ShareStore { db }
    }

    /// Create a share for an issued certificate. `ttl_seconds` and
    /// `max_attempts` are clamped to sane values.
    pub fn create(
        &self,
        serial: &str,
        mode: ShareMode,
        ttl_seconds: i64,
        max_attempts: u32,
    ) -> Result<CreatedShare> {
        let now = unix_now();
        let ttl = ttl_seconds.clamp(60, 30 * 24 * 3600);
        let attempts = max_attempts.clamp(1, 20);

        let mut token_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut token_bytes);
        let token = hex(&token_bytes);

        let pin = match mode {
            ShareMode::Present => None,
            ShareMode::Remote => Some(format!("{:06}", rand::rng().random_range(0..1_000_000))),
        };
        let mut salt_bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut salt_bytes);
        let salt = hex(&salt_bytes);
        let pin_hash = pin
            .as_deref()
            .map(|p| pbkdf2_hex(p.as_bytes(), salt.as_bytes()))
            .unwrap_or_default();

        let mut id_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut id_bytes);
        let id = hex(&id_bytes);

        let (username, revoked_at, expires_at): (String, Option<i64>, i64) = {
            let conn = self.db.lock();
            conn.query_row(
                "SELECT username, revoked_at, expires_at FROM eap_certs WHERE serial=?1",
                params![serial],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .with_context(|| format!("certificate {serial} not found"))?
        };
        if revoked_at.is_some() {
            anyhow::bail!("certificate {serial} is revoked");
        }
        if expires_at <= now {
            anyhow::bail!("certificate {serial} is expired");
        }

        {
            let conn = self.db.lock();
            conn.execute(
                "INSERT INTO cert_shares
                    (id,serial,token_hash,mode,pin_hash,pin_salt,attempts,max_attempts,
                     expires_at,created_at)
                 VALUES (?1,?2,?3,?4,?5,?6,0,?7,?8,?9)",
                params![
                    id,
                    serial,
                    sha256_hex(token.as_bytes()),
                    mode.as_str(),
                    pin_hash,
                    salt,
                    attempts,
                    now + ttl,
                    now
                ],
            )?;
        }

        Ok(CreatedShare {
            record: ShareRecord {
                id,
                serial: serial.to_string(),
                username,
                mode,
                has_pin: pin.is_some(),
                attempts: 0,
                max_attempts: attempts,
                expires_at: now + ttl,
                created_at: now,
                revoked: false,
                downloads: 0,
                last_download_at: None,
            },
            token,
            pin,
        })
    }

    pub fn list(&self) -> Result<Vec<ShareRecord>> {
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT s.id,s.serial,c.username,s.mode,s.pin_hash<>'',s.attempts,s.max_attempts,
                    s.expires_at,s.created_at,s.revoked,s.downloads,s.last_download_at
             FROM cert_shares s LEFT JOIN eap_certs c ON c.serial=s.serial
             ORDER BY s.created_at DESC, s.id",
        )?;
        let rows = stmt.query_map([], row_to_record)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn revoke(&self, id: &str) -> Result<bool> {
        let conn = self.db.lock();
        let n = conn.execute(
            "UPDATE cert_shares SET revoked=1 WHERE id=?1 AND revoked=0",
            params![id],
        )?;
        Ok(n > 0)
    }

    pub fn find_by_token(&self, token: &str) -> Result<Option<ShareRecord>> {
        let conn = self.db.lock();
        Ok(conn
            .query_row(
                "SELECT s.id,s.serial,c.username,s.mode,s.pin_hash<>'',s.attempts,s.max_attempts,
                        s.expires_at,s.created_at,s.revoked,s.downloads,s.last_download_at
                 FROM cert_shares s LEFT JOIN eap_certs c ON c.serial=s.serial
                 WHERE s.token_hash=?1",
                params![sha256_hex(token.as_bytes())],
                row_to_record,
            )
            .optional()?)
    }

    /// Verify the PIN (if any) and issue a download session.
    pub fn unlock(&self, token: &str, pin: &str) -> Result<Unlock> {
        let conn = self.db.lock();
        let row = conn
            .query_row(
                "SELECT id,pin_hash,pin_salt,attempts,max_attempts,expires_at,revoked
                 FROM cert_shares WHERE token_hash=?1",
                params![sha256_hex(token.as_bytes())],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, u32>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, bool>(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, pin_hash, salt, attempts, max_attempts, expires_at, revoked)) = row else {
            return Ok(Unlock::NotFound);
        };
        if revoked || expires_at <= unix_now() {
            return Ok(Unlock::Expired);
        }
        if attempts >= max_attempts {
            return Ok(Unlock::Locked);
        }
        if !pin_hash.is_empty() {
            let candidate = pbkdf2_hex(pin.trim().as_bytes(), salt.as_bytes());
            if !constant_time_eq(candidate.as_bytes(), pin_hash.as_bytes()) {
                // Count the attempt in the UPDATE itself so concurrent guesses
                // cannot exceed the budget.
                let counted = conn.execute(
                    "UPDATE cert_shares SET attempts=attempts+1 \
                     WHERE id=?1 AND attempts<max_attempts",
                    params![id],
                )?;
                let left = max_attempts.saturating_sub(attempts + 1);
                return Ok(if counted == 0 || left == 0 {
                    Unlock::Locked
                } else {
                    Unlock::WrongPin {
                        attempts_left: left,
                    }
                });
            }
        }

        let mut session = [0u8; 32];
        rand::rng().fill_bytes(&mut session);
        let session = hex(&session);
        conn.execute(
            "UPDATE cert_shares SET session_hash=?1, session_expires_at=?2 WHERE id=?3",
            params![sha256_hex(session.as_bytes()), unix_now() + SESSION_TTL, id],
        )?;
        Ok(Unlock::Session(session))
    }

    /// Validate a download session cookie for a share.
    pub fn check_session(&self, token: &str, session: &str) -> Result<Option<ShareRecord>> {
        let Some(record) = self.find_by_token(token)? else {
            return Ok(None);
        };
        if record.revoked || record.expires_at <= unix_now() {
            return Ok(None);
        }
        let conn = self.db.lock();
        let ok: bool = conn
            .query_row(
                "SELECT session_hash=?1 AND session_expires_at>?2 FROM cert_shares WHERE id=?3",
                params![sha256_hex(session.as_bytes()), unix_now(), record.id],
                |r| r.get(0),
            )
            .unwrap_or(false);
        Ok(ok.then_some(record))
    }

    /// Record a successful bundle download.
    pub fn record_download(&self, id: &str) -> Result<()> {
        let conn = self.db.lock();
        conn.execute(
            "UPDATE cert_shares SET downloads=downloads+1, last_download_at=?1 WHERE id=?2",
            params![unix_now(), id],
        )?;
        Ok(())
    }
}

fn row_to_record(r: &rusqlite::Row<'_>) -> rusqlite::Result<ShareRecord> {
    let mode_s: String = r.get(3)?;
    let mode = ShareMode::parse(&mode_s).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid share mode '{mode_s}'"),
            )),
        )
    })?;
    Ok(ShareRecord {
        id: r.get(0)?,
        serial: r.get(1)?,
        username: r.get(2).unwrap_or_default(),
        mode,
        has_pin: r.get(4)?,
        attempts: r.get(5)?,
        max_attempts: r.get(6)?,
        expires_at: r.get(7)?,
        created_at: r.get(8)?,
        revoked: r.get(9)?,
        downloads: r.get(10)?,
        last_download_at: r.get(11)?,
    })
}

fn pbkdf2_hex(password: &[u8], salt: &[u8]) -> String {
    hex(&pbkdf2_sha256(password, salt, PBKDF2_ITERATIONS))
}

/// PBKDF2-HMAC-SHA256 with a 32-byte output (one block).
fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut block = salt.to_vec();
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= b;
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let mut ipad = [0x36u8; BLOCK];
    for (p, b) in ipad.iter_mut().zip(k.iter()) {
        *p ^= b;
    }
    inner.update(ipad);
    inner.update(data);
    let inner = inner.finalize();

    let mut outer = Sha256::new();
    let mut opad = [0x5cu8; BLOCK];
    for (p, b) in opad.iter_mut().zip(k.iter()) {
        *p ^= b;
    }
    outer.update(opad);
    outer.update(inner);
    outer.finalize().into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::certs::CertStore;

    fn setup(tag: &str) -> (ShareStore, CertStore, std::path::PathBuf, String) {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let dir = std::env::temp_dir().join(format!(
            "miniac-shares-{}-{}-{tag}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let certs = CertStore::new(db.clone(), dir.clone());
        let issued = certs.issue_client("alice", "", 30, "").unwrap();
        (ShareStore::new(db), certs, dir, issued.record.serial)
    }

    #[test]
    fn present_share_downloads_without_pin() {
        let (shares, _certs, dir, serial) = setup("present");
        let created = shares.create(&serial, ShareMode::Present, 600, 5).unwrap();
        assert!(created.pin.is_none());
        assert!(!created.record.has_pin);

        let rec = shares.find_by_token(&created.token).unwrap().unwrap();
        assert_eq!(rec.serial, serial);

        let session = match shares.unlock(&created.token, "").unwrap() {
            Unlock::Session(s) => s,
            other => panic!("unexpected {other:?}"),
        };
        assert!(shares
            .check_session(&created.token, &session)
            .unwrap()
            .is_some());
        assert!(shares
            .check_session(&created.token, "wrong")
            .unwrap()
            .is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_share_enforces_pin_and_attempts() {
        let (shares, _certs, dir, serial) = setup("remote");
        let created = shares.create(&serial, ShareMode::Remote, 600, 3).unwrap();
        let pin = created.pin.clone().unwrap();
        assert_eq!(pin.len(), 6);

        assert_eq!(
            shares.unlock(&created.token, "000000").unwrap(),
            Unlock::WrongPin { attempts_left: 2 }
        );
        assert_eq!(
            shares.unlock(&created.token, "000000").unwrap(),
            Unlock::WrongPin { attempts_left: 1 }
        );
        assert_eq!(
            shares.unlock(&created.token, "000000").unwrap(),
            Unlock::Locked
        );

        // A correct PIN no longer helps after the attempt budget is exhausted.
        assert_eq!(shares.unlock(&created.token, &pin).unwrap(), Unlock::Locked);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoked_and_expired_shares_are_rejected() {
        let (shares, _certs, dir, serial) = setup("revoked");
        let created = shares.create(&serial, ShareMode::Present, 600, 5).unwrap();
        assert!(shares.revoke(&created.record.id).unwrap());
        assert_eq!(shares.unlock(&created.token, "").unwrap(), Unlock::Expired);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pbkdf2_matches_known_vector() {
        // RFC 6070-style vector for PBKDF2-HMAC-SHA256.
        let out = pbkdf2_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex(&out).to_lowercase(),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }
}
