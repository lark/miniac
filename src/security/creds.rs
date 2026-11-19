//! 802.1X configuration and built-in EAP credential storage.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! The RADIUS authenticator reads this profile on every request, so web edits
//! to the provider, method, secret or per-SSID overrides apply to the next EAP
//! conversation without restarting the AC.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::Result;
use rand::RngExt;
use rusqlite::{params, OptionalExtension};

use crate::db::Db;
use crate::security::mschap;

/// Who answers the EAP conversation for a given SSID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    /// The AC terminates EAP itself (PEAPv0/MS-CHAPv2, EAP-TLS or
    /// EAP-TTLS/MS-CHAPv2).
    Builtin,
    /// The AC proxies RADIUS to an upstream server.
    External,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Builtin => "builtin",
            Provider::External => "external",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "builtin" => Some(Provider::Builtin),
            "external" => Some(Provider::External),
            _ => None,
        }
    }
}

/// Built-in EAP method offered to the station.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EapKind {
    Peap,
    Ttls,
    Tls,
}

impl EapKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EapKind::Peap => "peap",
            EapKind::Ttls => "ttls",
            EapKind::Tls => "tls",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "peap" => Some(EapKind::Peap),
            "ttls" => Some(EapKind::Ttls),
            "tls" => Some(EapKind::Tls),
            _ => None,
        }
    }
}

/// Legacy hard-coded import password; rotated to a random value on startup.
pub const LEGACY_P12_PASSWORD: &str = "miniac";

/// Generate a fresh random PKCS#12 import password for a new installation.
pub fn random_p12_password() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut rng = rand::rng();
    (0..12)
        .map(|_| CHARS[rng.random_range(0..CHARS.len())] as char)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dot1xConfig {
    pub enabled: bool,
    pub listen_port: u16,
    /// AC address the RADIUS listener binds to; empty binds every interface.
    pub server_ip: String,
    pub shared_secret: String,
    pub provider: Provider,
    pub method: EapKind,
    pub upstream_addr: String,
    pub upstream_secret: String,
    /// Single import password for every distributed PKCS#12 bundle.
    pub p12_password: String,
}

impl Default for Dot1xConfig {
    fn default() -> Self {
        Dot1xConfig {
            enabled: false,
            listen_port: 1812,
            server_ip: String::new(),
            shared_secret: String::new(),
            provider: Provider::Builtin,
            method: EapKind::Peap,
            upstream_addr: String::new(),
            upstream_secret: String::new(),
            p12_password: String::new(),
        }
    }
}

impl Dot1xConfig {
    /// RADIUS listen address. A configured `server_ip` pins the listener to one
    /// AC address; an empty or unparsable value binds every interface.
    pub fn listen_addr(&self) -> SocketAddr {
        let ip = self
            .server_ip
            .trim()
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        SocketAddr::new(ip, self.listen_port)
    }
}

/// Per-SSID policy resolved from `dot1x_ssid` over `dot1x_config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsidPolicy {
    pub provider: Provider,
    pub method: EapKind,
    pub upstream_addr: String,
    pub upstream_secret: String,
}

fn invalid_enum(col: usize, value: &str, what: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        col,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid {what} '{value}'"),
        )),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsidOverride {
    pub ssid: String,
    pub provider: Option<String>,
    pub method: Option<String>,
    pub upstream_addr: Option<String>,
    pub upstream_secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapUser {
    pub username: String,
    pub nt_hash: Option<[u8; 16]>,
    pub allow_tls: bool,
    pub enabled: bool,
    pub note: String,
}

impl Dot1xConfig {
    pub fn policy_for(&self, override_row: Option<&SsidOverride>) -> SsidPolicy {
        let mut policy = SsidPolicy {
            provider: self.provider,
            method: self.method,
            upstream_addr: self.upstream_addr.clone(),
            upstream_secret: self.upstream_secret.clone(),
        };
        if let Some(o) = override_row {
            if let Some(p) = &o.provider {
                if let Some(provider) = Provider::parse(p) {
                    policy.provider = provider;
                }
            }
            if let Some(m) = &o.method {
                if let Some(method) = EapKind::parse(m) {
                    policy.method = method;
                }
            }
            if let Some(a) = &o.upstream_addr {
                policy.upstream_addr = a.clone();
            }
            if let Some(s) = &o.upstream_secret {
                policy.upstream_secret = s.clone();
            }
        }
        policy
    }
}

/// Operations over the 802.1X tables.
pub struct Dot1xStore {
    db: Arc<Db>,
}

impl Dot1xStore {
    pub fn new(db: Arc<Db>) -> Self {
        let store = Dot1xStore { db };
        if let Err(e) = store.ensure_p12_password() {
            tracing::warn!("cannot initialize PKCS#12 import password: {e}");
        }
        store
    }

    /// Replace an empty or legacy default PKCS#12 password with a random one.
    fn ensure_p12_password(&self) -> Result<()> {
        let conn = self.db.lock();
        let stored: String = conn.query_row(
            "SELECT p12_password FROM dot1x_config WHERE id=1",
            [],
            |r| r.get(0),
        )?;
        if stored.trim().is_empty() || stored == LEGACY_P12_PASSWORD {
            let password = random_p12_password();
            conn.execute(
                "UPDATE dot1x_config SET p12_password=?1 WHERE id=1",
                params![password],
            )?;
        }
        Ok(())
    }

    pub fn config(&self) -> Result<Dot1xConfig> {
        self.ensure_p12_password()?;
        let conn = self.db.lock();
        let mut cfg = conn.query_row(
            "SELECT enabled,listen_port,server_ip,shared_secret,provider,method, \
                    upstream_addr,upstream_secret,p12_password
             FROM dot1x_config WHERE id=1",
            [],
            |r| {
                let provider_s: String = r.get(4)?;
                let method_s: String = r.get(5)?;
                Ok(Dot1xConfig {
                    enabled: r.get::<_, i64>(0)? != 0,
                    listen_port: r.get::<_, i64>(1)? as u16,
                    server_ip: r.get(2)?,
                    shared_secret: r.get(3)?,
                    provider: Provider::parse(&provider_s).ok_or_else(|| {
                        invalid_enum(4, &provider_s, "provider")
                    })?,
                    method: EapKind::parse(&method_s).ok_or_else(|| {
                        invalid_enum(5, &method_s, "method")
                    })?,
                    upstream_addr: r.get(6)?,
                    upstream_secret: r.get(7)?,
                    p12_password: r.get::<_, String>(8)?,
                })
            },
        )?;
        Ok(cfg)
    }

    pub fn set_config(&self, cfg: &Dot1xConfig) -> Result<()> {
        let generated;
        let p12_password = if cfg.p12_password.trim().is_empty() {
            generated = random_p12_password();
            generated.as_str()
        } else {
            cfg.p12_password.trim()
        };
        let conn = self.db.lock();
        conn.execute(
            "UPDATE dot1x_config SET enabled=?2, listen_port=?3, server_ip=?4, \
                    shared_secret=?5, provider=?6, method=?7, upstream_addr=?8, \
                    upstream_secret=?9, p12_password=?10 WHERE id=1",
            params![
                1,
                cfg.enabled as i64,
                cfg.listen_port as i64,
                cfg.server_ip,
                cfg.shared_secret,
                cfg.provider.as_str(),
                cfg.method.as_str(),
                cfg.upstream_addr,
                cfg.upstream_secret,
                p12_password,
            ],
        )?;
        Ok(())
    }

    pub fn ssid_override(&self, ssid: &str) -> Result<Option<SsidOverride>> {
        let conn = self.db.lock();
        let row = conn
            .query_row(
                "SELECT ssid,provider,method,upstream_addr,upstream_secret \
                 FROM dot1x_ssid WHERE ssid=?1",
                params![ssid],
                |r| {
                    Ok(SsidOverride {
                        ssid: r.get(0)?,
                        provider: r.get(1)?,
                        method: r.get(2)?,
                        upstream_addr: r.get(3)?,
                        upstream_secret: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn upsert_ssid(&self, o: &SsidOverride) -> Result<()> {
        let conn = self.db.lock();
        conn.execute(
            "INSERT INTO dot1x_ssid (ssid,provider,method,upstream_addr,upstream_secret) \
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(ssid) DO UPDATE SET provider=?2, method=?3, \
                 upstream_addr=?4, upstream_secret=?5",
            params![
                o.ssid,
                o.provider,
                o.method,
                o.upstream_addr,
                o.upstream_secret
            ],
        )?;
        Ok(())
    }

    pub fn delete_ssid(&self, ssid: &str) -> Result<()> {
        let conn = self.db.lock();
        conn.execute("DELETE FROM dot1x_ssid WHERE ssid=?1", params![ssid])?;
        Ok(())
    }

    pub fn list_ssids(&self) -> Result<Vec<SsidOverride>> {
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT ssid,provider,method,upstream_addr,upstream_secret \
             FROM dot1x_ssid ORDER BY ssid",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(SsidOverride {
                ssid: r.get(0)?,
                provider: r.get(1)?,
                method: r.get(2)?,
                upstream_addr: r.get(3)?,
                upstream_secret: r.get(4)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    /// Insert or update a user. `password` is hashed into the NT hash; passing
    /// `None` keeps the existing hash (used when only flags change).
    pub fn upsert_user(
        &self,
        username: &str,
        password: Option<&str>,
        allow_tls: bool,
        enabled: bool,
        note: &str,
    ) -> Result<()> {
        let conn = self.db.lock();
        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT nt_hash FROM eap_users WHERE username=?1",
                params![username],
                |r| r.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten();
        let hash: Option<Vec<u8>> = match password {
            Some(p) if !p.is_empty() => Some(mschap::nt_hash(p).to_vec()),
            _ => existing,
        };
        conn.execute(
            "INSERT INTO eap_users (username,nt_hash,allow_tls,enabled,note,updated_at) \
             VALUES (?1,?2,?3,?4,?5,strftime('%s','now'))
             ON CONFLICT(username) DO UPDATE SET nt_hash=?2, allow_tls=?3, \
                 enabled=?4, note=?5, updated_at=strftime('%s','now')",
            params![username, hash, allow_tls as i64, enabled as i64, note],
        )?;
        Ok(())
    }

    pub fn user(&self, username: &str) -> Result<Option<EapUser>> {
        let conn = self.db.lock();
        let row = conn
            .query_row(
                "SELECT username,nt_hash,allow_tls,enabled,note FROM eap_users WHERE username=?1",
                params![username],
                |r| {
                    let blob: Option<Vec<u8>> = r.get(1)?;
                    let nt_hash = blob.and_then(|b| {
                        if b.len() == 16 {
                            let mut h = [0u8; 16];
                            h.copy_from_slice(&b);
                            Some(h)
                        } else {
                            None
                        }
                    });
                    Ok(EapUser {
                        username: r.get(0)?,
                        nt_hash,
                        allow_tls: r.get::<_, i64>(2)? != 0,
                        enabled: r.get::<_, i64>(3)? != 0,
                        note: r.get(4)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_users(&self) -> Result<Vec<EapUser>> {
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT username,nt_hash,allow_tls,enabled,note FROM eap_users ORDER BY username",
        )?;
        let rows = stmt.query_map([], |r| {
            let blob: Option<Vec<u8>> = r.get(1)?;
            let nt_hash = blob.and_then(|b| {
                if b.len() == 16 {
                    let mut h = [0u8; 16];
                    h.copy_from_slice(&b);
                    Some(h)
                } else {
                    None
                }
            });
            Ok(EapUser {
                username: r.get(0)?,
                nt_hash,
                allow_tls: r.get::<_, i64>(2)? != 0,
                enabled: r.get::<_, i64>(3)? != 0,
                note: r.get(4)?,
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
    }

    pub fn delete_user(&self, username: &str) -> Result<()> {
        let conn = self.db.lock();
        conn.execute("DELETE FROM eap_users WHERE username=?1", params![username])?;
        Ok(())
    }

    /// Check a plaintext password against the stored NT hash.
    pub fn verify_password(&self, username: &str, password: &str) -> Result<bool> {
        let Some(user) = self.user(username)? else {
            return Ok(false);
        };
        if !user.enabled {
            return Ok(false);
        }
        let Some(hash) = user.nt_hash else {
            return Ok(false);
        };
        Ok(constant_time_eq(&hash, &mschap::nt_hash(password)))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_addr_follows_server_ip() {
        let mut cfg = Dot1xConfig::default();
        assert_eq!(cfg.listen_addr().ip().to_string(), "0.0.0.0");
        cfg.server_ip = "192.168.5.1".into();
        assert_eq!(cfg.listen_addr().to_string(), "192.168.5.1:1812");
        // An unparsable value falls back to every interface instead of failing.
        cfg.server_ip = "not-an-ip".into();
        assert_eq!(cfg.listen_addr().ip().to_string(), "0.0.0.0");
    }

    #[test]
    fn config_roundtrip_and_ssid_policy() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let store = Dot1xStore::new(db);
        let mut cfg = store.config().unwrap();
        assert_eq!(cfg.provider, Provider::Builtin);
        assert_eq!(cfg.method, EapKind::Peap);
        assert_eq!(cfg.listen_port, 1812);
        assert!(!cfg.p12_password.is_empty());
        assert_ne!(cfg.p12_password, LEGACY_P12_PASSWORD);
        cfg.enabled = true;
        cfg.shared_secret = "s3cret".into();
        cfg.provider = Provider::External;
        cfg.upstream_addr = "10.0.0.9:1812".into();
        store.set_config(&cfg).unwrap();
        assert_eq!(store.config().unwrap(), cfg);

        store
            .upsert_ssid(&SsidOverride {
                ssid: "guest".into(),
                provider: Some("builtin".into()),
                method: Some("tls".into()),
                upstream_addr: None,
                upstream_secret: None,
            })
            .unwrap();
        let policy = cfg.policy_for(store.ssid_override("guest").unwrap().as_ref());
        assert_eq!(policy.provider, Provider::Builtin);
        assert_eq!(policy.method, EapKind::Tls);
        // Upstream address inherits the global value.
        assert_eq!(policy.upstream_addr, "10.0.0.9:1812");
    }

    #[test]
    fn user_password_verification() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let store = Dot1xStore::new(db);
        store
            .upsert_user("alice", Some("pass"), false, true, "")
            .unwrap();
        assert!(store.verify_password("alice", "pass").unwrap());
        assert!(!store.verify_password("alice", "wrong").unwrap());
        assert!(!store.verify_password("bob", "pass").unwrap());
        // Updating flags without a password keeps the hash.
        store.upsert_user("alice", None, true, true, "tls").unwrap();
        assert!(store.verify_password("alice", "pass").unwrap());
        assert!(store.user("alice").unwrap().unwrap().allow_tls);
        store.delete_user("alice").unwrap();
        assert!(store.user("alice").unwrap().is_none());
    }
}
