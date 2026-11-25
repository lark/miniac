//! 802.11k / 802.11v / 802.11r roaming support on the AC side.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! Holds the IEEE 802.11 management-element models for neighbor reports (11k
//! RRM), BSS transition management (11v) and fast BSS transition (11r), plus
//! the DB-backed global roaming policy that the Configuration Update path
//! pushes to WTPs. The element models are not wired into a push path yet;
//! multi-byte fields are big-endian per the standard.

#![allow(dead_code)] // element models await an RRM/BTM/FT push path

use std::sync::{Arc, RwLock};

use anyhow::{anyhow, Result};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::db::Db;

/// PHY type octet used by the 802.11k Neighbor Report element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(unused)]
pub enum PhyType {
    Dsss,
    Ofdm,
    HrDsss,
    Erp,
    Ht,
    Vht,
    He,
    Htm,
}

impl PhyType {
    fn byte(self) -> u8 {
        match self {
            PhyType::Dsss => 0x01,
            PhyType::Ofdm => 0x02,
            PhyType::HrDsss => 0x03,
            PhyType::Erp => 0x04,
            PhyType::Ht => 0x05,
            PhyType::Vht => 0x07,
            PhyType::He => 0x08,
            PhyType::Htm => 0x09,
        }
    }
}

/// A single 802.11k Neighbor Report entry (element ID 52) body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborEntry {
    pub bssid: [u8; 6],
    pub bssid_info: u32,
    pub operating_class: u8,
    pub channel: u8,
    pub phy_type: PhyType,
    /// Optional 16-byte neighbor P2P (vendor) info; empty when absent.
    pub tsf: Vec<u8>,
}

impl NeighborEntry {
    /// Encode the element body (Tag 52 / Length header excluded).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(13 + self.tsf.len());
        v.extend_from_slice(&self.bssid);
        v.extend_from_slice(&self.bssid_info.to_be_bytes());
        v.push(self.operating_class);
        v.push(self.channel);
        v.push(self.phy_type.byte());
        v.extend_from_slice(&self.tsf);
        v
    }

    /// Parse a Neighbor Report entry body.
    pub fn decode(body: &[u8]) -> Result<Self> {
        if body.len() < 13 {
            return Err(anyhow!("neighbor entry too short"));
        }
        let mut bssid = [0u8; 6];
        bssid.copy_from_slice(&body[..6]);
        let bssid_info = u32::from_be_bytes([body[6], body[7], body[8], body[9]]);
        let operating_class = body[10];
        let channel = body[11];
        let phy_type = match body[12] {
            0x01 => PhyType::Dsss,
            0x02 => PhyType::Ofdm,
            0x03 => PhyType::HrDsss,
            0x04 => PhyType::Erp,
            0x05 => PhyType::Ht,
            0x07 => PhyType::Vht,
            0x08 => PhyType::He,
            0x09 => PhyType::Htm,
            other => return Err(anyhow!("unknown PHY type 0x{:02x}", other)),
        };
        let tsf = body[13..].to_vec();
        Ok(NeighborEntry {
            bssid,
            bssid_info,
            operating_class,
            channel,
            phy_type,
            tsf,
        })
    }
}

/// 802.11v BSS Transition Management request flags (waypoint / disassoc).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransitionFlags(pub u8);

#[allow(unused)]
impl TransitionFlags {
    pub const DISASSOC_IMMINENT: u8 = 0x01;
    pub const BSS_TERMINATION_INCLUDED: u8 = 0x02;
    pub const PREFERRED_BSS_LIST: u8 = 0x40; // same band preference
    pub const ABRIDGED: u8 = 0x80;
}

/// 802.11r Mobility Domain Information element (MDIE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MobilityDomain {
    pub mdid: u16,
    pub ftd_caps: u8,
}

impl MobilityDomain {
    /// Encode the element (Tag 54 / Length header included for completeness).
    pub fn encode(&self) -> Vec<u8> {
        vec![
            54,
            3,
            (self.mdid >> 8) as u8,
            (self.mdid & 0xff) as u8,
            self.ftd_caps,
        ]
    }

    /// Parse an MDIE including its Tag/Length header.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 5 || buf[0] != 54 || buf[1] != 3 {
            return Err(anyhow!("invalid MDIE"));
        }
        Ok(MobilityDomain {
            mdid: u16::from_be_bytes([buf[2], buf[3]]),
            ftd_caps: buf[4],
        })
    }
}

/// The AC-side roaming policy attached to a WLAN, consumed later by the
/// Configuration Update path to push 11k/11v/11r capability bits to the WTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoamPolicy {
    pub rrm: bool, // 802.11k radio resource measurement
    pub btm: bool, // 802.11v BSS transition management
    pub ft: bool,  // 802.11r fast BSS transition
}

/// `sys_setting` key holding the policy JSON.
pub const POLICY_KEY: &str = "roaming.policy";

/// Global roaming policy edited from the web plane and applied to every AP.
///
/// `tier` and `mode` are kept as strings so the stored JSON does not depend on
/// the capability module's enums; the web layer validates them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoamingPolicy {
    pub dot11k: bool,
    pub dot11v: bool,
    pub dot11r: bool,
    /// Band steering. H3C applies it on the next configuration push (fe31);
    /// TP-Link rides private 58 in its configuration status response, which the
    /// AP saves at join, so it applies on the next join.
    pub band_steer: bool,
    /// Enable RSSI-based steering (H3C fe0c word0). Kept separate from 11k/v/r
    /// because H3C has no 11k/11v switch and its fe0c word0 is its own knob.
    pub rssi_steer: bool,
    /// Steering trigger threshold (H3C fe0c word1, TP-Link steering RSSI).
    pub rssi: i32,
    /// Kick threshold. H3C exposes a single threshold, so it maps to fe0c
    /// word3 (forbidden join); TP-Link maps it to the RSSI kick threshold.
    pub kick_rssi: i32,
    /// Enable negotiated-rate based steering and quick kickoff.
    #[serde(default)]
    pub rate_steer: bool,
    /// Rate steering threshold as a percentage of the negotiated rate.
    #[serde(default = "default_rate_threshold")]
    pub rate: u8,
    /// Rate quick-kick threshold as a percentage of the negotiated rate.
    #[serde(default = "default_kick_rate_threshold")]
    pub kick_rate: u8,
    pub period: u32,
    pub tier: String,
    pub mode: String,
}

/// Default smart-roam rate steering threshold (percent).
pub fn default_rate_threshold() -> u8 {
    20
}

/// Default smart-roam rate quick-kick threshold (percent).
pub fn default_kick_rate_threshold() -> u8 {
    10
}

impl Default for RoamingPolicy {
    fn default() -> Self {
        Self {
            dot11k: true,
            dot11v: true,
            // Off by default: H3C fe0c word0 defaults to 0 and the AX60
            // hostapd default is ieee80211r=0.
            dot11r: false,
            band_steer: false,
            rssi_steer: false,
            rssi: -75,
            kick_rssi: -80,
            rate_steer: false,
            rate: default_rate_threshold(),
            kick_rate: default_kick_rate_threshold(),
            period: 1200,
            tier: "T1".to_string(),
            mode: "best_effort".to_string(),
        }
    }
}

impl RoamingPolicy {
    pub fn validate(&self) -> Result<()> {
        if !(-100..=0).contains(&self.rssi) {
            return Err(anyhow!("rssi must be within -100..0"));
        }
        if !(-100..=0).contains(&self.kick_rssi) {
            return Err(anyhow!("kick_rssi must be within -100..0"));
        }
        if self.kick_rssi > self.rssi {
            return Err(anyhow!("kick_rssi must not be above rssi"));
        }
        if !(1..=100).contains(&self.rate) {
            return Err(anyhow!("rate must be within 1..100 percent"));
        }
        if !(1..=100).contains(&self.kick_rate) {
            return Err(anyhow!("kick_rate must be within 1..100 percent"));
        }
        if self.kick_rate > self.rate {
            return Err(anyhow!("kick_rate must not be above rate"));
        }
        if !(100..=10000).contains(&self.period) {
            return Err(anyhow!("period must be within 100..10000 ms"));
        }
        let tier = self.tier.trim().to_ascii_uppercase();
        if !matches!(tier.as_str(), "T0" | "T1" | "T2" | "T3" | "T4") {
            return Err(anyhow!("tier must be T0..T4"));
        }
        let mode = self.mode.trim().to_ascii_lowercase();
        if !matches!(
            mode.as_str(),
            "strict" | "best_effort" | "best-effort" | "besteffort"
        ) {
            return Err(anyhow!("mode must be strict or best_effort"));
        }
        Ok(())
    }

    fn load(db: &Db) -> Result<Option<Self>> {
        let text: Option<String> = db
            .lock()
            .query_row(
                "SELECT value FROM sys_setting WHERE key = ?1",
                params![POLICY_KEY],
                |row| row.get(0),
            )
            .optional()?;
        let Some(text) = text.filter(|t| !t.trim().is_empty()) else {
            return Ok(None);
        };
        // A corrupt row must not block startup: fall back to the caller's
        // defaults instead of returning an error.
        Ok(serde_json::from_str(&text).ok())
    }

    fn save(&self, db: &Db) -> Result<()> {
        let text = serde_json::to_string(self)?;
        db.lock().execute(
            "INSERT INTO sys_setting (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![POLICY_KEY, text],
        )?;
        Ok(())
    }
}

/// In-memory + SQLite-backed global roaming policy.
pub struct RoamingPolicyStore {
    db: Arc<Db>,
    current: RwLock<RoamingPolicy>,
}

impl RoamingPolicyStore {
    pub fn new(db: Arc<Db>, fallback: RoamingPolicy) -> Result<Self> {
        let current = RoamingPolicy::load(&db)?
            .filter(|p| p.validate().is_ok())
            .unwrap_or(fallback);
        Ok(Self {
            db,
            current: RwLock::new(current),
        })
    }

    pub fn get(&self) -> RoamingPolicy {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Validate and store a policy. The web handler validates first so it can
    /// answer 400; `set` enforces the same invariant for every caller.
    pub fn set(&self, policy: RoamingPolicy) -> Result<()> {
        policy.validate()?;
        policy.save(&self.db)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = policy;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn neighbor_entry_roundtrip() {
        let e = NeighborEntry {
            bssid: [0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f],
            bssid_info: 0x80000001,
            operating_class: 115,
            channel: 36,
            phy_type: PhyType::Vht,
            tsf: vec![1, 2, 3],
        };
        let enc = e.encode();
        assert_eq!(NeighborEntry::decode(&enc).unwrap(), e);
    }

    #[test]
    fn mobility_domain_roundtrip() {
        let md = MobilityDomain {
            mdid: 0x1234,
            ftd_caps: 0x01,
        };
        assert_eq!(MobilityDomain::decode(&md.encode()).unwrap(), md);
    }

    #[test]
    fn policy_bit_report() {
        let p = RoamPolicy {
            rrm: true,
            btm: true,
            ft: false,
        };
        assert!(p.rrm && p.btm && !p.ft);
        let n = (u8::from(p.rrm) << 0) | (u8::from(p.btm) << 1) | (u8::from(p.ft) << 2);
        assert_eq!(n, 0b011);
        let _ = TransitionFlags::PREFERRED_BSS_LIST; // keep docs constant reachable
    }

    #[test]
    fn roaming_policy_round_trips_through_db() {
        let db = Arc::new(Db::open_in_memory().unwrap());
        let store = RoamingPolicyStore::new(db.clone(), RoamingPolicy::default()).unwrap();
        assert_eq!(store.get(), RoamingPolicy::default());

        let mut p = store.get();
        p.dot11r = true;
        p.rssi = -70;
        p.kick_rssi = -78;
        store.set(p.clone()).unwrap();

        let reopened = RoamingPolicyStore::new(db, RoamingPolicy::default()).unwrap();
        assert_eq!(reopened.get(), p);
    }

    #[test]
    fn roaming_policy_rejects_invalid_bounds() {
        let mut p = RoamingPolicy::default();
        p.rssi = 10;
        assert!(p.validate().is_err());

        let mut p = RoamingPolicy::default();
        p.kick_rssi = -70; // stronger than the trigger threshold
        assert!(p.validate().is_err());

        let mut p = RoamingPolicy::default();
        p.tier = "T9".into();
        assert!(p.validate().is_err());

        let p = RoamingPolicy {
            kick_rate: 30, // above the steering threshold
            ..RoamingPolicy::default()
        };
        assert!(p.validate().is_err());

        let p = RoamingPolicy {
            rate: 0,
            ..RoamingPolicy::default()
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn old_policy_json_defaults_rate_fields() {
        let json = r#"{
            "dot11k": true, "dot11v": true, "dot11r": false,
            "band_steer": false, "rssi_steer": false,
            "rssi": -75, "kick_rssi": -80, "period": 1200,
            "tier": "T1", "mode": "best_effort"
        }"#;
        let p: RoamingPolicy = serde_json::from_str(json).unwrap();
        assert!(!p.rate_steer);
        assert_eq!(p.rate, 20);
        assert_eq!(p.kick_rate, 10);
        assert!(p.validate().is_ok());
    }
}
