//! Device (WTP) model and persistent store, keyed by the 6-byte MAC address.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! `name` and `description` are user-managed (settable via the management UI);
//! the remaining fields are learned from the CAPWAP flow (discovery/join).

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use dashmap::DashMap;
use rusqlite::{params, OptionalExtension};

use crate::db::Db;

pub type Mac = [u8; 6];

/// How long a WTP counts as online after its last control packet. The WTP sends
/// an Echo Request every few seconds (TP-Link ~2 s, RFC default 30 s), so this
/// window tolerates a missed exchange without leaving a departed AP online.
const ONLINE_WINDOW: Duration = Duration::from_secs(90);

/// A known WTP device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub mac: Mac,
    /// User-assigned display name (editable).
    pub name: String,
    /// User-assigned free-text description (editable).
    pub description: String,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub hw_version: Option<String>,
    pub sw_version: Option<String>,
    pub ip_addr: Option<String>,
    /// Last CAPWAP lifecycle state (e.g. "registered" on first join, "Run" once
    /// the session reaches the Run state). The live FSM also lives in memory in
    /// `WtpContext::state`; this column is the last state observed there.
    pub state: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub joined_at: Option<u64>,
    /// Admin approval: false = pending (visible but not yet managed).
    pub approved: bool,
    /// Last known AP LED state: `None` until the WTP reports one (only the
    /// TP-Link form reports it, in every Echo Request). It doubles as the
    /// remembered setting: miniac re-applies it when the WTP next enters Run.
    pub led_on: Option<bool>,
}

/// Format a MAC as `aa:bb:cc:dd:ee:ff`.
pub fn mac_to_str(m: Mac) -> String {
    let mut s = String::with_capacity(17);
    let mut first = true;
    for b in m {
        if !first {
            s.push(':');
        }
        let _ = write!(s, "{:02x}", b);
        first = false;
    }
    s
}

/// Parse a MAC from `aa:bb:cc:dd:ee:ff` (colons optional).
pub fn mac_from_str(s: &str) -> Result<Mac> {
    let hex: String = s.chars().filter(|c| *c != ':').collect();
    if hex.len() != 12 {
        return Err(anyhow!("invalid MAC: {s}"));
    }
    let mut m = [0u8; 6];
    for (i, c) in m.iter_mut().enumerate() {
        let byte = hex
            .get(i * 2..i * 2 + 2)
            .ok_or_else(|| anyhow!("invalid MAC"))?;
        *c = u8::from_str_radix(byte, 16).map_err(|_| anyhow!("invalid MAC: {s}"))?;
    }
    Ok(m)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Row {
    mac: Vec<u8>,
    name: String,
    description: String,
    vendor: Option<String>,
    model: Option<String>,
    hw_version: Option<String>,
    sw_version: Option<String>,
    ip_addr: Option<String>,
    state: String,
    first_seen: i64,
    last_seen: i64,
    joined_at: Option<i64>,
    approved: bool,
    led_on: Option<i64>,
}

fn row_to_device(r: Row) -> Result<Device> {
    let mut mac = [0u8; 6];
    if r.mac.len() != 6 {
        return Err(anyhow!("stored mac has length {}", r.mac.len()));
    }
    mac.copy_from_slice(&r.mac);
    Ok(Device {
        mac,
        name: r.name,
        description: r.description,
        vendor: r.vendor,
        model: r.model,
        hw_version: r.hw_version,
        sw_version: r.sw_version,
        ip_addr: r.ip_addr,
        state: r.state,
        first_seen: r.first_seen as u64,
        last_seen: r.last_seen as u64,
        joined_at: r.joined_at.map(|v| v as u64),
        approved: r.approved,
        led_on: r.led_on.map(|v| v != 0),
    })
}

const COLS: &str = "mac,name,description,vendor,model,hw_version,sw_version,ip_addr,state,first_seen,last_seen,joined_at,approved,led_on";

/// Operations over the device table.
pub struct DeviceStore {
    db: Arc<Db>,
    /// MAC -> time the WTP's live CAPWAP session was last heard from. Kept in
    /// memory (not the DB) because the WTP reports every couple of seconds.
    live: DashMap<Mac, Instant>,
}

impl DeviceStore {
    pub fn new(db: Arc<Db>) -> Self {
        DeviceStore {
            db,
            live: DashMap::new(),
        }
    }

    /// Record that the WTP's CAPWAP session is alive (any control packet).
    pub fn mark_live(&self, mac: Mac) {
        self.live.insert(mac, Instant::now());
    }

    /// Whether the WTP has been heard from within [`ONLINE_WINDOW`].
    pub fn is_online(&self, mac: Mac) -> bool {
        self.live
            .get(&mac)
            .is_some_and(|t| t.elapsed() < ONLINE_WINDOW)
    }

    /// Replace a stored row's `last_seen` with the in-memory value. Liveness is
    /// runtime state: it is kept out of the DB while the AC runs (see
    /// [`Self::flush_last_seen`]), so reads overlay it.
    fn with_live_last_seen(&self, mut d: Device) -> Device {
        if let Some(t) = self.live.get(&d.mac) {
            d.last_seen = now_unix().saturating_sub(t.elapsed().as_secs());
        }
        d
    }

    /// Persist the in-memory `last_seen` values. Called on an orderly exit so
    /// the table ends up current without a write per WTP report.
    pub fn flush_last_seen(&self) -> Result<()> {
        let ts = now_unix() as i64;
        let seen: Vec<(Mac, i64)> = self
            .live
            .iter()
            .map(|e| (*e.key(), ts - e.value().elapsed().as_secs() as i64))
            .collect();
        let conn = self.db.lock();
        for (mac, at) in seen {
            conn.execute(
                "UPDATE devices SET last_seen=?2 WHERE mac=?1",
                params![&mac[..], at],
            )?;
        }
        Ok(())
    }

    /// Upsert device learned from the CAPWAP flow (`None` sw/ip leave existing
    /// values intact). `state` records the lifecycle value observed so far (e.g.
    /// "registered" on first join); later FSM transitions overwrite it via
    /// [`Self::set_state`]. Returns `Ok(true)` when the device was newly created.
    pub fn register(
        &self,
        mac: Mac,
        ip: Option<&str>,
        sw_version: Option<&str>,
        vendor: Option<&str>,
        model: Option<&str>,
        state: &str,
    ) -> Result<bool> {
        let ts = now_unix() as i64;
        let conn = self.db.lock();
        let existing = conn
            .query_row(
                "SELECT mac FROM devices WHERE mac = ?1",
                params![&mac[..]],
                |_| Ok(()),
            )
            .optional()?;
        let created = existing.is_none();

        if created {
            conn.execute(
                "INSERT INTO devices (mac,name,description,vendor,model,hw_version,sw_version,ip_addr,state,first_seen,last_seen,joined_at)
                 VALUES (?1,'','',?2,?3,NULL,?4,?5,?6,?7,?7,NULL)",
                params![&mac[..], vendor, model, sw_version, ip, state, ts],
            )?;
        } else {
            conn.execute(
                "UPDATE devices SET state=?1, last_seen=?2,
                    ip_addr = COALESCE(COALESCE(?3, ip_addr), ip_addr),
                    sw_version = COALESCE(COALESCE(?4, sw_version), sw_version),
                    vendor = COALESCE(COALESCE(?5, vendor), vendor)
                 WHERE mac=?6",
                params![state, ts, ip, sw_version, vendor, &mac[..]],
            )?;
        }
        Ok(created)
    }

    /// Record the current CAPWAP lifecycle state and refresh `last_seen`;
    /// `joined_at` keeps its first-join semantics.
    pub fn set_state(&self, mac: Mac, state: &str) -> Result<()> {
        let ts = now_unix() as i64;
        let conn = self.db.lock();
        conn.execute(
            "UPDATE devices SET state = ?2, last_seen = ?3,
                joined_at = COALESCE(joined_at, ?3) WHERE mac = ?1",
            params![&mac[..], state, ts],
        )?;
        Ok(())
    }

    /// Record the identity learned from the join exchange: the vendor family,
    /// the WTP model and the descriptor's hardware/software version strings.
    /// Only the fields passed as `Some` are written, so a repeat join never
    /// clears what an earlier one learned.
    pub fn set_identity(
        &self,
        mac: Mac,
        vendor: Option<&str>,
        model: Option<&str>,
        hw_version: Option<&str>,
        sw_version: Option<&str>,
    ) -> Result<()> {
        let conn = self.db.lock();
        conn.execute(
            "UPDATE devices SET vendor=COALESCE(?2,vendor), model=COALESCE(?3,model),
                hw_version=COALESCE(?4,hw_version), sw_version=COALESCE(?5,sw_version)
             WHERE mac=?1",
            params![&mac[..], vendor, model, hw_version, sw_version],
        )?;
        Ok(())
    }

    /// Huawei enterprise profile slots previously pushed to this WTP.
    pub fn huawei_profile_slots(&self, mac: Mac) -> Result<Vec<(u8, u8)>> {
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT radio_id, wlan_id FROM huawei_profiles WHERE mac=?1 ORDER BY radio_id, wlan_id",
        )?;
        let rows = stmt.query_map(params![&mac[..]], |row| {
            Ok((
                row.get::<_, i64>(0)? as u8,
                row.get::<_, i64>(1)? as u8,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Replace the remembered Huawei enterprise profile slots for this WTP.
    pub fn replace_huawei_profile_slots(&self, mac: Mac, slots: &[(u8, u8)]) -> Result<()> {
        let conn = self.db.lock();
        conn.execute(
            "DELETE FROM huawei_profiles WHERE mac=?1",
            params![&mac[..]],
        )?;
        for (radio_id, wlan_id) in slots {
            conn.execute(
                "INSERT INTO huawei_profiles (mac, radio_id, wlan_id) VALUES (?1, ?2, ?3)",
                params![&mac[..], *radio_id as i64, *wlan_id as i64],
            )?;
        }
        Ok(())
    }

    /// Set the user-managed metadata: `name` and `description`.
    pub fn set_metadata(&self, mac: Mac, name: &str, description: &str) -> Result<()> {
        let conn = self.db.lock();
        let n = conn.execute(
            "UPDATE devices SET name=?2, description=?3 WHERE mac=?1",
            params![&mac[..], name, description],
        )?;
        if n == 0 {
            return Err(anyhow!("device {} not found", mac_to_str(mac)));
        }
        Ok(())
    }

    /// Approve a pending device so it becomes managed. Idempotent.
    pub fn approve(&self, mac: Mac) -> Result<()> {
        let conn = self.db.lock();
        let n = conn.execute(
            "UPDATE devices SET approved=1 WHERE mac=?1",
            params![&mac[..]],
        )?;
        if n == 0 {
            return Err(anyhow!("device {} not found", mac_to_str(mac)));
        }
        Ok(())
    }

    /// Remember the AP LED state — reported by the WTP or set from the
    /// management plane. It is re-applied when the WTP next enters Run, so the
    /// LED setting survives an AP restart.
    pub fn set_led_on(&self, mac: Mac, on: bool) -> Result<()> {
        let conn = self.db.lock();
        conn.execute(
            "UPDATE devices SET led_on=?2 WHERE mac=?1",
            params![&mac[..], i64::from(on)],
        )?;
        Ok(())
    }

    /// The device's DTLS bootstrap PSK, if one has been issued.
    pub fn psk(&self, mac: Mac) -> Result<Option<String>> {
        let conn = self.db.lock();
        let psk: Option<String> = conn
            .query_row(
                "SELECT psk FROM devices WHERE mac=?1",
                params![&mac[..]],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(psk.filter(|s| crate::bootstrap::valid_psk(s)))
    }

    /// Return the device's bootstrap PSK, generating and persisting one on
    /// first use. A stored value the WTP provisioning path would reject is
    /// replaced so a bad row cannot block provisioning forever. Called when an
    /// approved WTP is about to receive its PSK over the plaintext bootstrap
    /// session; a pending WTP never gets one so the first secure reconnect only
    /// happens after provisioning.
    pub fn ensure_psk(&self, mac: Mac) -> Result<String> {
        let conn = self.db.lock();
        let existing: Option<String> = conn
            .query_row(
                "SELECT psk FROM devices WHERE mac=?1",
                params![&mac[..]],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        if let Some(psk) = existing.filter(|s| crate::bootstrap::valid_psk(s)) {
            return Ok(psk);
        }
        let psk = crate::bootstrap::generate_psk();
        let n = conn.execute(
            "UPDATE devices SET psk=?2 WHERE mac=?1",
            params![&mac[..], &psk],
        )?;
        if n == 0 {
            return Err(anyhow!("device {} not found", mac_to_str(mac)));
        }
        Ok(psk)
    }

    /// Approved device at `ip` with an issued PSK, used when a DTLS ClientHello
    /// arrives before the peer's MAC has been cached from a discovery.
    pub fn approved_psk_for_ip(&self, ip: &str) -> Result<Option<String>> {
        let conn = self.db.lock();
        let psk: Option<String> = conn
            .query_row(
                // Two approved devices can share an IP (NAT, DHCP reuse); the
                // most recently seen one is the best guess for this handshake.
                "SELECT psk FROM devices
                 WHERE ip_addr=?1 AND approved=1 AND psk IS NOT NULL AND psk<>''
                 ORDER BY last_seen DESC LIMIT 1",
                params![ip],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        Ok(psk.filter(|s| crate::bootstrap::valid_psk(s)))
    }

    /// Look up a device by its last reported IP address.
    pub fn by_ip(&self, ip: &str) -> Result<Option<Device>> {
        let dev = {
            let conn = self.db.lock();
            let row = conn
                .query_row(
                    &format!("SELECT {COLS} FROM devices WHERE ip_addr=?1 LIMIT 1"),
                    params![ip],
                    |r| {
                        Ok(Row {
                            mac: r.get(0)?,
                            name: r.get(1)?,
                            description: r.get(2)?,
                            vendor: r.get(3)?,
                            model: r.get(4)?,
                            hw_version: r.get(5)?,
                            sw_version: r.get(6)?,
                            ip_addr: r.get(7)?,
                            state: r.get(8)?,
                            first_seen: r.get(9)?,
                            last_seen: r.get(10)?,
                            joined_at: r.get(11)?,
                            approved: r.get::<_, i64>(12)? != 0,
                            led_on: r.get(13)?,
                        })
                    },
                )
                .optional()?;
            row.map(row_to_device).transpose()?
        };
        Ok(dev.map(|d| self.with_live_last_seen(d)))
    }

    /// Look up a single device.
    pub fn get(&self, mac: Mac) -> Result<Option<Device>> {
        let dev = {
            let conn = self.db.lock();
            let row = conn
                .query_row(
                    &format!("SELECT {COLS} FROM devices WHERE mac=?1"),
                    params![&mac[..]],
                    |r| {
                        Ok(Row {
                            mac: r.get(0)?,
                            name: r.get(1)?,
                            description: r.get(2)?,
                            vendor: r.get(3)?,
                            model: r.get(4)?,
                            hw_version: r.get(5)?,
                            sw_version: r.get(6)?,
                            ip_addr: r.get(7)?,
                            state: r.get(8)?,
                            first_seen: r.get(9)?,
                            last_seen: r.get(10)?,
                            joined_at: r.get(11)?,
                            approved: r.get::<_, i64>(12)? != 0,
                            led_on: r.get(13)?,
                        })
                    },
                )
                .optional()?;
            row.map(row_to_device).transpose()?
        };
        Ok(dev.map(|d| self.with_live_last_seen(d)))
    }

    /// List all known devices.
    pub fn list(&self) -> Result<Vec<Device>> {
        let devices: Vec<Device> = {
            let conn = self.db.lock();
            let mut stmt =
                conn.prepare(&format!("SELECT {COLS} FROM devices ORDER BY first_seen"))?;
            let rows = stmt.query_map([], |r| {
                Ok(Row {
                    mac: r.get(0)?,
                    name: r.get(1)?,
                    description: r.get(2)?,
                    vendor: r.get(3)?,
                    model: r.get(4)?,
                    hw_version: r.get(5)?,
                    sw_version: r.get(6)?,
                    ip_addr: r.get(7)?,
                    state: r.get(8)?,
                    first_seen: r.get(9)?,
                    last_seen: r.get(10)?,
                    joined_at: r.get(11)?,
                    approved: r.get::<_, i64>(12)? != 0,
                    led_on: r.get(13)?,
                })
            })?;
            rows.map(|r| row_to_device(r?))
                .collect::<Result<Vec<_>>>()?
        };
        Ok(devices
            .into_iter()
            .map(|d| self.with_live_last_seen(d))
            .collect())
    }

    /// Remove a device.
    pub fn delete(&self, mac: Mac) -> Result<()> {
        let conn = self.db.lock();
        conn.execute("DELETE FROM devices WHERE mac=?1", params![&mac[..]])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> DeviceStore {
        DeviceStore::new(Arc::new(Db::open_in_memory().unwrap()))
    }

    #[test]
    fn mac_parse_format_roundtrip() {
        let m = mac_from_str("a1:b2:c3:d4:e5:f6").unwrap();
        assert_eq!(m, [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6]);
        assert_eq!(mac_to_str(m), "a1:b2:c3:d4:e5:f6");
        assert!(mac_from_str("zz:yy").is_err());
    }

    #[test]
    fn register_then_metadata() {
        let s = store();
        let mac = [0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
        assert!(s
            .register(
                mac,
                Some("10.0.0.2"),
                Some("v1.0"),
                None,
                None,
                "registered"
            )
            .unwrap());
        assert!(!s
            .register(
                mac,
                Some("10.0.0.2"),
                Some("v1.0"),
                None,
                None,
                "registered"
            )
            .unwrap());

        s.set_metadata(mac, "Living-Room-AP", "Ground floor WAP")
            .unwrap();

        let d = s.get(mac).unwrap().unwrap();
        assert_eq!(d.name, "Living-Room-AP");
        assert_eq!(d.description, "Ground floor WAP");
        assert_eq!(d.state, "registered");
        assert_eq!(d.ip_addr.as_deref(), Some("10.0.0.2"));
        assert_eq!(d.sw_version.as_deref(), Some("v1.0"));

        let all = s.list().unwrap();
        assert_eq!(all.len(), 1);
    }

    /// A second device joining must not rewrite the first one's row.
    #[test]
    fn register_second_device_leaves_first_intact() {
        let s = store();
        let first = [0x00, 0x00, 0x00, 0x00, 0x00, 0x11];
        let second = [0x00, 0x00, 0x00, 0x00, 0x00, 0x22];
        s.register(
            first,
            Some("10.0.0.10"),
            Some("v1"),
            Some("a"),
            None,
            "registered",
        )
        .unwrap();
        s.register(
            second,
            Some("10.0.0.20"),
            Some("v2"),
            Some("b"),
            None,
            "registered",
        )
        .unwrap();

        let a = s.get(first).unwrap().unwrap();
        assert_eq!(a.ip_addr.as_deref(), Some("10.0.0.10"));
        assert_eq!(a.sw_version.as_deref(), Some("v1"));
        assert_eq!(a.vendor.as_deref(), Some("a"));
        assert_eq!(a.state, "registered");
        let b = s.get(second).unwrap().unwrap();
        assert_eq!(b.ip_addr.as_deref(), Some("10.0.0.20"));
    }

    #[test]
    fn register_then_approve() {
        let s = store();
        let mac = [0x00, 0x00, 0x00, 0x00, 0x00, 0x02];
        s.register(mac, None, None, None, None, "join").unwrap();

        // New devices start pending (not approved).
        let d = s.get(mac).unwrap().unwrap();
        assert!(!d.approved);

        s.approve(mac).unwrap();
        assert!(s.get(mac).unwrap().unwrap().approved);

        // Approving again is idempotent.
        s.approve(mac).unwrap();
        assert!(s.get(mac).unwrap().unwrap().approved);

        // Approving an unknown device fails.
        assert!(s.approve([0xff; 6]).is_err());
    }

    #[test]
    fn led_state_is_unknown_until_set_and_then_persists() {
        let s = store();
        let mac = [0x00, 0x00, 0x00, 0x00, 0x00, 0x03];
        s.register(mac, None, None, None, None, "registered")
            .unwrap();
        assert_eq!(s.get(mac).unwrap().unwrap().led_on, None);

        s.set_led_on(mac, false).unwrap();
        assert_eq!(s.get(mac).unwrap().unwrap().led_on, Some(false));
        s.set_led_on(mac, true).unwrap();
        assert_eq!(s.get(mac).unwrap().unwrap().led_on, Some(true));
    }

    /// `last_seen` refreshes stay in memory and reach the DB only on flush.
    #[test]
    fn last_seen_is_runtime_state() {
        let s = store();
        let mac = [0x00, 0x00, 0x00, 0x00, 0x00, 0x33];
        s.register(mac, None, None, None, None, "registered")
            .unwrap();
        let stored = || {
            let conn = s.db.lock();
            conn.query_row(
                "SELECT last_seen FROM devices WHERE mac=?1",
                params![&mac[..]],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
        };

        let before = stored();
        s.mark_live(mac);
        assert_eq!(stored(), before, "a live report must not write last_seen");
        let shown = s.get(mac).unwrap().unwrap().last_seen;
        assert!(shown >= before as u64, "reads overlay the in-memory value");

        s.flush_last_seen().unwrap();
        assert!(stored() as u64 >= shown, "flush persists the live value");
    }

    #[test]
    fn psk_is_issued_once_and_looked_up_by_ip() {
        let s = store();
        let mac = [0x00, 0x00, 0x00, 0x00, 0x00, 0x44];
        s.register(mac, Some("10.0.0.44"), None, None, None, "registered")
            .unwrap();
        assert_eq!(s.psk(mac).unwrap(), None);
        let psk = s.ensure_psk(mac).unwrap();
        assert!(crate::bootstrap::valid_psk(&psk));
        assert_eq!(s.psk(mac).unwrap().as_deref(), Some(psk.as_str()));
        // A second call reuses the stored PSK.
        assert_eq!(s.ensure_psk(mac).unwrap(), psk);
        // IP lookup only returns the PSK for an approved device.
        assert_eq!(s.approved_psk_for_ip("10.0.0.44").unwrap(), None);
        s.approve(mac).unwrap();
        assert_eq!(
            s.approved_psk_for_ip("10.0.0.44").unwrap().as_deref(),
            Some(psk.as_str())
        );
        assert_eq!(s.by_ip("10.0.0.44").unwrap().unwrap().mac, mac);
    }

    #[test]
    fn invalid_stored_psk_is_replaced() {
        let s = store();
        let mac = [0x00, 0x00, 0x00, 0x00, 0x00, 0x45];
        s.register(mac, Some("10.0.0.45"), None, None, None, "registered")
            .unwrap();
        s.db.lock()
            .execute(
                "UPDATE devices SET psk='bad key', approved=1 WHERE mac=?1",
                params![&mac[..]],
            )
            .unwrap();
        // The unusable row is hidden from lookups and regenerated on demand.
        assert_eq!(s.psk(mac).unwrap(), None);
        assert_eq!(s.approved_psk_for_ip("10.0.0.45").unwrap(), None);
        let psk = s.ensure_psk(mac).unwrap();
        assert!(crate::bootstrap::valid_psk(&psk));
        assert_eq!(s.psk(mac).unwrap().as_deref(), Some(psk.as_str()));
        assert_eq!(
            s.approved_psk_for_ip("10.0.0.45").unwrap().as_deref(),
            Some(psk.as_str())
        );
    }
}
