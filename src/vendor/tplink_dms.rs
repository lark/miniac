//! TP-Link dms-generation (TL-7AP…) WLAN configuration encoder.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! The dms firmware (TL-7AP3602HI V3.x, TL-7AP5100HI and TL-7AP5102HI) keeps
//! AC100's private WLAN update message type `0x0033DD01`, but differs from the
//! AC100/AP1300GI generation in two ways:
//!
//! * the Add WLAN value has a 19-byte fixed prefix (AC100 sends 17), and
//! * the security argument is a vendor payload whose `SEC_OPTION` (type 9)
//!   carries a RADIUS endpoint for enterprise AKMs.
//!
//! Layouts are taken from the WTP parsers in `bin/dms`:
//!
//! * Add WLAN: `CWParseAddWlanValue` (0x0010a640 on the 3602, 0x000ee864 on the
//!   5100/5102) consumes radio, WLAN, capability, key index/status, key length,
//!   key, group TSC (4 bytes), a reserved u16, then five flag bytes (QoS, auth,
//!   MAC mode, tunnel, broadcast), i.e. 19 bytes before the SSID.
//! * Security: `SEC_OPTION` parse handler 0x000ef924 and its `dataSize`
//!   0x000ef62c. The 9-byte header is the AC100 private-9 header, so the byte
//!   offsets below are the same as `tplink::wsrv_para` for the PSK case.
//!
//! ```text
//!  0  radio id
//!  1  WLAN id
//!  2  VLAN id                    (u16)
//!  4  max users                  (u16)
//!  6  network type               (1)
//!  7  client isolation
//!  8  security option            0 open, 1 PSK, 2 enterprise, 4 PSK (new)
//!  -- option 1 / 4 --
//!  9  auth type
//! 10  cipher
//! 11  rekey period               (u32)
//! 15  key length                 (u16)
//! 17  PSK
//!  -- option 2 --
//!  9  auth type
//! 10  cipher
//! 11  rekey period               (u32)
//! 15  RADIUS server              (IPv4, network order)
//! 19  RADIUS auth port           (u16)
//! 21  shared-secret length       (u16)
//! 23  shared secret
//! ```
//!
//! `NEW_SEC_OPTION` (type 99, handler 0x000efb94) replaces the single IPv4
//! endpoint with three family-tagged endpoints (`1` = IPv4 + 4 bytes, `2` =
//! IPv6 + 16 bytes) followed by three ports, then the shared secret:
//!
//! ```text
//!  9  auth type, 10 cipher, 11 rekey period (u32)
//! 15  auth endpoint   (flag, address)
//!     accounting endpoint
//!     reserved endpoint
//!     auth port (u16), accounting port (u16), reserved port (u16)
//!     shared-secret length (u16), shared secret
//! ```
//!
//! It is emitted only when the RADIUS endpoint has an IPv6 address, which
//! `SEC_OPTION` cannot express; IPv4 keeps the simpler type-9 form.

use std::net::{IpAddr, ToSocketAddrs};

use crate::capwap::{CtrlMsg, MsgElemType, MsgType};
use crate::config;
use crate::vendor::profile::VendorProfile;
use crate::vendor::tplink::{client_limit_dms, priv_id, vendor_specific};

/// Vendor payload type of `SEC_OPTION`: the AC100 private-9 header plus the
/// PSK prefix (8 bytes, then the key) or the IPv4 RADIUS prefix (14 bytes,
/// then the secret).
pub const SEC_OPTION: u16 = priv_id::WSRV_PARA;
/// Vendor payload type of `NEW_SEC_OPTION`: three family-tagged endpoints.
pub const NEW_SEC_OPTION: u16 = 99;

/// `SEC_OPTION` security option: WPA/WPA2 personal.
const SEC_PSK: u8 = 1;
/// `SEC_OPTION` security option: 802.1X (RADIUS endpoint follows).
const SEC_ENTERPRISE: u8 = 2;
/// `SEC_OPTION` security option: WPA2-PSK/WPA3-SAE mixed (the AP's own web UI
/// calls it "WPA2-PSK/WPA3-SAE"). `CWManageAddWlan` stores it as security mode
/// 3 and takes the key from the same offset as option 1, so the payload is
/// identical to [`SEC_PSK`] apart from this byte. Neither firmware generation
/// has a SAE-only option, so [`config::Akm::Sae`] has no encoding.
const SEC_PSK_SAE: u8 = 4;

/// Whether a model belongs to the dms firmware generation: the family that
/// parses the 19-byte Add WLAN prefix and the enterprise `SEC_OPTION` form.
/// The AC capability table and the WLAN push both dispatch on this.
pub fn is_dms_generation(model: &str) -> bool {
    model.to_ascii_uppercase().contains("7AP")
}

/// dms Add WLAN (1024) value.
///
/// The 19-byte prefix mirrors `CWParseAddWlanValue`; only the radio id, WLAN id
/// and SSID are read back, but the fixed part must have the parser's length or
/// the SSID lands two bytes early.
fn add_wlan_value(w: &config::WlanConfig) -> Vec<u8> {
    let mut v = Vec::with_capacity(19 + w.ssid.len());
    v.push(w.radio_id);
    v.push(w.wlan_id);
    v.extend_from_slice(&[0x80, 0x00]); // capability: same as AC100
    v.extend_from_slice(&[0u8; 2]); // key index / key status
    v.extend_from_slice(&[0u8; 2]); // key length (no static key)
    v.extend_from_slice(&[0u8; 4]); // group TSC
    v.extend_from_slice(&[0u8; 2]); // reserved (parser reads a u16 here)
    v.extend_from_slice(&[0u8; 3]); // QoS, auth type, MAC mode
    v.push(0x01); // tunnel flag
    v.push(u8::from(w.broadcast));
    v.extend_from_slice(&w.ssid);
    v
}

/// Security argument for one WLAN: vendor payload type plus value.
///
/// PSK and IPv4 enterprise WLANs use `SEC_OPTION` (9). An enterprise WLAN whose
/// RADIUS endpoint is IPv6 needs `NEW_SEC_OPTION` (99), which carries per-address
/// family selectors.
///
/// Returns `None` for a policy this generation cannot express:
///
/// * an open WLAN, which the WTP treats as open when the element is absent;
/// * SAE-only (`Akm::Sae`) and FT-EAP, which have no security option here;
/// * `Pmf::Required`, which no dms security payload carries;
/// * an enterprise WLAN without a usable endpoint.
///
/// Pushing any of those anyway would silently create a weaker WLAN (an open or
/// WPA2-PSK SSID), so the caller drops the whole message instead.
pub fn sec_option(w: &config::WlanConfig) -> Option<(u16, Vec<u8>)> {
    // No dms security payload carries management-frame protection, so a
    // PMF-required policy cannot be expressed (the mixed mode is PMF-capable,
    // the enterprise form follows the AP's own default).
    if w.security.secured() && w.security.pmf == config::Pmf::Required {
        return None;
    }
    if w.security.akm.is_enterprise() {
        // FT-EAP needs the AC to relay PMKs; without it the AP would run plain
        // 802.1X under an FT SSID name.
        if w.security.akm == config::Akm::FtDot1x {
            return None;
        }
        return enterprise_option(w);
    }
    let mode = match w.security.akm {
        config::Akm::Psk => SEC_PSK,
        config::Akm::PskSae => SEC_PSK_SAE,
        // SAE-only: the dms security options offer WPA2-PSK and the
        // WPA2/WPA3 mixed mode only.
        _ => return None,
    };
    let psk = w.security.psk.as_deref().filter(|p| !p.is_empty())?;
    let fields = VendorProfile::TpLink.security_fields(&w.security);
    let mut v = header(w, mode);
    v.push(fields.auth);
    v.push(fields.cipher as u8);
    v.extend_from_slice(&w.rekey_period.to_be_bytes());
    v.extend_from_slice(&(psk.len() as u16).to_be_bytes());
    v.extend_from_slice(psk.as_bytes());
    Some((SEC_OPTION, v))
}

/// Enterprise form: the 8-byte PSK block becomes a RADIUS block.
fn enterprise_option(w: &config::WlanConfig) -> Option<(u16, Vec<u8>)> {
    let radius = w.security.radius.as_ref()?;
    let auth: IpAddr = match resolve_endpoint(&radius.auth_server) {
        Some(ip) => ip,
        None => {
            tracing::warn!(
                "RADIUS authentication server '{}' cannot be resolved to an IP address",
                radius.auth_server
            );
            return None;
        }
    };
    let secret = radius.secret.as_deref().filter(|s| !s.is_empty())?;
    // An empty accounting server means "same as the authentication server";
    // a non-empty one must be an address the AP can parse.
    let acct: Option<IpAddr> = if radius.acct_server.is_empty() {
        None
    } else {
        match resolve_endpoint(&radius.acct_server) {
            Some(ip) => Some(ip),
            None => {
                tracing::warn!(
                    "RADIUS accounting server '{}' cannot be resolved to an IP address",
                    radius.acct_server
                );
                return None;
            }
        }
    };
    let fields = VendorProfile::TpLink.security_fields(&w.security);
    let mut v = header(w, SEC_ENTERPRISE);
    v.push(fields.auth);
    v.push(fields.cipher as u8);
    v.extend_from_slice(&w.rekey_period.to_be_bytes());
    let ipv6 = auth.is_ipv6() || acct.is_some_and(|a| a.is_ipv6());
    if ipv6 {
        endpoint(&mut v, Some(auth));
        endpoint(&mut v, acct);
        endpoint(&mut v, None);
        v.extend_from_slice(&radius.auth_port.to_be_bytes());
        v.extend_from_slice(&radius.acct_port.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes());
    } else {
        let IpAddr::V4(ip) = auth else {
            return None;
        };
        v.extend_from_slice(&ip.octets());
        v.extend_from_slice(&radius.auth_port.to_be_bytes());
    }
    v.extend_from_slice(&(secret.len() as u16).to_be_bytes());
    v.extend_from_slice(secret.as_bytes());
    Some((if ipv6 { NEW_SEC_OPTION } else { SEC_OPTION }, v))
}

/// Resolve a configured server address: an IP literal is used as-is, a host
/// name is resolved to its first address.
fn resolve_endpoint(host: &str) -> Option<IpAddr> {
    let host = host.trim();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    (host, 0)
        .to_socket_addrs()
        .ok()?
        .map(|addr| addr.ip())
        .next()
}

/// `NEW_SEC_OPTION` endpoint: 1 = IPv4, 2 = IPv6, then the address. A missing
/// endpoint is written as an unspecified IPv4 address, which the WTP stores as
/// "no server".
fn endpoint(v: &mut Vec<u8>, addr: Option<IpAddr>) {
    match addr {
        Some(IpAddr::V6(ip)) => {
            v.push(2);
            v.extend_from_slice(&ip.octets());
        }
        Some(IpAddr::V4(ip)) => {
            v.push(1);
            v.extend_from_slice(&ip.octets());
        }
        None => {
            v.push(1);
            v.extend_from_slice(&[0u8; 4]);
        }
    }
}

/// The 9-byte header shared by both security options.
fn header(w: &config::WlanConfig, mode: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(9);
    v.push(w.radio_id);
    v.push(w.wlan_id);
    v.extend_from_slice(&(w.vlan_id as u16).to_be_bytes());
    v.extend_from_slice(&client_limit_dms(w.client_count).to_be_bytes());
    v.push(1); // network type
    v.push(u8::from(w.isolate));
    v.push(mode);
    v
}

/// WLAN Configuration Update Request (0x0033DD01) carrying one WLAN.
///
/// Returns `None` when the security argument cannot be expressed (see
/// [`sec_option`]); the caller then leaves the WLAN unprovisioned rather than
/// falling back to an open SSID.
pub fn wlan_config_update_request(seq: u32, w: &config::WlanConfig) -> Option<CtrlMsg> {
    let mut msg = CtrlMsg::new(MsgType::WLAN_CONFIG_UPDATE_REQ, seq)
        .add_elem(MsgElemType::ADD_WLAN, &add_wlan_value(w));
    match sec_option(w) {
        Some((id, para)) => {
            msg = msg.add_element(vendor_specific(vec![(id, para)]));
        }
        // An open WLAN has no security element; any other policy that could not
        // be encoded must not be pushed as if it were open.
        None if w.security.secured() => return None,
        None => {}
    }
    Some(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Akm, Cipher, Pmf, RadiusPolicy, RadiusSource, SecurityPolicy, WlanConfig};
    use crate::vendor::vsp;

    fn wlan(security: SecurityPolicy) -> WlanConfig {
        WlanConfig {
            radio_id: 1,
            wlan_id: 2,
            ssid: b"corp".to_vec(),
            broadcast: true,
            security,
            vlan_id: 20,
            rekey_period: 3600,
            ..WlanConfig::default()
        }
    }

    fn psk() -> WlanConfig {
        wlan(SecurityPolicy {
            akm: Akm::Psk,
            cipher: Cipher::Ccmp,
            psk: Some("12345678".into()),
            pmf: Pmf::Disabled,
            radius: None,
        })
    }

    fn enterprise(server: &str, secret: Option<&str>) -> WlanConfig {
        wlan(SecurityPolicy {
            akm: Akm::Dot1x,
            cipher: Cipher::Ccmp,
            psk: None,
            pmf: Pmf::Disabled,
            radius: Some(RadiusPolicy {
                source: RadiusSource::External,
                auth_server: server.into(),
                auth_port: 1812,
                acct_server: String::new(),
                acct_port: 0,
                secret: secret.map(str::to_string),
            }),
        })
    }

    #[test]
    fn add_wlan_prefix_is_19_bytes() {
        let v = add_wlan_value(&psk());
        assert_eq!(
            &v[..19],
            &[1, 2, 0x80, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1]
        );
        assert_eq!(&v[19..], b"corp");
    }

    #[test]
    fn sec_option_psk_layout() {
        let (id, v) = sec_option(&psk()).expect("psk option");
        assert_eq!(id, SEC_OPTION);
        assert_eq!(&v[..9], &[1, 2, 0, 20, 1, 0, 1, 0, SEC_PSK]);
        assert_eq!(v[9], 2, "auth type");
        assert_eq!(v[10], 2, "cipher");
        assert_eq!(&v[11..15], &3600u32.to_be_bytes());
        assert_eq!(&v[15..17], &8u16.to_be_bytes());
        assert_eq!(&v[17..], b"12345678");
    }

    #[test]
    fn sec_option_transition_mode_uses_option_4() {
        let mut w = psk();
        w.security.akm = Akm::PskSae;
        w.security.pmf = Pmf::Capable;
        let (id, v) = sec_option(&w).expect("transition option");
        assert_eq!(id, SEC_OPTION);
        assert_eq!(v[8], SEC_PSK_SAE);
        // The payload after the mode byte is the option-1 PSK block.
        assert_eq!(&v[17..], b"12345678");
    }

    #[test]
    fn unexpressible_policies_are_dropped() {
        // SAE-only: the dms security options have no SAE-only mode.
        let mut sae = psk();
        sae.security.akm = Akm::Sae;
        sae.security.pmf = Pmf::Required;
        assert!(wlan_config_update_request(1, &sae).is_none());
        // PMF required: no dms security payload carries 802.11w.
        let mut pmf = psk();
        pmf.security.pmf = Pmf::Required;
        assert!(wlan_config_update_request(1, &pmf).is_none());
        // FT-EAP needs an AC-side PMK relay miniac does not have.
        let mut ft = enterprise("192.0.2.10", Some("s3cret"));
        ft.security.akm = Akm::FtDot1x;
        ft.security.pmf = Pmf::Capable;
        assert!(wlan_config_update_request(1, &ft).is_none());
    }

    #[test]
    fn sec_option_enterprise_carries_radius() {
        let w = enterprise("192.0.2.10", Some("s3cret"));
        let (id, v) = sec_option(&w).expect("enterprise option");
        assert_eq!(id, SEC_OPTION);
        assert_eq!(&v[..9], &[1, 2, 0, 20, 1, 0, 1, 0, SEC_ENTERPRISE]);
        assert_eq!(&v[9..11], &[2, 2]);
        assert_eq!(&v[11..15], &3600u32.to_be_bytes());
        assert_eq!(&v[15..19], &[192, 0, 2, 10]);
        assert_eq!(&v[19..21], &1812u16.to_be_bytes());
        assert_eq!(&v[21..23], &6u16.to_be_bytes());
        assert_eq!(&v[23..], b"s3cret");
    }

    #[test]
    fn ipv6_endpoint_uses_new_sec_option() {
        let w = enterprise("2001:db8::10", Some("s3cret"));
        let (id, v) = sec_option(&w).expect("enterprise option");
        assert_eq!(id, NEW_SEC_OPTION);
        assert_eq!(&v[..9], &[1, 2, 0, 20, 1, 0, 1, 0, SEC_ENTERPRISE]);
        assert_eq!(&v[9..11], &[2, 2]);
        assert_eq!(&v[11..15], &3600u32.to_be_bytes());
        // Three family-tagged endpoints: auth v6, unspecified acct, none.
        assert_eq!(&v[15..17], &[2, 0x20]);
        assert_eq!(&v[32..37], &[1, 0, 0, 0, 0]);
        assert_eq!(&v[37..42], &[1, 0, 0, 0, 0]);
        assert_eq!(&v[42..44], &1812u16.to_be_bytes());
        assert_eq!(&v[44..46], &0u16.to_be_bytes());
        assert_eq!(&v[46..48], &0u16.to_be_bytes());
        assert_eq!(&v[48..50], &6u16.to_be_bytes());
        assert_eq!(&v[50..], b"s3cret");
    }

    #[test]
    fn client_limit_maps_no_limit_to_the_dms_ceiling() {
        let mut w = psk();
        w.client_count = 0;
        assert_eq!(sec_option(&w).unwrap().1[4..6], 256u16.to_be_bytes());
        w.client_count = 200;
        assert_eq!(sec_option(&w).unwrap().1[4..6], 200u16.to_be_bytes());
        w.client_count = 1000;
        assert_eq!(sec_option(&w).unwrap().1[4..6], 256u16.to_be_bytes());
    }

    #[test]
    fn enterprise_without_secret_is_dropped_and_hostnames_resolve() {
        assert!(wlan_config_update_request(1, &enterprise("192.0.2.10", None)).is_none());
        assert_eq!(
            resolve_endpoint("192.0.2.10"),
            Some("192.0.2.10".parse().unwrap())
        );
        // A host name resolves through the system resolver.
        assert!(resolve_endpoint("localhost").is_some());
    }

    #[test]
    fn request_matches_dms_order() {
        let msg = wlan_config_update_request(7, &enterprise("192.0.2.10", Some("s3cret")))
            .expect("request");
        assert_eq!(msg.hdr.msg_type, MsgType::WLAN_CONFIG_UPDATE_REQ);
        let elems: Vec<(u16, Vec<u8>)> =
            msg.elems.iter().map(|e| (e.tag, e.data.clone())).collect();
        assert_eq!(elems.len(), 2);
        assert_eq!(elems[0].0, MsgElemType::ADD_WLAN);
        assert_eq!(&elems[0].1[19..], b"corp");
        assert_eq!(elems[1].0, MsgElemType::VENDOR_SPECIFIC_PAYLOAD);
        let (_, rsv, tlvs) = vsp::split_value(&elems[1].1).expect("vsp");
        assert_eq!(rsv, 0);
        let (id, para) = sec_option(&enterprise("192.0.2.10", Some("s3cret"))).unwrap();
        assert_eq!(id, SEC_OPTION);
        assert_eq!(vsp::find(&tlvs, id), Some(&para[..]));
    }
}
