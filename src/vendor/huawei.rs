//! Huawei AirEngine (VRP) WTP overlay.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! AirEngine APs implement RFC 5415 with the standard 8-byte base header and a
//! one-octet Sequence Number, so the vendor-neutral framing applies. Three
//! device facts shape this overlay:
//!
//! - CAPWAP heartbeats default to a 25 s Echo interval with 6 retransmissions,
//!   not the RFC sample values, so the Configuration Status Response carries
//!   25 s.
//! - The WLAN push uses the standard IEEE 802.11 WLAN Configuration Request
//!   (3398913 = 0x0033DD01) carrying Add WLAN (1024) plus the IEEE 802.11
//!   Information Element (1029) with an RSN IE, one WLAN per message.
//! - Enterprise (802.1X) WLANs additionally need the AP's local WLAN profiles
//!   and RADIUS endpoint. Huawei carries that over a private configuration
//!   message (0x0007DB81) with a long-TLV stream inside the Vendor Specific
//!   Payload (37); each record uses the firmware's operation bitmask and a
//!   YANG path whose list instance is selected by `[profile-name=<name>]`.
//! - Per-VAP roaming switches (11k/11v/11r and band steering) and per-radio
//!   smart-roam thresholds (SNR and percentage-based rate) ride WCTRL private
//!   TLVs nested in the same Vendor Specific Payload: a 16-byte WCTRL object
//!   header followed by `[tag u16][len u16][value]` records.

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{anyhow, Result};

use crate::capwap::{CtrlMsg, MsgElemType, MsgType};
use crate::config::{self, Akm, Cipher, Pmf, SecurityPolicy, WlanConfig};
use crate::elements::{BaseElem, ImageIdentifier};
use crate::firmware::ImageInfo;
use crate::roaming::RoamingPolicy;

/// IANA enterprise number for Huawei Technologies, carried as the vendor
/// identifier in the AC Descriptor and the Vendor Specific Payload.
pub const VENDOR_ID: u32 = 2011;

/// Huawei private configuration request (0x0007DB81).
///
/// Vendor-specific CAPWAP message types carry the IANA enterprise number
/// (2011 = 0x0007DB) in the upper 16 bits; the AP answers with 0x0007DB82.
pub const HUAWEI_PRIVATE_CONFIG_REQ: u32 = 0x0007_db81;

/// Huawei private configuration response (0x0007DB82).
pub const HUAWEI_PRIVATE_CONFIG_RESP: u32 = 0x0007_db82;

/// Default CAPWAP heartbeat interval for the AP.
pub const ECHO_INTERVAL_SECS: u8 = 25;

/// Whether an RFC-framed request identifies a Huawei WTP.
///
/// Two wire signals are used: the Huawei enterprise number (2011) in the WTP
/// Board Data (RFC 5415 4.6.40) or the Vendor Specific Payload (37), or a
/// product string (`AirEngine` / `HUAWEI`) anywhere in the request.
pub fn looks_like_huawei(req: &[u8]) -> bool {
    if req.len() >= 16 {
        let mut off = 16;
        while off + 4 <= req.len() {
            let tag = u16::from_be_bytes([req[off], req[off + 1]]);
            let len = u16::from_be_bytes([req[off + 2], req[off + 3]]) as usize;
            let Some(value) = req.get(off + 4..off + 4 + len) else {
                break;
            };
            let is_vendor = matches!(
                tag,
                MsgElemType::WTP_BOARD_DATA | MsgElemType::VENDOR_SPECIFIC_PAYLOAD
            );
            if is_vendor
                && value.len() >= 4
                && u32::from_be_bytes([value[0], value[1], value[2], value[3]]) == VENDOR_ID
            {
                return true;
            }
            off += 4 + len;
        }
    }
    contains(req, b"AirEngine") || contains(req, b"HUAWEI")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Vendor sub-TLV identifiers inside the Vendor Specific Payload (element 37),
/// as decoded by the AirEngine WTP (`wcwp_client_decode.c`). Each value is a
/// 4-byte big-endian integer.
pub const SUB_TLV_DTLS_NO_AUTH: u16 = 0x00b0;
pub const SUB_TLV_DTLS_SWITCH: u16 = 0x07da;
pub const SUB_TLV_DTLS_METHOD: u16 = 0x07ef;
/// `DtlsPskValue` carried in a Change State Event Response (message 12).
pub const SUB_TLV_DTLS_PSK_VALUE: u16 = 0x0ff4;
/// `DtlsMethod` value selecting the GCM PSK suite (the CBC method is 0).
pub const DTLS_METHOD_GCM: u32 = 1;

/// Encode the Huawei Vendor Specific Payload (element 37): the enterprise
/// number followed by sub-TLVs as `[type u16 BE][len u16 BE][value]`.
pub fn vendor_payload(sub_tlvs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = VENDOR_ID.to_be_bytes().to_vec();
    for (ty, value) in sub_tlvs {
        out.extend_from_slice(&ty.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    }
    out
}

/// Discovery Response for a Huawei AirEngine WTP.
///
/// The RFC element set carries the Huawei enterprise number in the AC
/// Descriptor. The Vendor Specific Payload (37) steers the WTP's DTLS choice:
///
/// - `bootstrap`: `DtlsSwitch=0` makes `WCWP_DtlsGetClientSwitch` skip DTLS so
///   the WTP joins over plaintext for approval and PSK provisioning.
///   `DtlsNoAuth=0` matches the firmware AC encoder's default and avoids the
///   enhanced-mode branch that sometimes skips DTLS.
/// - secure: `DtlsSwitch=1` starts DTLS, `DtlsMethod=1` selects the GCM PSK
///   suite (`PSK-AES128-GCM-SHA256`, the suite rtc-dtls implements), and
///   `DtlsNoAuth=1` keeps the WTP's enhanced branch from skipping DTLS
///   unconditionally: that branch attempts a handshake when DtlsNoAuth is
///   non-zero and returns no DTLS when it is zero, while the plain branch uses
///   `DtlsSwitch` and ignores it.
pub fn discovery_response(
    req: &[u8],
    ac_ips: &[Ipv4Addr],
    ac_name: &[u8],
    bootstrap: bool,
) -> Option<Vec<u8>> {
    // RFC 5415 Discovery Request: 8-byte base header, Message Type at
    // [8..12] (Discovery Request = 1), 1-byte sequence at [12].
    if req.len() < 16 || req[11] != 1 {
        return None;
    }
    let payload = if bootstrap {
        vendor_payload(&[
            (SUB_TLV_DTLS_SWITCH, &0u32.to_be_bytes()),
            (SUB_TLV_DTLS_NO_AUTH, &0u32.to_be_bytes()),
        ])
    } else {
        vendor_payload(&[
            (SUB_TLV_DTLS_SWITCH, &1u32.to_be_bytes()),
            (SUB_TLV_DTLS_METHOD, &DTLS_METHOD_GCM.to_be_bytes()),
            (SUB_TLV_DTLS_NO_AUTH, &1u32.to_be_bytes()),
        ])
    };
    Some(
        config::discovery_response(req[12] as u32, ac_ips, ac_name, VENDOR_ID)
            .add_elem(MsgElemType::VENDOR_SPECIFIC_PAYLOAD, &payload)
            .encode_for(crate::vendor::framing::CtrlFrame::Rfc),
    )
}

/// Vendor Specific Payload for the Change State Event Response that delivers
/// the bootstrap PSK. The value is the NUL-terminated PSK string; the length
/// field includes the terminator (`len = strlen + 1`), as the AP decoder
/// (`0x77f294`) and msg12 handler (`0x785a20`) expect.
pub fn psk_provision_element(psk: &str) -> Option<Vec<u8>> {
    if !crate::bootstrap::valid_psk(psk) {
        return None;
    }
    let mut value = psk.as_bytes().to_vec();
    value.push(0);
    Some(vendor_payload(&[(SUB_TLV_DTLS_PSK_VALUE, &value)]))
}

/// Huawei firmware update private TLV tags (inside element 37 or, for
/// Config Update Request, the same TLV framing under the vendor id).
pub const SUB_TLV_FULL_UPDATE_MODE: u16 = 0x01a1;
pub const SUB_TLV_PATCH_UPDATE_MODE: u16 = 0x01a5;
pub const SUB_TLV_AC_UPDATE_MODE: u16 = 0x0190;
pub const SUB_TLV_BREAKPOINT_CAP: u16 = 0x01a2;
pub const SUB_TLV_FILE_NAME: u16 = 0x01a9;
pub const SUB_TLV_FILE_OPERATION: u16 = 0x01ab;
pub const SUB_TLV_PIECE_FORMAT: u16 = 0x019f;
pub const SUB_TLV_UPDATE_CONTINUE: u16 = 0x01a4;
pub const SUB_TLV_UPDATE_RESULT: u16 = 0x0193;
pub const SUB_TLV_PATCH_VERSION: u16 = 0x01a6;
pub const SUB_TLV_PROGRESS: u16 = 0x0197;
pub const SUB_TLV_MOD_INFO: u16 = 0x01ae;
pub const SUB_TLV_RESET_DELAY: u16 = 0x0086;
pub const SUB_TLV_RESET_FLAG: u16 = 0x13b7;
pub const SUB_TLV_RESET_REASON: u16 = 0x13eb;
/// AC update mode value selecting CAPWAP AC-mode (`WLBM_UpdateStart` method 1).
pub const AC_UPDATE_MODE: u32 = 1;
/// Reset reason the AirEngine AC sends after a firmware update (`0x17`).
pub const RESET_REASON_UPDATE: u32 = 0x17;
/// Top-level Huawei BiosInfo element required in a Join Response carrying an
/// Image Identifier; the AP decoder requires exactly 64 bytes.
pub const BIOS_INFO_ELEM: u16 = 0x07d8;
/// Maximum image payload per CAPWAP piece; the AP global block size is 0x3fc.
pub const IMAGE_BLOCK_SIZE: usize = 1020;

/// Huawei WTP Descriptor sub-TLV versions reported in the Join Request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WtpVersionInfo {
    pub software: Option<String>,
    pub hardware: Option<String>,
    pub model: Option<String>,
}

/// Parse Huawei WTP Descriptor records: repeated
/// `[vendor id u32 BE][type u16 BE][len u16 BE][value]`.
fn parse_vendor_records(body: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let head = body.get(pos..pos + 8)?;
        if u32::from_be_bytes([head[0], head[1], head[2], head[3]]) != VENDOR_ID {
            return None;
        }
        let ty = u16::from_be_bytes([head[4], head[5]]);
        let len = u16::from_be_bytes([head[6], head[7]]) as usize;
        pos += 8;
        let value = body.get(pos..pos + len)?;
        out.push((ty, value.to_vec()));
        pos += len;
    }
    (!out.is_empty()).then_some(out)
}

fn trim_c_string(data: &[u8]) -> Option<String> {
    let text: Vec<u8> = data.iter().copied().take_while(|b| *b != 0).collect();
    let s = String::from_utf8(text).ok()?;
    let s = s.trim();
    if s.is_empty() || !s.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return None;
    }
    Some(s.to_string())
}

fn looks_like_version(s: &str) -> bool {
    s.len() >= 8 && s.starts_with('V') && s.bytes().any(|b| b == b'R')
}

/// Parse the Huawei WTP Descriptor element value (tag 39) for the software
/// and hardware version strings. The AP encodes type 0/1/3 records, each
/// prefixed with the Huawei enterprise number.
pub fn parse_wtp_descriptor(body: &[u8]) -> Option<WtpVersionInfo> {
    let records = parse_vendor_records(body)?;
    let mut info = WtpVersionInfo::default();
    for (ty, value) in &records {
        let text = trim_c_string(value);
        match ty {
            0 => info.software = text,
            1 => info.hardware = text,
            3 => info.model = text,
            _ => {}
        }
    }
    if !info.software.as_deref().is_some_and(looks_like_version) {
        info.software = records
            .iter()
            .filter_map(|(_, value)| trim_c_string(value))
            .find(|s| looks_like_version(s));
    }
    (info.software.is_some() || info.hardware.is_some() || info.model.is_some()).then_some(info)
}

/// Split an element-37 value carrying Huawei's 4-byte vendor id followed by
/// `[tag u16 BE][len u16 BE][value]` private TLVs.
pub fn split_vendor_tlvs(value: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
    if value.len() < 4 {
        return None;
    }
    if u32::from_be_bytes([value[0], value[1], value[2], value[3]]) != VENDOR_ID {
        return None;
    }
    let mut pos = 4usize;
    let mut out = Vec::new();
    while pos < value.len() {
        let head = value.get(pos..pos + 4)?;
        let tag = u16::from_be_bytes([head[0], head[1]]);
        let len = u16::from_be_bytes([head[2], head[3]]) as usize;
        pos += 4;
        let body = value.get(pos..pos + len)?;
        out.push((tag, body.to_vec()));
        pos += len;
    }
    Some(out)
}

/// Encode an element-37 value from owned private TLVs.
pub fn encode_vendor_tlvs(tlvs: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut out = VENDOR_ID.to_be_bytes().to_vec();
    for (tag, value) in tlvs {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    }
    out
}

/// All Huawei private TLVs carried in the message's Vendor Specific Payload
/// elements.
pub fn message_private_tlvs(msg: &CtrlMsg) -> Vec<(u16, Vec<u8>)> {
    msg.find_elems(MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
        .filter_map(|elem| split_vendor_tlvs(&elem.data))
        .flatten()
        .collect()
}

/// Result Code element value as a big-endian u32 (Huawei uses 4 bytes; accept
/// the RFC one-byte form as well).
pub fn result_code_be(msg: &CtrlMsg) -> Option<u32> {
    let elem = msg.find_elems(MsgElemType::RESULT_CODE).next()?;
    match elem.data.as_slice() {
        [b0, b1, b2, b3, ..] => Some(u32::from_be_bytes([*b0, *b1, *b2, *b3])),
        [b0] => Some(u32::from(*b0)),
        _ => None,
    }
}

/// Join Response with the standard Huawei element set. `version` advertises a
/// full system image (Image Identifier + 64-byte BiosInfo) so the AP compares
/// it against its startup package and requests an update when it differs.
pub fn join_response_with_image(
    seq: u32,
    ac_ip: Ipv4Addr,
    ac_name: &[u8],
    ok: bool,
    version: Option<&str>,
) -> CtrlMsg {
    let result = if ok { 0u32 } else { 1u32 };
    let mut msg = CtrlMsg::new(MsgType::JOIN_RESP, seq)
        .add_elem(MsgElemType::RESULT_CODE, &result.to_be_bytes())
        .add_element(BaseElem::AcName(ac_name.to_vec()))
        .add_elem(
            MsgElemType::AC_DESCRIPTOR,
            &config::ac_descriptor("1.0", "1.0", VENDOR_ID),
        );
    if ok {
        msg = msg
            .add_elem(MsgElemType::ECN_SUPPORT, &[1])
            .add_elem(MsgElemType::CAPWAP_LOCAL_IPV4_ADDR, &ac_ip.octets())
            .add_elem(
                MsgElemType::CAPWAP_CTRL_IPV4_ADDR,
                &config::control_ipv4_entry(ac_ip, 0),
            );
        if let Some(version) = version {
            msg = msg
                .add_elem(
                    MsgElemType::IMAGE_ID,
                    &ImageIdentifier::new(VENDOR_ID, version.as_bytes().to_vec()).encode(true),
                )
                .add_elem(BIOS_INFO_ELEM, &[0u8; 64]);
        }
    } else {
        msg = msg.add_elem(
            MsgElemType::CAPWAP_CTRL_IPV4_ADDR,
            &config::control_ipv4_entry(Ipv4Addr::LOCALHOST, 0),
        );
    }
    msg
}

/// Join Response: the standards element set with the Huawei enterprise number
/// in the AC Descriptor.
pub fn join_response(seq: u32, ac_ip: Ipv4Addr, ac_name: &[u8], ok: bool) -> CtrlMsg {
    join_response_with_image(seq, ac_ip, ac_name, ok, None)
}

/// Config Update Request triggering a full-image update in Run state:
/// element 25 carries the target version and private TLV 0x1a1 selects the
/// update mode (0, 3 or 4 are accepted by the AP; 0 is the default).
pub fn config_update_request_full(seq: u32, version: &str, mode: u32) -> CtrlMsg {
    let vendor = encode_vendor_tlvs(&[(SUB_TLV_FULL_UPDATE_MODE, mode.to_be_bytes().to_vec())]);
    CtrlMsg::new(MsgType::CONFIG_UPDATE_REQ, seq)
        .add_elem(
            MsgElemType::IMAGE_ID,
            &ImageIdentifier::new(VENDOR_ID, version.as_bytes().to_vec()).encode(true),
        )
        .add_elem(MsgElemType::VENDOR_SPECIFIC_PAYLOAD, &vendor)
}

/// Config Update Request triggering a patch update: private TLV 0x1a5 carries
/// a 4-byte mode followed by the patch version in a 128-byte NUL-padded field
/// (the AP requires a value length of at least 132 bytes).
pub fn config_update_request_patch(seq: u32, version: &str, mode: u32) -> CtrlMsg {
    let mut value = vec![0u8; 4 + 128];
    value[..4].copy_from_slice(&mode.to_be_bytes());
    let bytes = version.as_bytes();
    let n = bytes.len().min(127);
    value[4..4 + n].copy_from_slice(&bytes[..n]);
    let vendor = encode_vendor_tlvs(&[(SUB_TLV_PATCH_UPDATE_MODE, value)]);
    CtrlMsg::new(MsgType::CONFIG_UPDATE_REQ, seq)
        .add_elem(MsgElemType::VENDOR_SPECIFIC_PAYLOAD, &vendor)
}

/// Image Data Response answering the AP's Image Data Request: 4-byte Result
/// Code 0, Image Information (size + MD5), and the AC-mode configuration
/// (0x190 mode 1, 0x1a2 new piece mode, 0x1a9 file name, 0x1ab operation 0).
pub fn image_data_response_config(seq: u32, info: &ImageInfo, file_name: &str) -> CtrlMsg {
    let mut name = file_name.as_bytes().to_vec();
    name.push(0);
    let mut breakpoint = vec![0u8; 32];
    breakpoint[0] = 1;
    let vendor = encode_vendor_tlvs(&[
        (
            SUB_TLV_AC_UPDATE_MODE,
            AC_UPDATE_MODE.to_be_bytes().to_vec(),
        ),
        (SUB_TLV_BREAKPOINT_CAP, breakpoint),
        (SUB_TLV_FILE_NAME, name),
        (SUB_TLV_FILE_OPERATION, 0u32.to_be_bytes().to_vec()),
    ]);
    CtrlMsg::new(MsgType::IMAGE_DATA_RESP, seq)
        .add_elem(MsgElemType::RESULT_CODE, &0u32.to_be_bytes())
        .add_elem(MsgElemType::IMAGE_INFO, &info.encode())
        .add_elem(MsgElemType::VENDOR_SPECIFIC_PAYLOAD, &vendor)
}

/// Image Data Request carrying one Huawei image piece. The new 8-byte header
/// is `[type][2][0][0][index u32 BE]` (type 1 normal, 2 tail); element 37 with
/// private TLV 0x19f selects the new header format before element 24.
pub fn image_piece_request(seq: u32, tail: bool, index: u32, data: &[u8]) -> CtrlMsg {
    let mut piece = Vec::with_capacity(8 + data.len());
    piece.push(if tail { 2 } else { 1 });
    piece.extend_from_slice(&[2, 0, 0]);
    piece.extend_from_slice(&index.to_be_bytes());
    piece.extend_from_slice(data);
    let vendor = encode_vendor_tlvs(&[(SUB_TLV_PIECE_FORMAT, 1u32.to_be_bytes().to_vec())]);
    CtrlMsg::new(MsgType::IMAGE_DATA_REQ, seq)
        .add_elem(MsgElemType::VENDOR_SPECIFIC_PAYLOAD, &vendor)
        .add_elem(MsgElemType::IMAGE_DATA, &piece)
}

/// Reset Request carrying Huawei's reset private TLVs (0x86 delay flag,
/// 0x13b7 flag byte, 0x13eb reason). The AP only honours it in Run state.
pub fn reset_request(seq: u32, image_name: &[u8]) -> CtrlMsg {
    let name = if image_name.is_empty() {
        b"all_version".to_vec()
    } else {
        image_name.to_vec()
    };
    let vendor = encode_vendor_tlvs(&[
        (SUB_TLV_RESET_DELAY, 1u32.to_be_bytes().to_vec()),
        (SUB_TLV_RESET_FLAG, vec![0]),
        (
            SUB_TLV_RESET_REASON,
            RESET_REASON_UPDATE.to_be_bytes().to_vec(),
        ),
    ]);
    CtrlMsg::new(MsgType::RESET_REQ, seq)
        .add_elem(
            MsgElemType::IMAGE_ID,
            &ImageIdentifier::new(VENDOR_ID, name).encode(true),
        )
        .add_elem(MsgElemType::VENDOR_SPECIFIC_PAYLOAD, &vendor)
}

/// Configuration Status Response. It carries no WLAN configuration: the WLANs
/// go out in the Run state over the IEEE 802.11 WLAN Configuration Request,
/// and enterprise WLANs also take their profiles and RADIUS endpoint over the
/// private configuration message.
///
/// CAPWAP Timers (12) carries Huawei's 25 s Echo default, and WTP Fallback (40)
/// is disabled (2) so a WTP that loses the AC keeps retrying instead of
/// bridging locally.
pub fn config_status_response(seq: u32) -> CtrlMsg {
    config::config_status_response(
        seq,
        &[
            BaseElem::CapwapTimers {
                disc_interval_secs: 20,
                echo_interval_secs: ECHO_INTERVAL_SECS,
            },
            BaseElem::WtpFallback(2),
        ],
    )
}

/// IEEE 802.11 WLAN Configuration Request (3398913) defining one WLAN:
/// Add WLAN (1024) plus, for a secured WLAN, the RSN IE in element 1029.
pub fn wlan_config_update_request(seq: u32, wlan: &WlanConfig) -> CtrlMsg {
    let mut msg = CtrlMsg::new(MsgType::WLAN_CONFIG_UPDATE_REQ, seq)
        .add_elem(MsgElemType::ADD_WLAN, &wlan.encode());
    if let Some(ie) = information_element(wlan) {
        msg = msg.add_elem(MsgElemType::INFORMATION_ELEMENT, &ie);
    }
    msg
}

/// IEEE 802.11 Information Element (1029, RFC 5416 6.6):
/// `radio | wlan | B|P|reserved | IE id | IE length | IE body`.
///
/// B and P are set so the WTP includes the IE in beacons and probe responses.
pub fn information_element(wlan: &WlanConfig) -> Option<Vec<u8>> {
    let body = rsn_ie(&wlan.security)?;
    let mut v = Vec::with_capacity(5 + body.len());
    v.push(wlan.radio_id);
    v.push(wlan.wlan_id);
    v.push(0xc0); // B = beacon, P = probe response
    v.push(0x30); // IEEE 802.11 RSN information element id
    v.push(body.len() as u8);
    v.extend_from_slice(&body);
    Some(v)
}

/// RSN IE body (IEEE 802.11-2020 9.4.2.24) for the policy's cipher/AKM/PMF.
fn rsn_ie(policy: &SecurityPolicy) -> Option<Vec<u8>> {
    if !policy.secured() {
        return None;
    }
    let mut v = Vec::with_capacity(24);
    v.extend_from_slice(&1u16.to_le_bytes()); // version
    let group = match policy.cipher {
        Cipher::Tkip => 2u8,
        Cipher::Ccmp | Cipher::TkipCcmp => 4,
    };
    v.extend_from_slice(&[0x00, 0x0f, 0xac, group]);
    let pairwise: &[u8] = match policy.cipher {
        Cipher::Tkip => &[2],
        Cipher::Ccmp => &[4],
        Cipher::TkipCcmp => &[2, 4],
    };
    v.push(pairwise.len() as u8);
    for cipher in pairwise {
        v.extend_from_slice(&[0x00, 0x0f, 0xac, *cipher]);
    }
    // Enterprise AKM suites are accompanied by the private configuration
    // (WLAN profiles and RADIUS endpoint), which carries the authentication
    // server.
    let akm: &[u8] = match policy.akm {
        Akm::Open => &[],
        Akm::Psk => &[2],
        Akm::PskSae => &[2, 8],
        Akm::Sae => &[8],
        Akm::Dot1x => &[1],
        Akm::FtDot1x => &[1, 3],
    };
    v.push(akm.len() as u8);
    for suite in akm {
        v.extend_from_slice(&[0x00, 0x0f, 0xac, *suite]);
    }
    let caps: u16 = match policy.pmf {
        Pmf::Disabled => 0,
        Pmf::Capable => 0x0080,
        Pmf::Required => 0x00c0,
    };
    v.extend_from_slice(&caps.to_le_bytes());
    Some(v)
}

/// Operation bitmask of one private-configuration TLV record.
///
/// Values are parsed from the firmware's `#` path prefix by libconf's
/// `conf_parse_confd_path`: C=0x01, D=0x02, U=0x04, M=0x10, B=0x20, S=0x40.
/// Combined prefixes such as `#CU` or `#BD` encode the bitwise OR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigOp(u32);

#[allow(non_upper_case_globals, dead_code)]
impl ConfigOp {
    pub const Base: Self = Self(0x20);
    pub const Create: Self = Self(0x01);
    pub const Update: Self = Self(0x04);
    pub const Delete: Self = Self(0x02);
    pub const Modify: Self = Self(0x10);
    pub const Set: Self = Self(0x40);

    pub fn as_u32(self) -> u32 {
        self.0
    }

    pub fn from_u32(value: u32) -> Option<Self> {
        const KNOWN: u32 = 0x01 | 0x02 | 0x04 | 0x10 | 0x20 | 0x40;
        (value & !KNOWN == 0).then_some(Self(value))
    }
}

const SSID_PROFILE: &str = "/huawei-wlan-ssid-profile:wlan-ssid-profile/ssid-profiles/ssid-profile";
const SECURITY_PROFILE: &str =
    "/huawei-wlan-security-profile:wlan-security-profile/security-profiles/security-profile";
const VAP_PROFILE: &str = "/huawei-wlan-vap-profile:wlan-vap-profile/vap-profiles/vap-profile";
const RADIUS_GROUP: &str = "/huawei-radius:radius/radius-server-groups/radius-server-group";
const DOT1X_ACCESS_PROFILE: &str =
    "/huawei-nac-dot1x:nac-dot1x/dot1x-access-profiles/dot1x-access-profile";
const NAC_AUTH_PROFILE: &str = "/huawei-nac:nac/authentication-profiles/authentication-profile";
const AUTH_SCHEME: &str = "/huawei-aaa:aaa/authentication-schemes/authentication-scheme";
const AAA_DOMAIN: &str = "/huawei-aaa:aaa/domains/domain";

fn profile_instance(base: &str, name: &str) -> String {
    format!("{base}[profile-name={name}]")
}

fn radius_group_path(group: &str) -> String {
    format!("{RADIUS_GROUP}[name={group}]")
}

/// Resolve a RADIUS endpoint to an IPv4 address for the Huawei
/// `radius-server-ipv4` path. Hostnames are resolved; IPv6 is rejected because
/// the AP's IPv4 list only accepts `inet:ipv4-address-no-zone`.
pub async fn resolve_radius_ipv4(server: &str, port: u16) -> Result<Ipv4Addr> {
    if let Ok(ip) = server.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => Ok(v4),
            IpAddr::V6(_) => Err(anyhow!(
                "Huawei radius-server-ipv4 does not accept IPv6 address {server}"
            )),
        };
    }
    let addrs = tokio::net::lookup_host((server, port))
        .await
        .map_err(|e| anyhow!("cannot resolve RADIUS server {server}: {e}"))?;
    addrs
        .filter_map(|addr| match addr.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .next()
        .ok_or_else(|| anyhow!("RADIUS server {server} has no IPv4 address"))
}

fn radius_server_path(group: &str, ip: Ipv4Addr, port: u16) -> String {
    format!(
        "{}/radius-server-ipv4s/radius-server-ipv4[server-type=authentication,\
         server-ip-address={ip},server-port={port},vpn-name=_public_]",
        radius_group_path(group)
    )
}

/// One configuration record: operation bitmask, YANG path and textual value.
///
/// The private payload is a big-endian `u32` header followed by records laid
/// out as `u32 op | u32 len1 | path | u32 len2 | value`. List instances are
/// carried in the path as `[profile-name=<name>]` predicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRecord {
    pub op: ConfigOp,
    pub path: String,
    pub value: String,
}

impl ConfigRecord {
    pub fn new(op: ConfigOp, path: impl Into<String>, value: impl Into<String>) -> Self {
        ConfigRecord {
            op,
            path: path.into(),
            value: value.into(),
        }
    }
}

/// Encode a private-configuration TLV stream (element 37 payload after the
/// vendor id).
///
/// The leading `u32` header is zero: the AP decoder uses its low bits to
/// select optional pre-parse handlers, none of which are needed for a plain
/// configuration push.
pub fn encode_config_payload(records: &[ConfigRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u32.to_be_bytes());
    for record in records {
        let path = record.path.as_bytes();
        out.extend_from_slice(&record.op.as_u32().to_be_bytes());
        out.extend_from_slice(&(path.len() as u32).to_be_bytes());
        out.extend_from_slice(path);
        out.extend_from_slice(&(record.value.len() as u32).to_be_bytes());
        out.extend_from_slice(record.value.as_bytes());
    }
    out
}

/// Decode a private-configuration TLV stream, returning the header and records.
#[allow(dead_code)]
pub fn decode_config_payload(buf: &[u8]) -> Option<(u32, Vec<ConfigRecord>)> {
    let mut pos = 0usize;
    let header = read_u32(buf, &mut pos)?;
    let mut out = Vec::new();
    while pos < buf.len() {
        let op = ConfigOp::from_u32(read_u32(buf, &mut pos)?)?;
        let len1 = read_u32(buf, &mut pos)? as usize;
        let path = buf.get(pos..pos + len1)?;
        pos += len1;
        let len2 = read_u32(buf, &mut pos)? as usize;
        let value = buf.get(pos..pos + len2)?;
        pos += len2;
        out.push(ConfigRecord {
            op,
            path: std::str::from_utf8(path).ok()?.to_string(),
            value: String::from_utf8_lossy(value).into_owned(),
        });
    }
    Some((header, out))
}

#[allow(dead_code)]
fn read_u32(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let bytes = buf.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Huawei private configuration request (0x0007DB81): element 37 carrying the
/// Huawei enterprise number followed by the TLV stream.
pub fn private_config_request(seq: u32, records: &[ConfigRecord]) -> CtrlMsg {
    let mut elem = VENDOR_ID.to_be_bytes().to_vec();
    elem.extend_from_slice(&encode_config_payload(records));
    CtrlMsg::new(HUAWEI_PRIVATE_CONFIG_REQ, seq)
        .add_elem(MsgElemType::VENDOR_SPECIFIC_PAYLOAD, &elem)
}

fn wpa_type(akm: Akm) -> Option<&'static str> {
    match akm {
        Akm::Open => None,
        Akm::Psk | Akm::Dot1x | Akm::FtDot1x => Some("wpa2"),
        Akm::PskSae => Some("wpa2-wpa3"),
        Akm::Sae => Some("wpa3"),
    }
}

fn cipher_name(cipher: Cipher) -> &'static str {
    match cipher {
        Cipher::Tkip => "tkip",
        Cipher::Ccmp => "aes",
        Cipher::TkipCcmp => "aes-tkip",
    }
}

fn pmf_name(pmf: Pmf) -> Option<&'static str> {
    match pmf {
        Pmf::Disabled => None,
        Pmf::Capable => Some("optional"),
        Pmf::Required => Some("mandatory"),
    }
}

/// Build the configuration records for an AP-as-NAS enterprise WLAN from
/// miniac's WLAN and RADIUS models.
///
/// Profile names derive from `wlan.wlan_id`; each profile instance is carried
/// by its YANG path predicate `[profile-name=<name>]`. Values are the YANG
/// textual forms expected by the firmware (for example `wpa2`, `aes`,
/// `optional`/`mandatory`, `_public_` for the default VPN).
pub fn enterprise_wlan_records(
    wlan: &WlanConfig,
    radius: &config::RadiusPolicy,
    auth_ip: Ipv4Addr,
) -> Result<Vec<ConfigRecord>> {
    if !(1..=16).contains(&wlan.wlan_id) {
        return Err(anyhow!(
            "Huawei WLAN slot {} is outside 1..=16",
            wlan.wlan_id
        ));
    }
    let ssid = String::from_utf8_lossy(&wlan.ssid).into_owned();
    let suffix = format!("{}-{}", wlan.radio_id, wlan.wlan_id);
    let ssid_profile = format!("miniac-ssid-{suffix}");
    let security_profile = format!("miniac-sec-{suffix}");
    let vap_profile = format!("miniac-vap-{suffix}");

    let ssid_node = profile_instance(SSID_PROFILE, &ssid_profile);
    let security_node = profile_instance(SECURITY_PROFILE, &security_profile);
    let vap_node = profile_instance(VAP_PROFILE, &vap_profile);

    let mut records = vec![
        // SSID profile
        ConfigRecord::new(ConfigOp::Create, ssid_node.clone(), ssid_profile.clone()),
        ConfigRecord::new(ConfigOp::Update, format!("{ssid_node}/ssid"), ssid),
        // Security profile
        ConfigRecord::new(
            ConfigOp::Create,
            format!("{security_node}/profile-name"),
            security_profile.clone(),
        ),
    ];
    if let Some(wpa) = wpa_type(wlan.security.akm) {
        records.push(ConfigRecord::new(
            ConfigOp::Update,
            format!("{security_node}/wpa-type"),
            wpa,
        ));
    }
    records.push(ConfigRecord::new(
        ConfigOp::Update,
        format!("{security_node}/wpa-parameter/encrption-method"),
        cipher_name(wlan.security.cipher),
    ));
    if wlan.security.akm.is_enterprise() {
        records.push(ConfigRecord::new(
            ConfigOp::Update,
            format!("{security_node}/wpa-parameter/dot1x-method"),
            "",
        ));
    } else if let Some(psk) = &wlan.security.psk {
        records.push(ConfigRecord::new(
            ConfigOp::Update,
            format!("{security_node}/wpa-parameter/pass-type"),
            "pass-phrase",
        ));
        records.push(ConfigRecord::new(
            ConfigOp::Update,
            format!("{security_node}/wpa-parameter/psk"),
            psk.clone(),
        ));
    }
    if let Some(pmf) = pmf_name(wlan.security.pmf) {
        records.push(ConfigRecord::new(
            ConfigOp::Update,
            format!("{security_node}/pmf"),
            pmf,
        ));
    }

    // VAP profile and the SSID/security bindings. The authentication binding
    // is added below after the NAC authentication profile exists.
    records.push(ConfigRecord::new(
        ConfigOp::Create,
        vap_node.clone(),
        vap_profile,
    ));
    records.push(ConfigRecord::new(
        ConfigOp::Update,
        format!("{vap_node}/huawei-wlan-ssid-profile:binding-ssid-profile/binding-ssid-profile"),
        ssid_profile,
    ));
    records.push(ConfigRecord::new(
        ConfigOp::Update,
        format!(
            "{vap_node}/huawei-wlan-security-profile:binding-security-profile/binding-security-profile"
        ),
        security_profile,
    ));

    if wlan.security.akm.is_enterprise() {
        let radius_group = format!("miniac-radius-{suffix}");
        let dot1x_profile = format!("miniac-dot1x-{suffix}");
        let auth_profile = format!("miniac-nac-{suffix}");
        let auth_scheme = format!("miniac-auth-{suffix}");
        let domain = format!("miniac-dom-{suffix}");
        let radius_group_node = radius_group_path(&radius_group);
        let radius_server_node = radius_server_path(&radius_group, auth_ip, radius.auth_port);
        let dot1x_node = format!("{DOT1X_ACCESS_PROFILE}[name={dot1x_profile}]");
        let nac_node = format!("{NAC_AUTH_PROFILE}[name={auth_profile}]");
        let scheme_node = format!("{AUTH_SCHEME}[authen-scheme-name={auth_scheme}]");
        let domain_node = format!("{AAA_DOMAIN}[name={domain}]");
        records.extend([
            // RADIUS server group and authentication server
            ConfigRecord::new(
                ConfigOp::Create,
                radius_group_node.clone(),
                radius_group.clone(),
            ),
            ConfigRecord::new(ConfigOp::Create, radius_server_node.clone(), ""),
            ConfigRecord::new(
                ConfigOp::Update,
                format!("{radius_server_node}/shared-key"),
                radius.secret.clone().unwrap_or_default(),
            ),
            // 802.1X access profile
            ConfigRecord::new(ConfigOp::Create, dot1x_node.clone(), dot1x_profile.clone()),
            ConfigRecord::new(
                ConfigOp::Update,
                format!("{dot1x_node}/authentication-method"),
                "eap",
            ),
            // AAA authentication scheme and domain bound to the RADIUS group
            ConfigRecord::new(ConfigOp::Create, scheme_node.clone(), auth_scheme.clone()),
            ConfigRecord::new(
                ConfigOp::Update,
                format!("{scheme_node}/authen-mode"),
                "radius",
            ),
            ConfigRecord::new(ConfigOp::Create, domain_node.clone(), domain.clone()),
            ConfigRecord::new(
                ConfigOp::Update,
                format!("{domain_node}/authen-scheme-name"),
                auth_scheme,
            ),
            ConfigRecord::new(
                ConfigOp::Update,
                format!("{domain_node}/radius-server-template"),
                radius_group,
            ),
            // NAC authentication profile: dot1x access profile + default domain
            ConfigRecord::new(ConfigOp::Create, nac_node.clone(), auth_profile.clone()),
            ConfigRecord::new(
                ConfigOp::Update,
                format!("{nac_node}/dot1x-access-profile"),
                dot1x_profile,
            ),
            ConfigRecord::new(
                ConfigOp::Update,
                format!("{nac_node}/default-domain/default-default-domain"),
                domain,
            ),
            // VAP authentication binding points to the NAC profile, not the
            // RADIUS server group (the firmware leafref is /hw-nac:nac/.../name).
            ConfigRecord::new(
                ConfigOp::Update,
                format!(
                    "{vap_node}/huawei-wlan-vap-profile:binding-authentication-profile/authentication-profile"
                ),
                auth_profile,
            ),
        ]);
    }

    // Huawei service-vlan is 1..=4094; 0 in miniac means untagged, which resets
    // the AP leaf to its default VLAN 1.
    let service_vlan = if wlan.vlan_id == 0 { 1 } else { wlan.vlan_id };
    records.push(ConfigRecord::new(
        ConfigOp::Update,
        format!("{vap_node}/service-vlan"),
        service_vlan.to_string(),
    ));
    Ok(records)
}

/// Delete the Huawei enterprise profiles previously created for one WLAN slot.
pub fn delete_wlan_profiles(radio_id: u8, wlan_id: u8) -> Vec<ConfigRecord> {
    let suffix = format!("{radio_id}-{wlan_id}");
    let ssid_node = profile_instance(SSID_PROFILE, &format!("miniac-ssid-{suffix}"));
    let security_node = profile_instance(SECURITY_PROFILE, &format!("miniac-sec-{suffix}"));
    let vap_node = profile_instance(VAP_PROFILE, &format!("miniac-vap-{suffix}"));
    let radius_group_node = radius_group_path(&format!("miniac-radius-{suffix}"));
    let dot1x_node = format!("{DOT1X_ACCESS_PROFILE}[name=miniac-dot1x-{suffix}]");
    let nac_node = format!("{NAC_AUTH_PROFILE}[name=miniac-nac-{suffix}]");
    let scheme_node = format!("{AUTH_SCHEME}[authen-scheme-name=miniac-auth-{suffix}]");
    let domain_node = format!("{AAA_DOMAIN}[name=miniac-dom-{suffix}]");
    vec![
        ConfigRecord::new(ConfigOp::Delete, vap_node, ""),
        ConfigRecord::new(ConfigOp::Delete, nac_node, ""),
        ConfigRecord::new(ConfigOp::Delete, domain_node, ""),
        ConfigRecord::new(ConfigOp::Delete, scheme_node, ""),
        ConfigRecord::new(ConfigOp::Delete, dot1x_node, ""),
        ConfigRecord::new(ConfigOp::Delete, radius_group_node, ""),
        ConfigRecord::new(ConfigOp::Delete, security_node, ""),
        ConfigRecord::new(ConfigOp::Delete, ssid_node, ""),
    ]
}

/// WCTRL private element tags nested in the Vendor Specific Payload (37).
///
/// The AirEngine AP registers these under CAPWAP message type 0x0033DD01
/// (WLAN Configuration Request) and decodes the VAP/radio target from the
/// 16-byte object header that follows the Huawei enterprise number.
pub const WCTRL_TLV_BAND_STEER_SWITCH: u16 = 0x0238;
pub const WCTRL_TLV_FT_11R_CFG: u16 = 0x0280;
pub const WCTRL_TLV_DOT11K_SWITCH: u16 = 0x02ed;
pub const WCTRL_TLV_DOT11V_SWITCH: u16 = 0x02ee;
/// Radio-scope load-balance switch (`u32 BE`, non-zero enables).
pub const WCTRL_TLV_LOAD_BALANCE_SWITCH: u16 = 0x0462;
/// Radio-scope smart-roam SNR margin (`u8` in an 8-byte record).
pub const WCTRL_TLV_SNR_MARGIN: u16 = 0x0469;
/// Radio-scope smart-roam SNR threshold record.
pub const WCTRL_TLV_SMART_ROAM_SNR: u16 = 0x049f;
/// Radio-scope quick-kickoff SNR record.
pub const WCTRL_TLV_KICKOFF_SNR: u16 = 0x04a0;
/// Radio-scope smart-roam rate threshold record.
pub const WCTRL_TLV_SMART_ROAM_RATE: u16 = 0x049d;
/// Radio-scope quick-kickoff rate threshold record.
pub const WCTRL_TLV_KICKOFF_RATE: u16 = 0x049e;

/// Huawei smart-roam thresholds are SNR (dB); miniac's policy uses RSSI (dBm).
/// The firmware defaults (SNR 20 dB / kick 15 dB) match RSSI -75 / -80 dBm
/// with a -95 dBm noise-floor assumption.
const HUAWEI_NOISE_FLOOR_DBM: i32 = -95;
const HUAWEI_MAX_SNR_DB: i32 = 44;

const WCTRL_OBJ_RADIO: u8 = 1;
const WCTRL_OBJ_VAP: u8 = 2;

/// One WCTRL private TLV: `[tag u16 BE][len u16 BE][value]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WctrlTlv {
    pub tag: u16,
    pub value: Vec<u8>,
}

impl WctrlTlv {
    pub fn new(tag: u16, value: impl Into<Vec<u8>>) -> Self {
        Self {
            tag,
            value: value.into(),
        }
    }
}

/// Object addressed by a WCTRL request header.
///
/// The AP validates `radio_id` in 0..=5 and derives the VAP index as
/// `radio_id * 16 + wlan_id - 1`, so `wlan_id` is one-based and the wire
/// `radio_id` is zero-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum WctrlObject {
    Radio { radio_id: u8 },
    Vap { radio_id: u8, wlan_id: u8 },
}

impl WctrlObject {
    fn msg_type(self) -> u32 {
        match self {
            Self::Radio { .. } => MsgType::CONFIG_UPDATE_REQ,
            Self::Vap { .. } => MsgType::WLAN_CONFIG_UPDATE_REQ,
        }
    }

    fn header(self) -> [u8; 16] {
        let mut header = [0u8; 16];
        match self {
            Self::Radio { radio_id } => {
                header[0] = WCTRL_OBJ_RADIO;
                header[2] = radio_id;
            }
            Self::Vap { radio_id, wlan_id } => {
                header[0] = WCTRL_OBJ_VAP;
                header[1] = wlan_id;
                header[2] = radio_id;
            }
        }
        header
    }
}

/// Encode the Vendor Specific Payload value for a WCTRL request:
/// `[vendor id u32 BE][16-byte object header][nested TLVs]`.
pub fn wctrl_payload(object: WctrlObject, tlvs: &[WctrlTlv]) -> Vec<u8> {
    let mut out = VENDOR_ID.to_be_bytes().to_vec();
    out.extend_from_slice(&object.header());
    for tlv in tlvs {
        out.extend_from_slice(&tlv.tag.to_be_bytes());
        out.extend_from_slice(&(tlv.value.len() as u16).to_be_bytes());
        out.extend_from_slice(&tlv.value);
    }
    out
}

/// Build a WCTRL configuration request for `object`.
pub fn wctrl_request(seq: u32, object: WctrlObject, tlvs: &[WctrlTlv]) -> CtrlMsg {
    CtrlMsg::new(object.msg_type(), seq).add_elem(
        MsgElemType::VENDOR_SPECIFIC_PAYLOAD,
        &wctrl_payload(object, tlvs),
    )
}

/// 802.11k switch: one byte, `1` enables RRM on the addressed VAP.
pub fn wctrl_dot11k(enabled: bool) -> WctrlTlv {
    WctrlTlv::new(WCTRL_TLV_DOT11K_SWITCH, vec![u8::from(enabled)])
}

/// 802.11v switch: one byte, `1` enables BTM on the addressed VAP.
pub fn wctrl_dot11v(enabled: bool) -> WctrlTlv {
    WctrlTlv::new(WCTRL_TLV_DOT11V_SWITCH, vec![u8::from(enabled)])
}

/// Band steering switch: one byte, `1` enables band steering on the VAP.
pub fn wctrl_band_steer(enabled: bool) -> WctrlTlv {
    WctrlTlv::new(WCTRL_TLV_BAND_STEER_SWITCH, vec![u8::from(enabled)])
}

/// 802.11r FT configuration: `[ftSwitch, reassocTimeout, privateFt, overDs]`.
///
/// The firmware converts these four bytes into its 8-byte VAP FT config:
/// bitmap bit 0 = FT switch, bit 1 = over-DS, byte 4 = private FT, byte 5 =
/// reassociation timeout. A zero timeout defaults to 1 second on the AP.
/// Enabling FT advertises both over-air and over-the-DS; over-air remains
/// usable when the APs do not share a distribution segment.
pub fn wctrl_ft_11r(enabled: bool) -> WctrlTlv {
    WctrlTlv::new(
        WCTRL_TLV_FT_11R_CFG,
        vec![u8::from(enabled), 1, 0, u8::from(enabled)],
    )
}

fn rssi_to_snr(rssi: i32) -> u8 {
    (rssi - HUAWEI_NOISE_FLOOR_DBM).clamp(0, HUAWEI_MAX_SNR_DB) as u8
}

/// Load-balance switch for a radio: `u32 BE`, `1` enables.
pub fn wctrl_load_balance(enabled: bool) -> WctrlTlv {
    WctrlTlv::new(
        WCTRL_TLV_LOAD_BALANCE_SWITCH,
        u32::from(enabled).to_be_bytes().to_vec(),
    )
}

/// Smart-roam SNR threshold record: `[switch, snrThreshold, 0...]`.
pub fn wctrl_smart_roam_snr(enabled: bool, snr_threshold: u8) -> WctrlTlv {
    WctrlTlv::new(
        WCTRL_TLV_SMART_ROAM_SNR,
        vec![u8::from(enabled), snr_threshold, 0, 0, 0, 0, 0, 0],
    )
}

/// Quick-kickoff SNR record.
///
/// Wire layout is `[switch, kickoffSnr, u16 timeout, highMargin, lowMargin,
/// 0, 0]`; the AP reorders it into its 8-byte radio config.
pub fn wctrl_kickoff_snr(enabled: bool, kickoff_snr: u8, high_margin: u8) -> WctrlTlv {
    WctrlTlv::new(
        WCTRL_TLV_KICKOFF_SNR,
        vec![u8::from(enabled), kickoff_snr, 0, 0, high_margin, 0, 0, 0],
    )
}

/// SNR margin record: byte 0 is the high margin in dB.
pub fn wctrl_snr_margin(high_margin: u8) -> WctrlTlv {
    WctrlTlv::new(WCTRL_TLV_SNR_MARGIN, vec![high_margin, 0, 0, 0, 0, 0, 0, 0])
}

/// Smart-roam rate threshold record.
///
/// Wire layout is `[switch, 0, threshold u16 BE, 0...]`; the AP keeps the
/// 4-byte radio config `[switch, 0, threshold u16]`. The threshold is a
/// percentage (1..=100) matching the firmware's "Smart-roam rate threshold(%)".
pub fn wctrl_smart_roam_rate(enabled: bool, threshold: u8) -> WctrlTlv {
    let mut value = vec![u8::from(enabled), 0];
    value.extend_from_slice(&u16::from(threshold).to_be_bytes());
    value.extend_from_slice(&[0, 0, 0, 0]);
    WctrlTlv::new(WCTRL_TLV_SMART_ROAM_RATE, value)
}

/// Quick-kickoff rate threshold record; same layout as
/// [`wctrl_smart_roam_rate`] with the firmware's percentage unit.
pub fn wctrl_kickoff_rate(enabled: bool, threshold: u8) -> WctrlTlv {
    let mut value = vec![u8::from(enabled), 0];
    value.extend_from_slice(&u16::from(threshold).to_be_bytes());
    value.extend_from_slice(&[0, 0, 0, 0]);
    WctrlTlv::new(WCTRL_TLV_KICKOFF_RATE, value)
}

/// Build the per-radio WCTRL steering request for an AirEngine AP.
///
/// Load balancing is kept enabled (the AP default), and miniac's RSSI policy
/// is mapped to Huawei's SNR thresholds with a -95 dBm noise floor. The rate
/// policy maps to the firmware's percentage-based smart-roam and quick-kickoff
/// rate thresholds. `period` and `tier`/`mode` have no Huawei smart-roam
/// equivalent and are left at the AP defaults.
pub fn wctrl_roaming_radio_request(seq: u32, radio_id: u8, policy: &RoamingPolicy) -> CtrlMsg {
    let object = WctrlObject::Radio {
        radio_id: radio_id.saturating_sub(1),
    };
    let snr = rssi_to_snr(policy.rssi);
    let kick_snr = rssi_to_snr(policy.kick_rssi);
    let margin = (policy.rssi - policy.kick_rssi).clamp(0, HUAWEI_MAX_SNR_DB) as u8;
    wctrl_request(
        seq,
        object,
        &[
            wctrl_load_balance(true),
            wctrl_smart_roam_snr(policy.rssi_steer, snr),
            wctrl_kickoff_snr(policy.rssi_steer, kick_snr, margin),
            wctrl_snr_margin(margin),
            wctrl_smart_roam_rate(policy.rate_steer, policy.rate),
            wctrl_kickoff_rate(policy.rate_steer, policy.kick_rate),
        ],
    )
}

/// Build the per-VAP WCTRL roaming request for an AirEngine WLAN.
///
/// `radio_id` is miniac's one-based radio number; the WCTRL header carries the
/// AP's zero-based radio index and the one-based WLAN id.
pub fn wctrl_roaming_vap_request(
    seq: u32,
    radio_id: u8,
    wlan_id: u8,
    policy: &RoamingPolicy,
) -> CtrlMsg {
    let object = WctrlObject::Vap {
        radio_id: radio_id.saturating_sub(1),
        wlan_id,
    };
    wctrl_request(
        seq,
        object,
        &[
            wctrl_dot11k(policy.dot11k),
            wctrl_dot11v(policy.dot11v),
            wctrl_ft_11r(policy.dot11r),
            wctrl_band_steer(policy.band_steer),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthType;

    /// RFC-framed request carrying top-level elements.
    fn request(elems: &[(u16, &[u8])]) -> Vec<u8> {
        let body: Vec<u8> = elems
            .iter()
            .flat_map(|(tag, value)| {
                let mut v = tag.to_be_bytes().to_vec();
                v.extend_from_slice(&(value.len() as u16).to_be_bytes());
                v.extend_from_slice(value);
                v
            })
            .collect();
        let mut pkt = vec![0u8; 16];
        pkt[8..12].copy_from_slice(&1u32.to_be_bytes());
        pkt[12] = 7;
        pkt[13..15].copy_from_slice(&((body.len() as u16) + 3).to_be_bytes());
        pkt.extend_from_slice(&body);
        pkt
    }

    #[test]
    fn detects_board_data_vendor_id() {
        let mut body = VENDOR_ID.to_be_bytes().to_vec();
        body.extend_from_slice(&[0, 0, 0, 0]);
        let req = request(&[(MsgElemType::WTP_BOARD_DATA, &body)]);
        assert!(looks_like_huawei(&req));
    }

    #[test]
    fn detects_airengine_model_string() {
        let req = request(&[(
            MsgElemType::WTP_BOARD_DATA,
            b"\x00\x00\x00\x00\x00\x0bAirEngine 5773",
        )]);
        assert!(looks_like_huawei(&req));
    }

    #[test]
    fn plain_rfc_request_is_not_huawei() {
        let req = request(&[
            (MsgElemType::DISC_TYPE, &[1]),
            (MsgElemType::WTP_NAME, b"wtp"),
        ]);
        assert!(!looks_like_huawei(&req));
    }

    #[test]
    fn detects_huawei_join_request() {
        let mut body = VENDOR_ID.to_be_bytes().to_vec();
        body.extend_from_slice(&[0, 0, 0, 0]);
        let mut req = request(&[(MsgElemType::WTP_BOARD_DATA, &body)]);
        // Join Request (message type 3) carries the same elements as Discovery.
        req[8..12].copy_from_slice(&3u32.to_be_bytes());
        assert!(looks_like_huawei(&req));
        assert_eq!(
            crate::vendor::profile::VendorProfile::detect(&req),
            crate::vendor::profile::VendorProfile::Huawei
        );
    }

    #[test]
    fn discovery_response_bootstrap_disables_dtls() {
        let req = request(&[]);
        let resp = discovery_response(&req, &[Ipv4Addr::new(192, 0, 2, 1)], b"miniac", true)
            .expect("response");
        let msg =
            CtrlMsg::decode(crate::vendor::framing::CtrlFrame::Rfc, &resp[8..]).expect("decode");
        assert_eq!(msg.hdr.msg_type, MsgType::DISC_RESP);
        let payload = msg
            .find_elems(MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .next()
            .expect("vendor payload");
        assert_eq!(&payload.data[..4], &VENDOR_ID.to_be_bytes());
        // DtlsSwitch (0x07da) = 0, DtlsNoAuth (0x00b0) = 0.
        assert_eq!(
            &payload.data[4..],
            &[
                0x07, 0xda, 0x00, 0x04, 0, 0, 0, 0, //
                0x00, 0xb0, 0x00, 0x04, 0, 0, 0, 0,
            ]
        );
    }

    #[test]
    fn discovery_response_secure_selects_psk_gcm() {
        let req = request(&[]);
        let resp = discovery_response(&req, &[Ipv4Addr::new(192, 0, 2, 1)], b"miniac", false)
            .expect("response");
        let msg =
            CtrlMsg::decode(crate::vendor::framing::CtrlFrame::Rfc, &resp[8..]).expect("decode");
        let payload = msg
            .find_elems(MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .next()
            .expect("vendor payload");
        assert_eq!(&payload.data[..4], &VENDOR_ID.to_be_bytes());
        // DtlsSwitch (0x07da) = 1, DtlsMethod (0x07ef) = 1 (GCM),
        // DtlsNoAuth (0x00b0) = 1 (do not skip DTLS in the enhanced branch).
        assert_eq!(
            &payload.data[4..],
            &[
                0x07, 0xda, 0x00, 0x04, 0, 0, 0, 1, //
                0x07, 0xef, 0x00, 0x04, 0, 0, 0, 1, //
                0x00, 0xb0, 0x00, 0x04, 0, 0, 0, 1,
            ]
        );
    }

    #[test]
    fn psk_provision_element_has_nul_terminated_value() {
        let payload = psk_provision_element("Abc12345").expect("payload");
        assert_eq!(&payload[..4], &VENDOR_ID.to_be_bytes());
        assert_eq!(&payload[4..8], &[0x0f, 0xf4, 0x00, 0x09]);
        assert_eq!(&payload[8..], b"Abc12345\0");
        assert!(psk_provision_element("12345").is_none());
        assert!(psk_provision_element(&"x".repeat(33)).is_none());
    }

    #[test]
    fn discovery_response_rejects_non_discovery_request() {
        let mut req = request(&[]);
        req[11] = 3;
        assert!(discovery_response(&req, &[Ipv4Addr::LOCALHOST], b"miniac", true).is_none());
        assert!(discovery_response(&[0u8; 8], &[Ipv4Addr::LOCALHOST], b"miniac", true).is_none());
    }

    #[test]
    fn config_status_response_carries_huawei_timers() {
        let msg = config_status_response(6);
        let timers = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::CAPWAP_TIMERS)
            .expect("timers");
        assert_eq!(timers.data, vec![20, ECHO_INTERVAL_SECS]);
        let fallback = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::WTP_FALLBACK)
            .expect("fallback");
        assert_eq!(fallback.data, vec![2]);
        assert!(msg.elems.iter().any(|e| e.tag == MsgElemType::RESULT_CODE));
    }

    #[test]
    fn join_response_carries_enterprise_number() {
        let msg = join_response(3, Ipv4Addr::new(192, 0, 2, 1), b"miniac", true);
        let desc = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::AC_DESCRIPTOR)
            .expect("descriptor");
        // AC Descriptor: 12-byte base field set, then sub-element vendor id.
        assert_eq!(&desc.data[12..16], &VENDOR_ID.to_be_bytes());
    }

    #[test]
    fn wlan_request_carries_add_wlan_and_rsn_ie() {
        let mut wlan = WlanConfig {
            radio_id: 1,
            wlan_id: 2,
            ssid: b"airengine".to_vec(),
            auth_type: AuthType::Rsn,
            ..WlanConfig::default()
        };
        wlan.security = SecurityPolicy {
            akm: Akm::Psk,
            cipher: Cipher::Ccmp,
            psk: Some("secret123".to_string()),
            radius: None,
            pmf: Pmf::Disabled,
        };
        let msg = wlan_config_update_request(9, &wlan);
        assert_eq!(msg.hdr.msg_type, MsgType::WLAN_CONFIG_UPDATE_REQ);
        let add = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::ADD_WLAN)
            .expect("Add WLAN");
        assert_eq!(add.data, wlan.encode());

        let ie = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::INFORMATION_ELEMENT)
            .expect("RSN IE");
        assert_eq!(&ie.data[..3], &[1, 2, 0xc0]);
        assert_eq!(ie.data[3], 0x30);
        assert_eq!(ie.data[4] as usize, ie.data.len() - 5);
        assert!(ie.data.windows(4).any(|w| w == [0x00, 0x0f, 0xac, 2])); // PSK AKM
    }

    #[test]
    fn open_wlan_has_no_rsn_ie() {
        let wlan = WlanConfig {
            radio_id: 1,
            wlan_id: 3,
            ssid: b"guest".to_vec(),
            ..WlanConfig::default()
        };
        let msg = wlan_config_update_request(10, &wlan);
        assert!(!msg
            .elems
            .iter()
            .any(|e| e.tag == MsgElemType::INFORMATION_ELEMENT));
    }

    #[test]
    fn config_op_uses_confirmed_bitmask() {
        assert_eq!(ConfigOp::Create.as_u32(), 0x01);
        assert_eq!(ConfigOp::Delete.as_u32(), 0x02);
        assert_eq!(ConfigOp::Update.as_u32(), 0x04);
        assert_eq!(ConfigOp::Modify.as_u32(), 0x10);
        assert_eq!(ConfigOp::Base.as_u32(), 0x20);
        assert_eq!(ConfigOp::Set.as_u32(), 0x40);
        // Combined prefixes such as #CU and #BD decode as bitwise OR.
        assert_eq!(ConfigOp::from_u32(0x05).unwrap().as_u32(), 0x05);
        assert_eq!(ConfigOp::from_u32(0x22).unwrap().as_u32(), 0x22);
        assert!(ConfigOp::from_u32(0).is_some());
        assert!(ConfigOp::from_u32(0x08).is_none());
    }

    #[test]
    fn private_config_payload_wire_layout() {
        // Header (u32 0), then op (u32), path length (u32), path, value length
        // (u32), value; all big-endian.
        let path1 = "/huawei-wlan-ssid-profile:wlan-ssid-profile/ssid-profiles/ssid-profile[profile-name=p1]";
        let path2 = "/huawei-wlan-ssid-profile:wlan-ssid-profile/ssid-profiles/ssid-profile[profile-name=p1]/ssid";
        let records = vec![
            ConfigRecord::new(ConfigOp::Create, path1, "p1"),
            ConfigRecord::new(ConfigOp::Update, path2, "abc"),
        ];
        let payload = encode_config_payload(&records);
        let mut expected = Vec::new();
        expected.extend_from_slice(&0u32.to_be_bytes());
        expected.extend_from_slice(&1u32.to_be_bytes()); // Create
        expected.extend_from_slice(&(path1.len() as u32).to_be_bytes());
        expected.extend_from_slice(path1.as_bytes());
        expected.extend_from_slice(&2u32.to_be_bytes());
        expected.extend_from_slice(b"p1");
        expected.extend_from_slice(&4u32.to_be_bytes()); // Update
        expected.extend_from_slice(&(path2.len() as u32).to_be_bytes());
        expected.extend_from_slice(path2.as_bytes());
        expected.extend_from_slice(&3u32.to_be_bytes());
        expected.extend_from_slice(b"abc");
        assert_eq!(payload, expected);
        let (header, decoded) = decode_config_payload(&payload).unwrap();
        assert_eq!(header, 0);
        assert_eq!(decoded, records);
    }

    #[test]
    fn private_config_request_carries_vendor_and_tlv() {
        let records = vec![
            ConfigRecord::new(ConfigOp::Base, "/base", ""),
            ConfigRecord::new(ConfigOp::Create, "/create", ""),
            ConfigRecord::new(ConfigOp::Update, "/update", "1"),
            ConfigRecord::new(ConfigOp::Delete, "/delete", ""),
        ];
        let msg = private_config_request(11, &records);
        assert_eq!(msg.hdr.msg_type, HUAWEI_PRIVATE_CONFIG_REQ);
        let elem = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .expect("vendor payload");
        assert_eq!(&elem.data[..4], &VENDOR_ID.to_be_bytes());
        let (header, decoded) = decode_config_payload(&elem.data[4..]).expect("decode");
        assert_eq!(header, 0);
        assert_eq!(decoded, records);
    }

    fn enterprise_radius() -> config::RadiusPolicy {
        config::RadiusPolicy {
            source: config::RadiusSource::Builtin,
            auth_server: "192.0.2.10".to_string(),
            auth_port: 1812,
            acct_server: String::new(),
            acct_port: 0,
            secret: Some("s3cret".to_string()),
        }
    }

    fn test_radius_ip() -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, 10)
    }

    fn enterprise_wlan() -> WlanConfig {
        let radius = enterprise_radius();
        WlanConfig {
            radio_id: 1,
            wlan_id: 4,
            ssid: b"corp".to_vec(),
            vlan_id: 20,
            auth_type: AuthType::Rsn,
            security: SecurityPolicy {
                akm: Akm::Dot1x,
                cipher: Cipher::Ccmp,
                psk: None,
                pmf: Pmf::Capable,
                radius: Some(radius),
            },
            ..WlanConfig::default()
        }
    }

    #[test]
    fn enterprise_wlan_records_carry_yang_paths_and_profile_instances() {
        let radius = enterprise_radius();
        let wlan = enterprise_wlan();
        wlan.security.validate().unwrap();
        let records = enterprise_wlan_records(&wlan, &radius, test_radius_ip()).unwrap();
        let ssid_node = "/huawei-wlan-ssid-profile:wlan-ssid-profile/ssid-profiles/ssid-profile[profile-name=miniac-ssid-1-4]";
        let security_node = "/huawei-wlan-security-profile:wlan-security-profile/security-profiles/security-profile[profile-name=miniac-sec-1-4]";
        let vap_node = "/huawei-wlan-vap-profile:wlan-vap-profile/vap-profiles/vap-profile[profile-name=miniac-vap-1-4]";
        let radius_node =
            "/huawei-radius:radius/radius-server-groups/radius-server-group[name=miniac-radius-1-4]";
        let dot1x_node = "/huawei-nac-dot1x:nac-dot1x/dot1x-access-profiles/dot1x-access-profile[name=miniac-dot1x-1-4]";
        let nac_node =
            "/huawei-nac:nac/authentication-profiles/authentication-profile[name=miniac-nac-1-4]";
        let scheme_node = "/huawei-aaa:aaa/authentication-schemes/authentication-scheme[authen-scheme-name=miniac-auth-1-4]";
        let domain_node = "/huawei-aaa:aaa/domains/domain[name=miniac-dom-1-4]";
        let server_node = format!(
            "{radius_node}/radius-server-ipv4s/radius-server-ipv4[server-type=authentication,\
             server-ip-address=192.0.2.10,server-port=1812,vpn-name=_public_]"
        );
        let has = |op: ConfigOp, path: String, value: &str| {
            records
                .iter()
                .any(|r| r.op == op && r.path == path && r.value == value)
        };
        assert!(has(
            ConfigOp::Create,
            ssid_node.to_string(),
            "miniac-ssid-1-4"
        ));
        assert!(has(ConfigOp::Update, format!("{ssid_node}/ssid"), "corp"));
        assert!(has(
            ConfigOp::Create,
            format!("{security_node}/profile-name"),
            "miniac-sec-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{security_node}/wpa-type"),
            "wpa2"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{security_node}/wpa-parameter/encrption-method"),
            "aes"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{security_node}/wpa-parameter/dot1x-method"),
            ""
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{security_node}/pmf"),
            "optional"
        ));
        assert!(has(
            ConfigOp::Create,
            radius_node.to_string(),
            "miniac-radius-1-4"
        ));
        assert!(has(ConfigOp::Create, server_node.clone(), ""));
        assert!(has(
            ConfigOp::Update,
            format!("{server_node}/shared-key"),
            "s3cret"
        ));
        assert!(has(
            ConfigOp::Create,
            dot1x_node.to_string(),
            "miniac-dot1x-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{dot1x_node}/authentication-method"),
            "eap"
        ));
        assert!(has(
            ConfigOp::Create,
            scheme_node.to_string(),
            "miniac-auth-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{scheme_node}/authen-mode"),
            "radius"
        ));
        assert!(has(
            ConfigOp::Create,
            domain_node.to_string(),
            "miniac-dom-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{domain_node}/authen-scheme-name"),
            "miniac-auth-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{domain_node}/radius-server-template"),
            "miniac-radius-1-4"
        ));
        assert!(has(
            ConfigOp::Create,
            nac_node.to_string(),
            "miniac-nac-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{nac_node}/dot1x-access-profile"),
            "miniac-dot1x-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{nac_node}/default-domain/default-default-domain"),
            "miniac-dom-1-4"
        ));
        assert!(has(
            ConfigOp::Create,
            vap_node.to_string(),
            "miniac-vap-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!(
                "{vap_node}/huawei-wlan-ssid-profile:binding-ssid-profile/binding-ssid-profile"
            ),
            "miniac-ssid-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!(
                "{vap_node}/huawei-wlan-security-profile:binding-security-profile/binding-security-profile"
            ),
            "miniac-sec-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!(
                "{vap_node}/huawei-wlan-vap-profile:binding-authentication-profile/authentication-profile"
            ),
            "miniac-nac-1-4"
        ));
        assert!(has(
            ConfigOp::Update,
            format!("{vap_node}/service-vlan"),
            "20"
        ));

        let msg = private_config_request(12, &records);
        let elem = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .expect("vendor payload");
        let (_, decoded) = decode_config_payload(&elem.data[4..]).expect("decode");
        assert_eq!(decoded, records);
    }

    #[test]
    fn enterprise_wlan_records_map_pmf_and_psk_sae() {
        let radius = enterprise_radius();
        let mut wlan = enterprise_wlan();
        wlan.security.akm = Akm::PskSae;
        wlan.security.cipher = Cipher::Ccmp;
        wlan.security.psk = Some("secret123".to_string());
        wlan.security.pmf = Pmf::Capable;
        wlan.security.radius = None;
        wlan.security.validate().unwrap();
        let records = enterprise_wlan_records(&wlan, &radius, test_radius_ip()).unwrap();
        let security_node = "/huawei-wlan-security-profile:wlan-security-profile/security-profiles/security-profile[profile-name=miniac-sec-1-4]";
        let has =
            |path: String, value: &str| records.iter().any(|r| r.path == path && r.value == value);
        assert!(has(format!("{security_node}/wpa-type"), "wpa2-wpa3"));
        assert!(has(
            format!("{security_node}/wpa-parameter/encrption-method"),
            "aes"
        ));
        assert!(has(
            format!("{security_node}/wpa-parameter/pass-type"),
            "pass-phrase"
        ));
        assert!(has(
            format!("{security_node}/wpa-parameter/psk"),
            "secret123"
        ));
        assert!(has(format!("{security_node}/pmf"), "optional"));
        assert!(records
            .iter()
            .all(|r| !r.path.contains("huawei-nac") && !r.path.contains("huawei-aaa")));

        wlan.security.pmf = Pmf::Required;
        let records = enterprise_wlan_records(&wlan, &radius, test_radius_ip()).unwrap();
        assert!(records
            .iter()
            .any(|r| r.path == format!("{security_node}/pmf") && r.value == "mandatory"));
    }

    #[tokio::test]
    async fn resolve_radius_ipv4_rejects_ipv6_and_accepts_ipv4() {
        assert!(resolve_radius_ipv4("2001:db8::10", 1812).await.is_err());
        assert_eq!(
            resolve_radius_ipv4("192.0.2.10", 1812).await.unwrap(),
            Ipv4Addr::new(192, 0, 2, 10)
        );
    }

    #[test]
    fn enterprise_wlan_records_reset_untagged_vlan() {
        let radius = enterprise_radius();
        let mut wlan = enterprise_wlan();
        wlan.vlan_id = 0;
        let records = enterprise_wlan_records(&wlan, &radius, test_radius_ip()).unwrap();
        let vap_node = "/huawei-wlan-vap-profile:wlan-vap-profile/vap-profiles/vap-profile[profile-name=miniac-vap-1-4]";
        assert!(records
            .iter()
            .any(|r| r.path == format!("{vap_node}/service-vlan") && r.value == "1"));
    }

    #[test]
    fn enterprise_wlan_profiles_are_unique_per_radio() {
        let radius = enterprise_radius();
        let wlan = enterprise_wlan();
        let mut other = enterprise_wlan();
        other.radio_id = 2;
        let a = enterprise_wlan_records(&wlan, &radius, test_radius_ip()).unwrap();
        let b = enterprise_wlan_records(&other, &radius, test_radius_ip()).unwrap();
        assert!(a.iter().any(|r| r.path.contains("miniac-ssid-1-4")));
        assert!(b.iter().any(|r| r.path.contains("miniac-ssid-2-4")));
    }

    #[test]
    fn delete_wlan_profiles_targets_all_enterprise_instances() {
        let records = delete_wlan_profiles(2, 7);
        assert_eq!(records.len(), 8);
        assert!(records.iter().all(|r| r.op == ConfigOp::Delete));
        for name in [
            "miniac-vap-2-7",
            "miniac-nac-2-7",
            "miniac-dom-2-7",
            "miniac-auth-2-7",
            "miniac-dot1x-2-7",
            "miniac-radius-2-7",
            "miniac-sec-2-7",
            "miniac-ssid-2-7",
        ] {
            assert!(records.iter().any(|r| r.path.contains(name)), "{name}");
        }
    }

    fn wctrl_tlvs(data: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        let mut off = 0;
        while off + 4 <= data.len() {
            let tag = u16::from_be_bytes([data[off], data[off + 1]]);
            let len = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
            let value = data[off + 4..off + 4 + len].to_vec();
            out.push((tag, value));
            off += 4 + len;
        }
        assert_eq!(off, data.len());
        out
    }

    #[test]
    fn wctrl_payload_wire_layout() {
        let payload = wctrl_payload(
            WctrlObject::Vap {
                radio_id: 1,
                wlan_id: 2,
            },
            &[WctrlTlv::new(0x02ed, vec![1])],
        );
        let mut expected = VENDOR_ID.to_be_bytes().to_vec();
        expected.extend_from_slice(&[
            2, 2, 1, 0, // objType, wlanId, radioId, operType
            0, 0, 0, 0, // objId
            0, 0, 0, 0, // apId
            0, 0, 0, 0, // reserved
        ]);
        expected.extend_from_slice(&[0x02, 0xed, 0x00, 0x01, 0x01]);
        assert_eq!(payload, expected);
    }

    #[test]
    fn wctrl_roaming_request_maps_policy_and_zero_based_radio() {
        let policy = RoamingPolicy {
            dot11k: true,
            dot11v: false,
            dot11r: true,
            band_steer: true,
            ..RoamingPolicy::default()
        };
        let msg = wctrl_roaming_vap_request(21, 2, 4, &policy);
        assert_eq!(msg.hdr.msg_type, MsgType::WLAN_CONFIG_UPDATE_REQ);
        let elem = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .expect("vendor payload");
        assert_eq!(&elem.data[..4], &VENDOR_ID.to_be_bytes());
        // miniac radio_id 2 -> AP radio index 1; wlan_id stays one-based.
        assert_eq!(&elem.data[4..8], &[2, 4, 1, 0]);
        assert_eq!(
            wctrl_tlvs(&elem.data[20..]),
            vec![
                (WCTRL_TLV_DOT11K_SWITCH, vec![1]),
                (WCTRL_TLV_DOT11V_SWITCH, vec![0]),
                (WCTRL_TLV_FT_11R_CFG, vec![1, 1, 0, 1]),
                (WCTRL_TLV_BAND_STEER_SWITCH, vec![1]),
            ]
        );
    }

    #[test]
    fn wctrl_radio_object_uses_config_update_request() {
        let msg = wctrl_request(
            22,
            WctrlObject::Radio { radio_id: 0 },
            &[wctrl_band_steer(true)],
        );
        assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        let elem = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .expect("vendor payload");
        assert_eq!(&elem.data[4..8], &[1, 0, 0, 0]);
    }

    #[test]
    fn wctrl_radio_request_maps_rssi_to_snr_and_load_balance() {
        let policy = RoamingPolicy {
            rssi_steer: true,
            rssi: -75,
            kick_rssi: -80,
            ..RoamingPolicy::default()
        };
        let msg = wctrl_roaming_radio_request(23, 2, &policy);
        assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        let elem = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .expect("vendor payload");
        assert_eq!(&elem.data[4..8], &[1, 0, 1, 0]);
        assert_eq!(
            wctrl_tlvs(&elem.data[20..]),
            vec![
                (WCTRL_TLV_LOAD_BALANCE_SWITCH, vec![0, 0, 0, 1]),
                (WCTRL_TLV_SMART_ROAM_SNR, vec![1, 20, 0, 0, 0, 0, 0, 0]),
                (WCTRL_TLV_KICKOFF_SNR, vec![1, 15, 0, 0, 5, 0, 0, 0]),
                (WCTRL_TLV_SNR_MARGIN, vec![5, 0, 0, 0, 0, 0, 0, 0]),
                (WCTRL_TLV_SMART_ROAM_RATE, vec![0, 0, 0, 20, 0, 0, 0, 0]),
                (WCTRL_TLV_KICKOFF_RATE, vec![0, 0, 0, 10, 0, 0, 0, 0]),
            ]
        );
    }

    #[test]
    fn wctrl_radio_request_maps_rate_thresholds_as_percent() {
        let policy = RoamingPolicy {
            rate_steer: true,
            rate: 30,
            kick_rate: 12,
            ..RoamingPolicy::default()
        };
        let msg = wctrl_roaming_radio_request(24, 1, &policy);
        let elem = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .expect("vendor payload");
        assert_eq!(
            wctrl_tlvs(&elem.data[20..]),
            vec![
                (WCTRL_TLV_LOAD_BALANCE_SWITCH, vec![0, 0, 0, 1]),
                (WCTRL_TLV_SMART_ROAM_SNR, vec![0, 20, 0, 0, 0, 0, 0, 0]),
                (WCTRL_TLV_KICKOFF_SNR, vec![0, 15, 0, 0, 5, 0, 0, 0]),
                (WCTRL_TLV_SNR_MARGIN, vec![5, 0, 0, 0, 0, 0, 0, 0]),
                (WCTRL_TLV_SMART_ROAM_RATE, vec![1, 0, 0, 30, 0, 0, 0, 0]),
                (WCTRL_TLV_KICKOFF_RATE, vec![1, 0, 0, 12, 0, 0, 0, 0]),
            ]
        );
    }

    fn descriptor_body(records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (ty, value) in records {
            out.extend_from_slice(&VENDOR_ID.to_be_bytes());
            out.extend_from_slice(&ty.to_be_bytes());
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            out.extend_from_slice(value);
        }
        out
    }

    #[test]
    fn parses_wtp_descriptor_versions() {
        let software = b"V600R025C00SPC100\0\0\0\0";
        let hardware = b"VER.A\0";
        let body = descriptor_body(&[(0, software), (1, hardware), (3, b"AirEngine 5773-21\0")]);
        let info = parse_wtp_descriptor(&body).expect("descriptor");
        assert_eq!(info.software.as_deref(), Some("V600R025C00SPC100"));
        assert_eq!(info.hardware.as_deref(), Some("VER.A"));
        assert_eq!(info.model.as_deref(), Some("AirEngine 5773-21"));
        assert!(parse_wtp_descriptor(b"not-huawei").is_none());
    }

    #[test]
    fn vendor_tlv_roundtrip_and_result_code() {
        let tlvs = vec![
            (SUB_TLV_AC_UPDATE_MODE, 1u32.to_be_bytes().to_vec()),
            (SUB_TLV_FILE_NAME, b"fw.cc\0".to_vec()),
        ];
        let encoded = encode_vendor_tlvs(&tlvs);
        assert_eq!(split_vendor_tlvs(&encoded), Some(tlvs));
        assert!(split_vendor_tlvs(&[0, 0, 0, 1, 0, 0]).is_none());

        let msg = CtrlMsg::new(MsgType::IMAGE_DATA_RESP, 1)
            .add_elem(MsgElemType::RESULT_CODE, &4u32.to_be_bytes());
        assert_eq!(result_code_be(&msg), Some(4));
        let msg =
            CtrlMsg::new(MsgType::IMAGE_DATA_RESP, 1).add_elem(MsgElemType::RESULT_CODE, &[0]);
        assert_eq!(result_code_be(&msg), Some(0));
    }

    #[test]
    fn join_response_advertises_image_and_bios_info() {
        let msg = join_response_with_image(
            4,
            Ipv4Addr::new(192, 0, 2, 1),
            b"miniac",
            true,
            Some("V600R025C00SPC100"),
        );
        let result = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::RESULT_CODE)
            .expect("result code");
        assert_eq!(result.data, 0u32.to_be_bytes());
        let image = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::IMAGE_ID)
            .expect("image id");
        let mut expected = VENDOR_ID.to_be_bytes().to_vec();
        expected.extend_from_slice(b"V600R025C00SPC100\0");
        assert_eq!(image.data, expected);
        let bios = msg
            .elems
            .iter()
            .find(|e| e.tag == BIOS_INFO_ELEM)
            .expect("bios info");
        assert_eq!(bios.data.len(), 64);
    }

    #[test]
    fn config_update_requests_for_full_and_patch() {
        let full = config_update_request_full(5, "V600R025C00SPC100", 0);
        assert_eq!(full.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        let image = full
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::IMAGE_ID)
            .expect("image id");
        let mut expected = VENDOR_ID.to_be_bytes().to_vec();
        expected.extend_from_slice(b"V600R025C00SPC100\0");
        assert_eq!(image.data, expected);
        let tlvs = message_private_tlvs(&full);
        assert_eq!(tlvs, vec![(SUB_TLV_FULL_UPDATE_MODE, vec![0, 0, 0, 0])]);

        let patch = config_update_request_patch(6, "V600R025C00SPH001", 0);
        assert_eq!(patch.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        assert!(!patch.elems.iter().any(|e| e.tag == MsgElemType::IMAGE_ID));
        let tlvs = message_private_tlvs(&patch);
        assert_eq!(tlvs.len(), 1);
        assert_eq!(tlvs[0].0, SUB_TLV_PATCH_UPDATE_MODE);
        assert_eq!(tlvs[0].1.len(), 132);
        assert_eq!(&tlvs[0].1[..4], &[0, 0, 0, 0]);
        assert_eq!(&tlvs[0].1[4..4 + 17], b"V600R025C00SPH001");
        assert_eq!(tlvs[0].1[4 + 17], 0);
    }

    #[test]
    fn image_data_response_carries_ac_mode_configuration() {
        let info = ImageInfo {
            file_size: 1234,
            hash: [0xab; 16],
        };
        let msg = image_data_response_config(7, &info, "AirEngineX773_V600R025C00SPC100.cc");
        let result = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::RESULT_CODE)
            .expect("result code");
        assert_eq!(result.data, 0u32.to_be_bytes());
        let image = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::IMAGE_INFO)
            .expect("image info");
        assert_eq!(image.data, info.encode());
        let tlvs = message_private_tlvs(&msg);
        assert_eq!(tlvs.len(), 4);
        assert_eq!(tlvs[0], (SUB_TLV_AC_UPDATE_MODE, vec![0, 0, 0, 1]));
        assert_eq!(tlvs[1].0, SUB_TLV_BREAKPOINT_CAP);
        assert_eq!(tlvs[1].1.len(), 32);
        assert_eq!(tlvs[1].1[0], 1);
        assert_eq!(tlvs[2].0, SUB_TLV_FILE_NAME);
        assert_eq!(tlvs[2].1, b"AirEngineX773_V600R025C00SPC100.cc\0");
        assert_eq!(tlvs[3], (SUB_TLV_FILE_OPERATION, vec![0, 0, 0, 0]));
        // Image Info must precede the vendor payload so UpdateStart sees it.
        let image_pos = msg
            .elems
            .iter()
            .position(|e| e.tag == MsgElemType::IMAGE_INFO)
            .unwrap();
        let vendor_pos = msg
            .elems
            .iter()
            .position(|e| e.tag == MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .unwrap();
        assert!(image_pos < vendor_pos);
    }

    #[test]
    fn image_piece_uses_new_header_and_format_tlv() {
        let msg = image_piece_request(8, false, 0x01020304, &[9, 8, 7]);
        assert_eq!(msg.hdr.msg_type, MsgType::IMAGE_DATA_REQ);
        let vendor_pos = msg
            .elems
            .iter()
            .position(|e| e.tag == MsgElemType::VENDOR_SPECIFIC_PAYLOAD)
            .expect("vendor");
        let data_pos = msg
            .elems
            .iter()
            .position(|e| e.tag == MsgElemType::IMAGE_DATA)
            .expect("data");
        assert!(vendor_pos < data_pos);
        assert_eq!(
            message_private_tlvs(&msg),
            vec![(SUB_TLV_PIECE_FORMAT, vec![0, 0, 0, 1])]
        );
        assert_eq!(
            msg.elems[data_pos].data,
            vec![1, 2, 0, 0, 1, 2, 3, 4, 9, 8, 7]
        );
        let tail = image_piece_request(9, true, 5, &[1]);
        assert_eq!(tail.elems[1].data, vec![2, 2, 0, 0, 0, 0, 0, 5, 1]);
    }

    #[test]
    fn reset_request_carries_huawei_private_tlvs() {
        let msg = reset_request(10, b"V600R025C00SPC100");
        assert_eq!(msg.hdr.msg_type, MsgType::RESET_REQ);
        let image = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::IMAGE_ID)
            .expect("image id");
        let mut expected = VENDOR_ID.to_be_bytes().to_vec();
        expected.extend_from_slice(b"V600R025C00SPC100\0");
        assert_eq!(image.data, expected);
        assert_eq!(
            message_private_tlvs(&msg),
            vec![
                (SUB_TLV_RESET_DELAY, vec![0, 0, 0, 1]),
                (SUB_TLV_RESET_FLAG, vec![0]),
                (SUB_TLV_RESET_REASON, vec![0, 0, 0, 0x17]),
            ]
        );
    }
}
