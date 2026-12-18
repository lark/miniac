//! TP-Link AC100 vendor forms for the four configuration messages.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! Unlike H3C,
//! which carries private elements as bare top-level tags, AC100 nests them in
//! the RFC Vendor Specific Payload element (37) as
//! `[vendor id 0x12345678][reserved u16][id u16][len u16][value]`. AC100 also
//! implements only three of the four messages: it has no Clear Configuration
//! Request, and expresses "restore defaults" through the reset mask of a Reset
//! Request instead.
//!
//! The Reset Request, Clear Configuration Request and Configuration Status
//! Response forms are wired into the session through [`crate::vendor::profile`].
//! The two Configuration Update Request producers are built and unit tested here,
//! but stay unwired until miniac holds the configuration sources their AC100
//! fields expect (base parameters, offline behaviour, wired VLAN, AP user
//! record); the management-plane push keeps using the vendor-neutral builder.
#![allow(dead_code)]

use std::net::Ipv4Addr;

use crate::capwap::{CwResult, CtrlMsg, MsgElemType, MsgType};
use crate::config;
use crate::elements::{BaseElem, ImageIdentifier};
use crate::vendor::vsp;

/// AC100 enterprise identifier. Used both as the Vendor Specific Payload vendor
/// field and as the Image Identifier vendor field; AC100 assembles it at
/// runtime (`lui 0x1234` + `addiu 0x5678`).
pub const VENDOR_ID: u32 = 0x1234_5678;

/// Private element ids, a subset of AC100's 103-entry table.
pub mod priv_id {
    /// AP base parameters.
    pub const AP_BASE_PARA: u16 = 5;
    /// Private wireless service parameter: the security argument of the WLAN
    /// carried alongside it (WTP `CWParseVendorPayload` handler 0x44ecd0,
    /// AC100 `cw_priv_wsrv_para_*`).
    pub const WSRV_PARA: u16 = 9;
    /// Channel state.
    pub const CH_STATE: u16 = 6;
    /// Clear/statistics counter request.
    pub const CLR_STAT: u16 = 13;
    /// Transparent data request.
    pub const TRANS_DATA_REQUEST: u16 = 20;
    /// AC information.
    pub const AC_INFO: u16 = 27;
    /// WLAN list.
    pub const WLAN_LIST: u16 = 30;
    /// Station list.
    pub const STA_LIST: u16 = 31;
    /// Reset mask (u32).
    pub const RESET_MASK: u16 = 35;
    /// AP resource information.
    pub const AP_RES_INFO: u16 = 37;
    /// AP model/identity record: a 16-byte header (model code at offset 4)
    /// followed by `[type u8][len u8][value]` records; type 1 is the textual
    /// model name.
    pub const AP_MODEL_INFO: u16 = 81;
    /// Supported special messages bitmap (AC100 sends 0x2f2e).
    pub const SPEC_MSG_SW: u16 = 38;
    /// Configuration type.
    pub const CONFIG_TYPE: u16 = 39;
    /// Wired VLAN (primary form).
    pub const AP_WIRE_VLAN: u16 = 48;
    /// AP LED status.
    pub const AP_LED_STATUS: u16 = 56;
    /// AP LED operation.
    pub const AP_LED_OP: u16 = 57;
    /// Private 58: band steering (the AP UI's "spectrum navigation"). The WTP
    /// save path logs it as "enable, threshold, diffThreshold, maxFail" and
    /// applies it through `capwapWlanBandSteeringSet`.
    pub const AP_BAND_STEER: u16 = 58;
    /// AP offline behaviour; value is two u32, AC100 sends `(x, 300)`.
    pub const AP_OFFLINE: u16 = 60;
    /// AP user (AC100 sends 128 bytes).
    pub const AP_USER: u16 = 61;
    /// AP configuration checksum.
    pub const AP_CONFIG_CHECKSUM: u16 = 65;
    /// Wired VLAN (alternate form).
    pub const AP_WIRE_VLAN_ALT: u16 = 67;
    /// AP trunk.
    pub const AP_TRUNK: u16 = 68;
    /// AP firmware id.
    pub const AP_FIRMWARE_ID: u16 = 91;
}

/// Reset mask value AC100 itself sends for a plain restart
/// (`apupd_reset_request_create`, `apmngr_pkt_reset_pkt_send`). AC100 carries a
/// separate "reset type" (2..4) above the mask; no factory-default bit was
/// identified, so callers that need one must pass it explicitly.
pub const RESET_MASK_RESTART: u32 = 0x0000_0001;

/// Private 38 (SPEC_MSG_SW / supported special messages) value: two u32,
/// `[msgMask][swMask]`. The WTP reader for private 38 (0x44dc44) reads exactly
/// two u32 and logs them as `msgMask`/`swMask`; a shorter value over-reads into
/// the next element and fails the reader's total-length check, which makes the
/// WTP drop the entire Configuration Status Response. AC100 sends `0x6e` for
/// both masks, so the wire value is
/// `00 00 00 6e 00 00 00 6e`.
const SPEC_MSG_MASKS: [u8; 8] = [0x00, 0x00, 0x00, 0x6e, 0x00, 0x00, 0x00, 0x6e];

/// Private payload lengths/values AC100 (TL-AC100) sends in the Configuration
/// Status Response, kept verbatim so the WTP sees exactly its own AC's form.
/// The decrypt-error period is the 3-byte value its parser
/// (`CWParseDecryptErrorReportPeriod` 0x41c964) accepts; the idle timeout is
/// the RFC 23 value AC100 sends.
const DECRYPT_ERR_REPORT_PERIOD: [u8; 3] = [0x01, 0x00, 0x78];
const IDLE_TIMEOUT_SECS: u32 = 3600;

/// Reserved word AC100 writes on the Configuration Status Response's private
/// 38 (SPEC_MSG_SW) and private 61 (AP_USER) payloads.
const SPEC_MSG_RSV: u16 = 0x0026;
const AP_USER_RSV: u16 = 0x003b;

/// Private records AC100 additionally carries in its Configuration Status
/// Response: private 5 (AP base parameters), private 60 (AP
/// offline behaviour) and private 58, with AC100's own reserved words (private
/// 5 uses 0x0000, private 58 uses 0x003a). Values are kept verbatim so the WTP
/// sees exactly the form its own AC sends.
const AP_BASE_PARA_RSV: u16 = 0x0000;
const AP_OFFLINE_RSV: u16 = 0x003b;
const AP_BAND_STEER_RSV: u16 = 0x003a;
const AP_BASE_PARA_VALUE: [u8; 8] = [0x00, 0x00, 0x01, 0x2c, 0x00, 0x00, 0x00, 0x05];
const AP_OFFLINE_VALUE: [u8; 24] = [
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Band-steering counts AC100 sends with the record (captured `01 28 08 0a`).
/// TP-Link steering is client-count based, not RSSI based: the 5G client
/// threshold (`bsThreshold`, 2..40), the client-count difference
/// (`bsDiffThreshold`, 1..8) and the maximum failed attempts (`bsMaxFail`,
/// 0..100). The WTP clamps the fields to those ranges
/// (`capwapWlanBandSteeringSet` 0x46a51c).
const BAND_STEER_5G_CLIENTS: u8 = 40;
const BAND_STEER_CLIENT_DIFF: u8 = 8;
const BAND_STEER_MAX_FAIL: u8 = 10;

/// Private 58 payload: `[enable][5G client threshold][client diff][max fails]`.
pub fn band_steer_value(enabled: bool) -> [u8; 4] {
    [
        u8::from(enabled),
        BAND_STEER_5G_CLIENTS,
        BAND_STEER_CLIENT_DIFF,
        BAND_STEER_MAX_FAIL,
    ]
}

/// `[4B vendor id 0x12345678][name]` — AC100 does not NUL-terminate the name.
pub fn image_identifier(name: &[u8]) -> BaseElem {
    BaseElem::ImageIdentifier(ImageIdentifier::new(VENDOR_ID, name.to_vec()))
}

/// Firmware version carried in the Image Identifier, in the 14-byte binary form
/// AC100 sends (`apupd_software_version_to_buffer` 0x5386bc): `[major u16]
/// [minor u16][patch u16][build u32][rel u32]`, all big-endian. The WTP parses
/// it with `CWParseImageIdentifier` (0x41ca70) after the 0x12345678 vendor id.
///
/// TP-Link AP images are named `..._<major>.<minor>.<patch>_Build_<date>_Rel.<rel>`
/// (e.g. `TL-AP1300GI-PoE_V2.0_1.0.6_Build_20200311_Rel.13347.bin`), so the
/// version is recovered from the file name. An unparsable name yields all
/// zeros: still different from the WTP's own identifier, so it still triggers
/// the download, but it carries no usable version for a comparison.
pub fn image_version(file_name: &str) -> [u8; 14] {
    let mut version = [0u8; 14];
    let parts: Vec<&str> = file_name.split('_').collect();
    for (i, part) in parts.iter().enumerate() {
        if part.starts_with('V') {
            continue; // hardware version, e.g. V2.0
        }
        if let Some((major, minor, patch)) = dotted_version(part) {
            version[0..2].copy_from_slice(&major.to_be_bytes());
            version[2..4].copy_from_slice(&minor.to_be_bytes());
            version[4..6].copy_from_slice(&patch.to_be_bytes());
        } else if part.eq_ignore_ascii_case("Build") {
            if let Some(date) = parts.get(i + 1).and_then(|p| p.parse::<u32>().ok()) {
                version[6..10].copy_from_slice(&date.to_be_bytes());
            }
        } else if let Some(rel) = part.strip_prefix("Rel.") {
            let digits: String = rel.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(rel) = digits.parse::<u32>() {
                version[10..14].copy_from_slice(&rel.to_be_bytes());
            }
        }
    }
    version
}

/// `X.Y.Z` → three numbers, rejecting anything else (e.g. a bare date).
fn dotted_version(s: &str) -> Option<(u16, u16, u16)> {
    let mut it = s.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Wrap private TLVs in the RFC 37 Vendor Specific Payload element.
pub fn vendor_specific(tlvs: Vec<(u16, Vec<u8>)>) -> BaseElem {
    vendor_specific_rsv(0, tlvs)
}

/// Like [`vendor_specific`] but with an explicit reserved word. AC100 sets the
/// reserved field non-zero on some Configuration Status Response payloads
/// (private 38 → `0x0026`, private 61 → `0x003b`), so it is carried verbatim
/// instead of always zeroed.
pub fn vendor_specific_rsv(reserved: u16, tlvs: Vec<(u16, Vec<u8>)>) -> BaseElem {
    BaseElem::VendorSpecific {
        vendor_id: VENDOR_ID,
        reserved,
        tlvs,
    }
}

/// Reset Request (17): `[RFC25 image id][VSP → private 35 reset mask]`.
pub fn reset_request(seq: u32, image_name: &[u8], mask: u32) -> CtrlMsg {
    CtrlMsg::new(MsgType::RESET_REQ, seq)
        .add_element(image_identifier(image_name))
        .add_element(vendor_specific(vec![(
            priv_id::RESET_MASK,
            mask.to_be_bytes().to_vec(),
        )]))
}

/// Configuration Update Request (7), producer A: an image (re)load carries the
/// image identifier alone.
pub fn image_update_request(seq: u32, image_name: &[u8]) -> CtrlMsg {
    CtrlMsg::new(MsgType::CONFIG_UPDATE_REQ, seq).add_element(image_identifier(image_name))
}

/// Configuration Update Request (7) toggling the AP LED: the message carries
/// the private 57 (LED operation) record alone, a u32 where 0 turns the LED off
/// and 1 turns it on. Captured from AC100 (`TL-AC100`) to a TL-AP1300GI: the
/// WTP applies it and acknowledges with mtype 8 and Result Code 0.
pub fn led_update_request(seq: u32, on: bool) -> CtrlMsg {
    CtrlMsg::new(MsgType::CONFIG_UPDATE_REQ, seq).add_element(vendor_specific(vec![(
        priv_id::AP_LED_OP,
        u32::from(on).to_be_bytes().to_vec(),
    )]))
}

/// Configuration synchronisation inputs for producer B.
pub struct ConfigSync<'a> {
    /// Private 5 (AP base parameters), opaque vendor payload.
    pub base_para: &'a [u8],
    /// Private 60 (AP offline behaviour): `(first u32, second u32)`; AC100 sends
    /// `(x, 300)`.
    pub offline: (u32, u32),
    /// RFC 12 CAPWAP timers (discovery interval, echo interval), seconds.
    pub timers: (u8, u8),
    /// RFC 23 Idle Timeout, seconds.
    pub idle_timeout: u32,
    /// Wired VLAN: private element id (48 or 67) plus opaque payload.
    pub wire_vlan: (u16, &'a [u8]),
    /// Private 61 (AP user); AC100 sends 128 bytes.
    pub ap_user: &'a [u8],
    /// Optional private 68 (AP trunk) u32.
    pub trunk: Option<u32>,
}

/// Configuration Update Request (7), producer B: configuration synchronisation.
pub fn config_update_request(seq: u32, sync: &ConfigSync<'_>) -> CtrlMsg {
    let mut msg = CtrlMsg::new(MsgType::CONFIG_UPDATE_REQ, seq)
        .add_element(vendor_specific(vec![
            (priv_id::AP_BASE_PARA, sync.base_para.to_vec()),
            (
                priv_id::AP_OFFLINE,
                [sync.offline.0.to_be_bytes(), sync.offline.1.to_be_bytes()].concat(),
            ),
        ]))
        .add_element(BaseElem::CapwapTimers {
            disc_interval_secs: sync.timers.0,
            echo_interval_secs: sync.timers.1,
        })
        .add_element(BaseElem::IdleTimeout(sync.idle_timeout))
        .add_element(vendor_specific(vec![(
            sync.wire_vlan.0,
            sync.wire_vlan.1.to_vec(),
        )]))
        .add_element(vendor_specific(vec![(
            priv_id::AP_USER,
            sync.ap_user.to_vec(),
        )]));
    if let Some(trunk) = sync.trunk {
        msg = msg.add_element(vendor_specific(vec![(
            priv_id::AP_TRUNK,
            trunk.to_be_bytes().to_vec(),
        )]));
    }
    msg
}

/// Configuration Status Response (6) inputs.
pub struct ConfigStatusResp<'a> {
    pub seq: u32,
    /// RFC 12 CAPWAP timers (discovery interval, echo interval), seconds.
    pub timers: (u8, u8),
    /// RFC 2 AC IPv4 list; AC100 sends a single local address.
    pub ac_ip: Ipv4Addr,
    /// Private 61 (AP user) payload; omitted from the message when empty.
    pub ap_user: &'a [u8],
    /// Global roaming policy's band-steering switch (private 58).
    pub band_steer: bool,
    /// Whether the peer is a dms-generation WTP. Its private payload ids mean
    /// something else than AC100's, so only the private records it shares with
    /// AC100 are sent (see [`config_status_response`]).
    pub dms: bool,
}

/// Configuration Status Response (6).
///
/// The base element types a TP-Link WTP accepts here are narrow: the
/// TL-AP1300GI parser (`CWParseConfigureResponseMessage` 0x427c60) dispatches
/// only 2 AC IPv4 List, 3 AC IPv6 List, 12 CAPWAP Timers, 16 Decrypt Error
/// Report Period, 23 Idle Timeout, 32 Radio Operational State, 37 Vendor
/// Specific Payload and 40 WTP Fallback; any other top-level type (including
/// RFC 33 Result Code and 1024 Add WLAN) makes it drop the whole message as
/// "Unrecognized Message Element". The response also carries no WLAN
/// configuration at all: the save path (`CWSaveConfigureResponseMessage`
/// 0x4271d0) only handles private VSP payloads (SPEC_MSG_SW, USER_PW, band
/// steering, offline behaviour, RSSI threshold, WeChat white IP list, LAN
/// config). Element order mirrors AC100's own response: RFC 12
/// timers, RFC 16 Decrypt Error Report Period (3-byte), RFC 23 Idle Timeout,
/// RFC 40 `1`, RFC 2 address list, then the private VSPs — 38
/// (`SPEC_MSG_MASKS`) and, when set, 61 (`AP_USER`).
///
/// Element 12 (CAPWAP Timers) is not optional in practice: the WTP derives its
/// own tick from the Echo Interval, and miniac drops a Run-state session that
/// goes silent for 30s, so the interval must stay below that — an interval of
/// 60 makes the WTP report every 60s and the session is torn down first.
///
/// Element 16 (Decrypt Error Report Period) is the 3-byte `010078` value AC100
/// sends. The WTP parser (`CWParseDecryptErrorReportPeriod` 0x41c964) reads one
/// 8-bit value and one 16-bit value and then requires the consumed byte count to
/// equal the element length, so only a 3-byte value is accepted; the RFC 4-byte
/// form makes it fail the check and the WTP drops the entire response.
///
/// Element 2 (AC IPv4 List) deviates from RFC 5415: the WTP parser
/// (`CWParseACIPv4List` 0x41d920) requires `len % 4 == 0` and derives the count
/// as `len / 4`, so the value is the bare 4-byte address(es) with no leading
/// count octet. Sending the RFC `[count][addresses]` form makes the parser fail
/// and the WTP drop the entire response.
///
/// Element 40 (WTP Fallback) and the private payloads are length-checked too:
/// `CWParseWTPFallback` 0x41c57c consumes a single byte and
/// `CWCheckVendorElemLen` requires private 38 to be exactly 8 bytes.
///
/// The dms generation accepts the same base elements
/// (`CWParseConfigureResponseMessage` 0xa64dc) but reads the private ids with
/// different meanings, so [`ConfigStatusResp::dms`] selects
/// [`dms_private_records`] and only AC100's private 5 is carried.
pub fn config_status_response(inp: &ConfigStatusResp<'_>) -> CtrlMsg {
    let mut msg = CtrlMsg::new(MsgType::CONFIG_STATUS_RESP, inp.seq);
    msg = msg.add_element(BaseElem::CapwapTimers {
        disc_interval_secs: inp.timers.0,
        echo_interval_secs: inp.timers.1,
    });
    msg = msg.add_element(BaseElem::Unknown(
        MsgElemType::DECRYPT_ERR_REPORT_PERIOD,
        DECRYPT_ERR_REPORT_PERIOD.to_vec(),
    ));
    msg = msg.add_element(BaseElem::IdleTimeout(IDLE_TIMEOUT_SECS));
    msg = msg.add_element(BaseElem::WtpFallback(1));
    // Bare addresses (no RFC count octet), per CWParseACIPv4List.
    msg = msg.add_element(BaseElem::Unknown(
        MsgElemType::AC_IPV4_LIST,
        inp.ac_ip.octets().to_vec(),
    ));
    if inp.dms {
        return dms_private_records(msg);
    }
    // Private 38 carries AC100's non-zero reserved word; the private records
    // that follow carry AC100's own reserved words. The WTP's radio-record save
    // rejects the record until the AC has sent this preamble, so all of AC100's
    // records are reproduced verbatim.
    msg = msg.add_element(vendor_specific_rsv(
        SPEC_MSG_RSV,
        vec![(priv_id::SPEC_MSG_SW, SPEC_MSG_MASKS.to_vec())],
    ));
    msg = msg.add_element(vendor_specific_rsv(
        AP_BASE_PARA_RSV,
        vec![(priv_id::AP_BASE_PARA, AP_BASE_PARA_VALUE.to_vec())],
    ));
    msg = msg.add_element(vendor_specific_rsv(
        AP_OFFLINE_RSV,
        vec![(priv_id::AP_OFFLINE, AP_OFFLINE_VALUE.to_vec())],
    ));
    if !inp.ap_user.is_empty() {
        msg = msg.add_element(vendor_specific_rsv(
            AP_USER_RSV,
            vec![(priv_id::AP_USER, inp.ap_user.to_vec())],
        ));
    }
    msg = msg.add_element(vendor_specific_rsv(
        AP_BAND_STEER_RSV,
        vec![(
            priv_id::AP_BAND_STEER,
            band_steer_value(inp.band_steer).to_vec(),
        )],
    ));
    msg
}

/// Private records of the dms generation's Configuration Status Response.
///
/// The dms save path (`CWSaveConfigureResponseMessage` 0xa6a8c) reads the same
/// private ids with different meanings than AC100: 5 is `CLIENT_KEEP_ALIVE`, 38
/// `SW_INFO`, 58 `TPS_INFO` (absent on the 5100/5102), 60 `OFFLINE_SELF_MNGR`
/// and 61 `USR_PASSWORD`. Private 5 keeps a compatible 8-byte layout (the save
/// path hands it to `CWManageIdleTimeout`), so it is the only record carried;
/// the others are omitted instead of being reinterpreted, and band steering has
/// no dms carrier at all.
fn dms_private_records(msg: CtrlMsg) -> CtrlMsg {
    msg.add_element(vendor_specific(vec![(
        priv_id::AP_BASE_PARA,
        AP_BASE_PARA_VALUE.to_vec(),
    )]))
}

/// AC100's AC Descriptor in its Join Response (156 bytes),
/// reproduced verbatim. Byte [5] is `0x0002` in AC100's Discovery Response and
/// `0x0003` here, so the two are not interchangeable. The descriptor carries
/// AC100's `0x12345678`-prefixed hardware ("AccessController") and software
/// ("2.0.3 Build 20171123 Rel.59914") sub-TLVs.
const AC_DESCRIPTOR_JOIN: [u8; 156] = [
    0x00, 0x05, 0x07, 0xd0, 0x00, 0x03, 0x00, 0x64, 0x02, 0x02, 0x00, 0x04,
    0x12, 0x34, 0x56, 0x78, 0x00, 0x04, 0x00, 0x40, 0x41, 0x63, 0x63, 0x65,
    0x73, 0x73, 0x43, 0x6f, 0x6e, 0x74, 0x72, 0x6f, 0x6c, 0x6c, 0x65, 0x72,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x12, 0x34, 0x56, 0x78, 0x00, 0x05, 0x00, 0x40, 0x32, 0x2e, 0x30, 0x2e,
    0x33, 0x20, 0x42, 0x75, 0x69, 0x6c, 0x64, 0x20, 0x32, 0x30, 0x31, 0x37,
    0x31, 0x31, 0x32, 0x33, 0x20, 0x52, 0x65, 0x6c, 0x2e, 0x35, 0x39, 0x39,
    0x31, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// CAPWAP Local IPv6 Address (element 50) value in AC100's Join Response: the
/// AC capability word the WTP latches for the session. Its bit 1 is set
/// (`0x1f4b & 2`), which makes the WTP's Vendor Specific Payload validator
/// (`CWCheckVendorElemLen`) expect a 20-byte private 8 — the length the pushed
/// radio-config record carries. Without it the validator demands 16 bytes, the
/// record fails to parse, and the WTP drops the whole Configuration Update
/// Request, leaving the radio on its own defaults instead of the pushed channel.
/// Bit 25 of the 32-bit capability word (`0x0200_0000`) is the smart-roam
/// capability bit the WTP checks before accepting the smart-roam record.
const AC_CAPABILITIES: [u8; 16] = [
    0x02, 0x20, 0x1f, 0x4b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Join Response (4) for TP-Link: AC100's element set verbatim — Result Code
/// (33), AC Descriptor (1), AC Name (4), the capability word in CAPWAP Local
/// IPv6 Address (50), CAPWAP Control IPv4 Address (10) and private 39
/// (`CONFIG_TYPE`).
///
/// Unlike the vendor-neutral form this omits ECN Support (53) and CAPWAP Local
/// IPv4 Address (30); AC100 sends neither, and element 50 is what the WTP needs
/// to accept the pushed radio configuration.
pub fn join_response(seq: u32, ac_ip: Ipv4Addr, ac_name: &[u8], ok: bool) -> CtrlMsg {
    let result = if ok {
        CwResult::Success
    } else {
        CwResult::Failure
    };
    let mut msg = CtrlMsg::new(MsgType::JOIN_RESP, seq)
        .with_result(result)
        .add_elem(MsgElemType::AC_DESCRIPTOR, &AC_DESCRIPTOR_JOIN)
        .add_element(BaseElem::AcName(ac_name.to_vec()));
    if ok {
        msg = msg
            .add_elem(MsgElemType::CAPWAP_LOCAL_IPV6_ADDR, &AC_CAPABILITIES)
            .add_elem(
                MsgElemType::CAPWAP_CTRL_IPV4_ADDR,
                &config::control_ipv4_entry(ac_ip, 0),
            )
            .add_element(vendor_specific(vec![(
                priv_id::CONFIG_TYPE,
                vec![0x00, 0x00, 0x00, 0x01],
            )]));
    } else {
        msg = msg.add_elem(
            MsgElemType::CAPWAP_CTRL_IPV4_ADDR,
            &config::control_ipv4_entry(Ipv4Addr::LOCALHOST, 0),
        );
    }
    msg
}

/// Private 9 security options. The byte at value offset 8 selects the
/// security section; the WTP handler (0x44ecd0) dispatches on 1..3 and treats
/// anything else as invalid, so an open WLAN must omit the element instead of
/// sending a zero here.
pub mod wlan_sec {
    /// WPA/WPA2/WPA3 personal (PSK), AC100's `wpapsk-*` block.
    pub const PSK: u8 = 1;
}

/// Private 9 (private wireless service parameter) value for a WLAN.
///
/// Layout, from the WTP reader (0x44ecd0, storing value offsets 0..8 into its
/// argument record) and AC100's assembler (0x4e6d8c, which writes them in this
/// order and length-checks via `cw_priv_wsrv_para_len_get` 0x4e6310):
///
/// ```text
///  0  radio id
///  1  WLAN id
///  2  VLAN id              (u16)
///  4  max users            (u16)
///  6  network type          (AC100 sends 1)
///  7  client isolation
///  8  security option      (wlan_sec)
///  9  auth type                                             ┐
/// 10  cipher                                                │ security
/// 11  rekey period         (u32)                            │ option PSK
/// 15  key length           (u16)                            │
/// 17  PSK                                                   ┘
/// ```
///
/// The auth and cipher selectors come from the shared security-policy mapping
/// (`cw_priv_wsrv_para_assemble` writes auth=2 WPA2 / cipher=2 AES for AC100's
/// own WPA2-PSK WLANs, which is what the TL-AP1300GI deploys). The value must
/// consume the element exactly (`CWCheckVendorElemLen` requires private 9 to be
/// `consumed + 9` bytes); a mismatch makes the WTP reject the whole message.
/// Returns `None` for a WLAN without a key, which must then be pushed by its Add
/// WLAN element alone.
///
/// Enterprise (802.1X) is deliberately not encoded: AC firmware has a
/// `wpa` security option (3) with a 135-byte block, but the verified
/// TL-AP1300GI firmware parser only accepts option 1 and stores the WLAN record
/// in a 36-byte structure. The capability gate keeps such a WLAN off this
/// vendor until an AP that consumes option 3 is calibrated.
pub fn wsrv_para(w: &config::WlanConfig) -> Option<Vec<u8>> {
    if w.security.akm.is_enterprise() {
        return None;
    }
    let psk = w.security.psk.as_deref().filter(|p| !p.is_empty())?;
    let fields = crate::vendor::profile::VendorProfile::TpLink.security_fields(&w.security);
    let mut v = Vec::with_capacity(17 + psk.len());
    v.push(w.radio_id);
    v.push(w.wlan_id);
    v.extend_from_slice(&(w.vlan_id as u16).to_be_bytes());
    v.extend_from_slice(&client_limit(w.client_count).to_be_bytes());
    v.push(1); // network type (AC100 sends 1)
    v.push(u8::from(w.isolate));
    v.push(wlan_sec::PSK);
    v.push(fields.auth);
    v.push(fields.cipher as u8);
    v.extend_from_slice(&w.rekey_period.to_be_bytes());
    v.extend_from_slice(&(psk.len() as u16).to_be_bytes());
    v.extend_from_slice(psk.as_bytes());
    Some(v)
}

/// Per-SSID client ceiling the AP's own web UI exposes (1-100). miniac stores 0
/// for "no limit", which this product cannot express, so 0 maps to the ceiling.
const MAX_CLIENTS: u16 = 100;

/// Per-SSID client ceiling of the dms generation: the private-9 `max users`
/// field is a u16 and the TL-7AP5100HI/5102HI radios admit 256 stations each.
/// The per-model ceiling (63 on the TL-7AP3602HI) is narrowed by the
/// `max_clients` limit of the product's `security_caps.txt` row, which the web
/// layer clamps with.
const MAX_CLIENTS_DMS: u16 = 256;

/// Wire value of the private-9 `max users` field (u16), clamped to the range
/// the WTP accepts.
pub(crate) fn client_limit(client_count: u32) -> u16 {
    if client_count == 0 {
        MAX_CLIENTS
    } else {
        client_count.clamp(1, u32::from(MAX_CLIENTS)) as u16
    }
}

/// [`client_limit`] for the dms generation, whose radios accept up to 256
/// stations; 0 ("no limit") maps to that ceiling like the AC100 path.
pub(crate) fn client_limit_dms(client_count: u32) -> u16 {
    if client_count == 0 {
        MAX_CLIENTS_DMS
    } else {
        client_count.clamp(1, u32::from(MAX_CLIENTS_DMS)) as u16
    }
}

/// Private 7 (Add MAC ACL) trailing value AC100 appends to each WLAN push
/// (`00 30`).
const WLAN_CFG_MAC_ACL: [u8; 2] = [0x00, 0x30];

/// Add WLAN element (1024) value in AC100's own form.
///
/// ```text
///  0  radio id
///  1  WLAN id
///  2  capability word                 (AC100 sends 0x8000)
///  4  key index/status + key length   (4 bytes, zero)
///  8  group TSC                       (6 bytes, zero)
/// 14  QoS, auth, MAC mode             (3 bytes, zero)
/// 17  tunnel flag                    (AC100 sends 0x01; required to light the WLAN)
/// 18  broadcast flag                 (1 = SSID visible, 0 = hidden)
/// 19  SSID                            (to the end of the value)
/// ```
///
/// The trailing `01 01` pair is what enables the WLAN and puts the SSID on the
/// air. With the RFC 5415 flags miniac sent before (capability 0x0001 and both
/// trailing bytes 0) the WTP ACKs the message with 0x0033DD02 but never brings
/// the WLAN up, so no SSID is seen on the air. Only radio id, WLAN id and the
/// SSID vary between WLANs; the fixed 19-byte header is kept byte-identical to
/// AC100's.
fn add_wlan_value(w: &config::WlanConfig) -> Vec<u8> {
    let mut v = Vec::with_capacity(19 + w.ssid.len());
    v.push(w.radio_id);
    v.push(w.wlan_id);
    v.extend_from_slice(&[0x80, 0x00]); // AC100 sends capability 0x8000
    v.extend_from_slice(&[0u8; 13]); // key idx/status, key len, group TSC, QoS, auth, MAC
    v.extend_from_slice(&[0x01, u8::from(w.broadcast)]); // tunnel flag, SSID broadcast flag
    v.extend_from_slice(&w.ssid);
    v
}

/// IEEE 802.11 WLAN Configuration Update Request (0x0033DD01) carrying one WLAN.
///
/// Element order mirrors AC100's own push: the IEEE 802.11 Add WLAN element
/// first, the private 9 security payload next, then the private 7 (Add MAC ACL)
/// element. The WTP applies the WLAN when the message carries an Add WLAN
/// element: `CWParseWlanConfigurationUpdateRequest` 0x42e34c remembers the last
/// Add/Delete WLAN element it saw (`s4`, written at 0x42e550/0x42e5d0) and, once
/// the whole message is consumed, routes to the Add path when that was 1024
/// (0x42e494). The security arguments come from the private 9 payload. Both are
/// per-WLAN, so a set of WLANs is pushed as a sequence of messages, one per
/// WLAN.
pub fn wlan_config_update_request(seq: u32, w: &config::WlanConfig) -> CtrlMsg {
    let mut msg = CtrlMsg::new(MsgType::WLAN_CONFIG_UPDATE_REQ, seq)
        .add_elem(MsgElemType::ADD_WLAN, &add_wlan_value(w));
    if let Some(para) = wsrv_para(w) {
        msg = msg.add_element(vendor_specific(vec![(priv_id::WSRV_PARA, para)]));
    }
    msg.add_element(BaseElem::Unknown(
        MsgElemType::ADD_MAC_ACL_ENTRY,
        WLAN_CFG_MAC_ACL.to_vec(),
    ))
}

/// WLAN slots per radio. The WTP's WLAN-list event names exactly ids 1..=8, and
/// the same message family addresses a WLAN by `{radio, wlan}`.
pub const WLAN_IDS_PER_RADIO: u8 = 8;

/// IEEE 802.11 WLAN Configuration Update Request (0x0033DD01) deleting one WLAN slot.
///
/// Add WLAN only appends to the WTP's own table, so the factory SSIDs it holds
/// (`office1_*`, `Guest_*`) survive a plain push; they go away only through
/// Delete WLAN. A message carrying a Delete WLAN element routes to
/// `CWManageDelWlanValues` (`CWBindingSaveConfigurationUpdateRequest` 0x458e70
/// keys on 1027), which looks the entry up by `{radio, wlan}` exactly as
/// `CWParseDelWlanValue` 0x4543dc and `WlanCmpHandle` 0x450af8 read it, hence
/// the two-byte RFC 5416 6.4 value with no private element.
pub fn wlan_config_del_request(seq: u32, radio_id: u8, wlan_id: u8) -> CtrlMsg {
    CtrlMsg::new(MsgType::WLAN_CONFIG_UPDATE_REQ, seq)
        .add_elem(MsgElemType::DEL_WLAN, &[radio_id, wlan_id])
}

/// Top-level element 51 carrying the periodic per-radio station report. TP-Link
/// reuses the RFC 5415 element id 51 (CAPWAP Transport Protocol) for its own
/// station state report (AP1300GI `CWAssembleMsgStationStateReport` 0x42f0dc;
/// AC100 `_uac_wsta_pkt_rssi_report` 0x51D80C keys on top-level id 0x33). It
/// rides the WTP Event Request (message type 9) once the AP has been handed its
/// report period by the Configuration Status Response's private 60.
pub const STATION_REPORT_TAG: u16 = 51;

/// One station in a station report: its MAC and the signal strength the radio
/// measured for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StationRecord {
    pub mac: [u8; 6],
    /// RSSI in dBm (signed), as the AP reports it.
    pub rssi: i32,
}

/// One radio's entry in a station report: the radio id and the stations
/// currently associated on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StationReport {
    pub radio_id: u8,
    pub stations: Vec<StationRecord>,
}

/// Parse a station report value: `[radio u8][count u32]` then `count` records of
/// `[6B MAC][1B RSSI]`. A zero count is the 5-byte value the AP sends while no
/// station is associated. Returns `None` when the value is shorter than the
/// declared record count, so a truncated report is ignored instead of being
/// applied half-read.
pub fn parse_station_report(value: &[u8]) -> Option<StationReport> {
    let radio_id = *value.first()?;
    let count = u32::from_be_bytes(value.get(1..5)?.try_into().ok()?) as usize;
    let recs = value.get(5..)?;
    if recs.len() < count * 7 {
        return None;
    }
    let stations = (0..count)
        .map(|i| {
            let rec = &recs[i * 7..i * 7 + 7];
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&rec[..6]);
            StationRecord {
                mac,
                rssi: rec[6] as i8 as i32,
            }
        })
        .collect();
    Some(StationReport { radio_id, stations })
}

/// One entry of the WLAN list the WTP reports already holding (private 30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedWlan {
    /// Radio id this entry belongs to. The byte reads 1 and 2 while the WTP holds
    /// WLAN id 1 on both radios, so it is the radio id and not the WLAN id; the
    /// list carries one SSID per radio.
    pub radio_id: u8,
    /// SSID the WTP holds on that radio, NUL-trimmed out of its fixed 32-byte
    /// name field.
    pub ssid: String,
}

/// Parse a private 30 (WLAN list) value: a two-word header followed by
/// `count` records of `[u8 radio_id][32B SSID]`. The WTP carries it in its
/// Configuration Status Request (wire message type 5), so the AC learns what
/// the WTP already holds before deciding whether to push. The header's first
/// word is not understood (observed `1`, then the record count); only the count
/// is used. Returns `None` when the value does not hold the declared records, so
/// a truncated list is ignored instead of half-read.
pub fn parse_wlan_list(value: &[u8]) -> Option<Vec<SavedWlan>> {
    const REC: usize = 33; // [u8 radio_id][32B SSID]
    let count = u32::from_be_bytes(value.get(4..8)?.try_into().ok()?) as usize;
    let recs = value.get(8..)?;
    if recs.len() < count * REC {
        return None;
    }
    Some(
        (0..count)
            .map(|i| {
                let rec = &recs[i * REC..i * REC + REC];
                let name = &rec[1..];
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                SavedWlan {
                    radio_id: rec[0],
                    ssid: String::from_utf8_lossy(&name[..end]).into_owned(),
                }
            })
            .collect(),
    )
}

/// Private 37 (AP resource information) value, live wire:
/// `[radio u8][band type u8][channel u8][power u16]`. The band type byte is the
/// same 0x06/0x09 selector `radio_cfg_variant` writes into the private radio
/// record (0x06 = 2.4G, 0x09 = 5G). Instances: radio 1 `01 06 06 00 0d`
/// (2.4G, channel 6, power 13), radio 2 `02 09 95 00 0f` (5G, channel 149,
/// power 15). The AP reports it in the WTP Event Request every ~20 s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApResInfo {
    pub radio_id: u8,
    pub band: Option<&'static str>,
    pub channel: u32,
    pub tx_power: i32,
}

/// Parse a private 37 (AP resource information) value. Returns `None` when the
/// value is too short to hold the fixed five fields.
pub fn parse_ap_res_info(value: &[u8]) -> Option<ApResInfo> {
    if value.len() < 5 {
        return None;
    }
    Some(ApResInfo {
        radio_id: value[0],
        band: match value[1] {
            0x06 => Some("2.4G"),
            0x09 => Some("5G"),
            _ => None,
        },
        channel: value[2] as u32,
        tx_power: u16::from_be_bytes([value[3], value[4]]) as i32,
    })
}

/// Parse the AP LED status record (private 56) out of a Vendor Specific Payload
/// value: a u32 where 0 means the LED is off and 1 means on. The TL-AP1300GI
/// repeats it in every Echo Request, so the AC learns the state the WTP actually
/// applied, including after an autonomous change. Returns `None` when the
/// payload is not AC100's or carries no 4-byte record, so a malformed report is
/// ignored rather than guessed.
pub fn parse_led_status(value: &[u8]) -> Option<bool> {
    let (vendor, _, tlvs) = vsp::split_value(value)?;
    if vendor != VENDOR_ID {
        return None;
    }
    let state: [u8; 4] = vsp::find(&tlvs, priv_id::AP_LED_STATUS)?.try_into().ok()?;
    Some(u32::from_be_bytes(state) != 0)
}

/// Parse the AP model record (private 81) of a Give-and-Take (Join) Request and
/// return the WTP's textual model name, e.g. `TL-AP1300GI-PoE`.
///
/// The record has a 16-byte header (the binary model code, `13008e02`, sits at
/// offset 4) followed by `[type u8][len u8][value]` entries; type 1 is the model
/// name. AC100 maps the same code to a name through its encrypted `apdb.bin`, so
/// taking the WTP's own string avoids shipping that database.
pub fn parse_model_info(value: &[u8]) -> Option<String> {
    let (vendor, _, tlvs) = vsp::split_value(value)?;
    if vendor != VENDOR_ID {
        return None;
    }
    let mut rest = vsp::find(&tlvs, priv_id::AP_MODEL_INFO)?.get(16..)?;
    while rest.len() >= 2 {
        let ty = rest[0];
        let len = rest[1] as usize;
        if rest.len() < 2 + len {
            break;
        }
        let val = &rest[2..2 + len];
        if ty == MODEL_NAME_TYPE {
            let text: Vec<u8> = val.iter().copied().take_while(|b| *b != 0).collect();
            if !text.is_empty() && text.iter().all(|b| (0x20..0x7f).contains(b)) {
                return Some(String::from_utf8_lossy(&text).into_owned());
            }
        }
        rest = &rest[2 + len..];
    }
    None
}

/// Model-name entry type inside a private 81 record.
const MODEL_NAME_TYPE: u8 = 1;

/// Hardware/software versions carried by the TP-Link WTP Descriptor (element
/// 39) of a Join Request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WtpVersions {
    pub hardware: Option<String>,
    pub software: Option<String>,
}

/// Parse the TP-Link WTP Descriptor value. After a fixed 6-byte prefix the WTP
/// repeats its enterprise number before each record:
/// `[vendor u32][record id u16][len u16][value]`. Record 0 holds the hardware
/// version as two u16 (major, minor); record 1 the software version as three
/// u16 (major, minor, patch) followed by build date and release number.
///
/// The captured TL-AP1300GI descriptor (`02 00 01 01 00 00` prefix) yields
/// hardware `2.0` and software `1.0.4`, matching AC100's display. The prefix
/// length is not documented, so the record chain is located by its enterprise
/// number rather than by a hardcoded offset.
pub fn parse_descriptor_versions(value: &[u8]) -> Option<WtpVersions> {
    let needle = VENDOR_ID.to_be_bytes();
    let start = value.windows(needle.len()).position(|w| w == needle)?;
    let mut rest = &value[start..];
    let mut versions = WtpVersions::default();
    while rest.len() >= 8 {
        let vendor = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
        if vendor != VENDOR_ID {
            break;
        }
        let id = u16::from_be_bytes([rest[4], rest[5]]);
        let len = u16::from_be_bytes([rest[6], rest[7]]) as usize;
        if rest.len() < 8 + len {
            break;
        }
        let record = &rest[8..8 + len];
        match id {
            0 => versions.hardware = version_pair(record),
            1 => versions.software = version_triple(record),
            _ => {}
        }
        rest = &rest[8 + len..];
    }
    (versions.hardware.is_some() || versions.software.is_some()).then_some(versions)
}

/// Two u16 as `major.minor`.
fn version_pair(v: &[u8]) -> Option<String> {
    let pair: [u8; 4] = v.get(..4)?.try_into().ok()?;
    Some(format!(
        "{}.{}",
        u16::from_be_bytes([pair[0], pair[1]]),
        u16::from_be_bytes([pair[2], pair[3]])
    ))
}

/// Three u16 as `major.minor.patch`.
fn version_triple(v: &[u8]) -> Option<String> {
    let n: [u8; 6] = v.get(..6)?.try_into().ok()?;
    Some(format!(
        "{}.{}.{}",
        u16::from_be_bytes([n[0], n[1]]),
        u16::from_be_bytes([n[2], n[3]]),
        u16::from_be_bytes([n[4], n[5]])
    ))
}

/// Private radio-record base tags AC100 carries in the Configuration Update
/// Request that brings a radio up. 0x0404 and 0x0406 have no RFC 5416 meaning
/// and are TP-Link's own per-radio channel/MAC-operation records; 0x0411 (Tx
/// Power) and 0x0416 (WTP Radio Configuration) are the RFC 5416 elements of the
/// same numbers (see [`MsgElemType::RADIO_TX_POWER`] /
/// [`MsgElemType::WTP_RADIO_CONFIGURATION`]).
const RADIO_CFG_CHAN: u16 = 0x0404;
const RADIO_CFG_TX: u16 = 0x0406;

/// Per-band TX power ceiling in dBm from the AP product database
/// (`etc/product_info/apdb.json` for AP1300GI: 2.4G 17, 5G 15). The UI/DB value
/// is a percentage of this ceiling; the wire carries dBm.
const TX_POWER_MAX_DBM: [u16; 2] = [17, 15];

/// Convert the configured power percentage (0–100) to the dBm value the
/// 1041 Tx Power element carries, using the band's ceiling.
pub fn tx_power_dbm(radio_id: u8, percent: u32) -> u16 {
    let max = TX_POWER_MAX_DBM[usize::from(radio_id == 2)];
    let p = percent.min(100) as u32;
    ((p * u32::from(max) + 50) / 100) as u16
}

/// Default wireless-mode selector per radio, matching the values AC100 sends:
/// 6 = 11b/g/n on 2.4G, 9 = 11a/n/ac on 5G.
fn default_mode(radio_id: u8) -> u8 {
    if radio_id == 1 {
        6
    } else {
        9
    }
}

/// Wireless-mode byte of the private 8 record, mapped from the normalized
/// [`crate::vendor::mode`] value. AC100's own UI enumerates the wire codes
/// (`www/web-static/js/common.*.js`): 0 = 11a, 1 = 11b, 2 = 11g,
/// 3 = 11n(2.4G), 4 = 11n(5G), 5 = 11b/g, 6 = 11b/g/n, 7 = 11a/n, 8 = 11ac,
/// 9 = 11a/n/ac, 10 = 11b/g/n/ax, 11 = 11a/n/ac/ax, 12 = 11b/g/n/ax/be,
/// 13 = 11a/n/ac/ax/be. AUTO keeps the band default AC100 sends (6 / 9), and
/// a mode the band cannot express falls back to that default too.
pub fn mode_field(radio_id: u8, mode: u32) -> u8 {
    use crate::vendor::mode as m;
    match m::for_band(radio_id, mode) {
        m::A => 0,
        m::B => 1,
        m::G => 2,
        m::N => {
            if radio_id == 1 {
                3
            } else {
                4
            }
        }
        m::BG => 5,
        m::BGN => 6,
        m::AN => 7,
        m::AC => 8,
        m::ANAC => 9,
        m::BGNAX => 10,
        m::ANACAX => 11,
        m::BGNAXBE => 12,
        m::ANACAXBE => 13,
        _ => default_mode(radio_id),
    }
}

/// Channel-width byte of the private 8 record: 0 = 20 MHz, 1 = 40 MHz,
/// 2 = 80 MHz (the WTP clamps anything >= 3 to 2). Auto and 160 MHz fall back
/// to 2, which is also the value AC100 sends by default.
pub fn channel_width_field(bandwidth_mhz: u32) -> u8 {
    match bandwidth_mhz {
        20 => 0,
        40 => 1,
        _ => 2,
    }
}

/// Radio-record channel field value (`0x0404` byte 2, `uChannel`) that selects
/// ACS: the WTP runs its own background channel scan and picks the channel.
/// This is the default.
pub const CHANNEL_ACS: u8 = 0;

/// Map the AC's IEEE channel number for a band to the radio-record byte. `0`
/// keeps [`CHANNEL_ACS`] so the WTP runs its own scan and picks the channel
/// (allowed and preferred); a non-zero number pins it (2.4G: 1–13,
/// 5G: 36–165).
pub fn channel_field(channel: u32) -> u8 {
    channel as u8
}

/// Configuration Update Request (7), radio part 1: the bare administrative-state
/// element. AC100 sends this once per radio before the record that enables it
/// (`radio 1 -> 2`, `radio 2 -> 2`).
pub fn radio_admin_state_request(seq: u32, radio_id: u8, admin_state: u8) -> CtrlMsg {
    CtrlMsg::new(MsgType::CONFIG_UPDATE_REQ, seq).add_element(BaseElem::RadioAdminState {
        radio_id,
        admin_state,
    })
}

/// Configuration Update Request (7), radio part 2: enable the radio and hand it
/// its private records, AC100's element set.
///
/// The element set is TP-Link's own and is not the RFC 5415 radio form; it is
/// reproduced verbatim because the WTP keys its radio bring-up on it. Without
/// this the radio stays administratively down and the WTP silently drops the
/// per-radio WLAN/SSID configuration, so the SSID never goes on the air. Only
/// the leading radio id, the per-radio power/mode/width fields and `channel`
/// differ between radios.
///
/// `channel` is the `0x0404` record's channel field (byte 2, `uChannel`); pass
/// it through [`channel_field`] so ACS (the default) stays AUTO and only a
/// band configured manual pins a concrete channel. While the field is AUTO the
/// WTP keeps its background channel scan running and may re-tune; a pinned
/// channel disables that ("Channel != AUTO"). AC100 sent AUTO on both radios.
///
/// `power` is the configured percentage (0–100), converted to dBm for the RFC
/// 1041 Tx Power element. `mode` is the normalized [`crate::vendor::mode`]
/// value mapped to AC100's selector by [`mode_field`]; `bandwidth_mhz` maps
/// 20/40/80 MHz to 0/1/2 in the same private 8 record (auto and 160 fall back
/// to 2).
pub fn radio_config_request(
    seq: u32,
    radio_id: u8,
    channel: u8,
    power: u32,
    mode: u32,
    bandwidth_mhz: u32,
) -> CtrlMsg {
    let power_dbm = tx_power_dbm(radio_id, power);
    let mode_byte = mode_field(radio_id, mode);
    let width = channel_width_field(bandwidth_mhz);
    CtrlMsg::new(MsgType::CONFIG_UPDATE_REQ, seq)
        .add_element(BaseElem::RadioAdminState {
            radio_id,
            admin_state: 1,
        })
        .add_elem(
            RADIO_CFG_CHAN,
            &[
                radio_id, 0x00, channel, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x08,
                0x00, 0x32, 0x00, 0x64, 0x00, 0x14, 0x00,
            ],
        )
        .add_elem(
            RADIO_CFG_TX,
            &[
                radio_id, 0x00, 0x09, 0x2a, 0x00, 0x00, 0x09, 0x2a, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00,
            ],
        )
        // RFC 5416 6.25 Tx Power: radio id, reserved, dBm (big-endian).
        .add_elem(
            MsgElemType::RADIO_TX_POWER,
            &[
                radio_id,
                0x00,
                (power_dbm >> 8) as u8,
                power_dbm as u8,
            ],
        )
        .add_elem(
            MsgElemType::WTP_RADIO_CONFIGURATION,
            &[
                radio_id, 0x01, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x43,
                0x4e, 0x20, 0x00,
            ],
        )
        .add_element(vendor_specific_rsv(
            0x0008,
            vec![(
                8,
                vec![
                    radio_id,
                    mode_byte,
                    width,
                    0x01,
                    0x00,
                    0x64,
                    0x00,
                    0x01,
                    0x01,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x0a,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                    0x00,
                ],
            )],
        ))
}

/// One band's smart-roam settings within [`SmartRoam`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BandRoam {
    /// Smart-roam type (0 disables it).
    pub sr_type: u8,
    /// Steering RSSI threshold (dBm).
    pub rssi: i8,
    /// Whether RSSI-based kicking is enabled.
    pub rssi_kick_en: bool,
    /// RSSI kick threshold (dBm).
    pub rssi_kick_th: i8,
    /// Smart-roam rate threshold.
    pub sr_rate: u8,
    /// Whether rate-based kicking is enabled.
    pub rate_kick_en: bool,
    /// Rate kick threshold.
    pub rate_kick_th: u8,
}

impl BandRoam {
    /// The band's seven payload octets, in payload order.
    fn encode(self) -> [u8; 7] {
        [
            self.sr_type,
            self.rssi as u8,
            u8::from(self.rssi_kick_en),
            self.rssi_kick_th as u8,
            self.sr_rate,
            u8::from(self.rate_kick_en),
            self.rate_kick_th,
        ]
    }
}

impl Default for BandRoam {
    fn default() -> Self {
        Self {
            sr_type: 0,
            rssi: -75,
            rssi_kick_en: true,
            rssi_kick_th: -80,
            sr_rate: 0,
            rate_kick_en: false,
            rate_kick_th: 0,
        }
    }
}

/// TP-Link smart-roam configuration. Both the AP1300GI (top-level element 87)
/// and the 7AP3602HI (Vendor Specific Payload type 0x0057) carry the same
/// 36-byte payload, whose first 20 octets are the effective ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmartRoam {
    /// 802.11k enabled.
    pub dot11k_en: bool,
    /// 802.11v enabled.
    pub dot11v_en: bool,
    /// 802.11r enabled.
    pub dot11r_en: bool,
    /// 2.4 GHz band settings.
    pub band_2g: BandRoam,
    /// 5 GHz band settings.
    pub band_5g: BandRoam,
    /// Steering check interval.
    pub check_interval: u8,
    /// Roam RSSI difference.
    pub roam_diff: u8,
    /// Blacklist time.
    pub black_time: u8,
}

impl Default for SmartRoam {
    fn default() -> Self {
        Self {
            dot11k_en: true,
            dot11v_en: true,
            dot11r_en: true,
            band_2g: BandRoam::default(),
            band_5g: BandRoam::default(),
            check_interval: 5,
            roam_diff: 5,
            black_time: 3,
        }
    }
}

impl SmartRoam {
    /// Map the global policy to the smart-roam record. Band steering is not part
    /// of this payload: it rides private 58 in the configuration status
    /// response (see [`band_steer_value`]). The RSSI/kick thresholds, the
    /// rate thresholds (percent) and the 11k/v/r switches are mapped here.
    pub fn from_policy(p: &crate::roaming::RoamingPolicy) -> Self {
        let mut s = Self::default();
        s.dot11k_en = p.dot11k;
        s.dot11v_en = p.dot11v;
        s.dot11r_en = p.dot11r;
        for band in [&mut s.band_2g, &mut s.band_5g] {
            band.rssi = p.rssi as i8;
            band.rssi_kick_en = p.rssi_steer;
            band.rssi_kick_th = p.kick_rssi as i8;
            band.sr_rate = p.rate;
            band.rate_kick_en = p.rate_steer;
            band.rate_kick_th = p.kick_rate;
        }
        s
    }
}

/// Encode the shared 36-byte smart-roam payload. Only bytes 0..19 are
/// documented as effective; the rest stay zero.
pub fn smart_roam_payload(cfg: &SmartRoam) -> [u8; 36] {
    let mut p = [0u8; 36];
    p[0] = u8::from(cfg.dot11k_en);
    p[1] = u8::from(cfg.dot11v_en);
    p[2] = u8::from(cfg.dot11r_en);
    p[3..10].copy_from_slice(&cfg.band_2g.encode());
    p[10..17].copy_from_slice(&cfg.band_5g.encode());
    p[17] = cfg.check_interval;
    p[18] = cfg.roam_diff;
    p[19] = cfg.black_time;
    p
}

/// Configuration Update Request (7) carrying the smart-roam record as top-level
/// element 87, the form the AP1300GI accepts.
pub fn smart_roam_element_87_request(seq: u32, cfg: &SmartRoam) -> CtrlMsg {
    CtrlMsg::new(MsgType::CONFIG_UPDATE_REQ, seq).add_elem(87, &smart_roam_payload(cfg))
}

/// Configuration Update Request (7) carrying the smart-roam record inside the
/// Vendor Specific Payload as type 0x0057, the form the 7AP3602HI accepts. The
/// value is `[vendor id u32][reserved u16][type u16][len u16][36B payload]`.
pub fn smart_roam_vendor_payload_request(seq: u32, cfg: &SmartRoam) -> CtrlMsg {
    let value = vsp::join_value(VENDOR_ID, 0, &[(0x0057, smart_roam_payload(cfg).to_vec())]);
    CtrlMsg::new(MsgType::CONFIG_UPDATE_REQ, seq)
        .add_elem(MsgElemType::VENDOR_SPECIFIC_PAYLOAD, &value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capwap::MsgElemType;
    use crate::vendor::mode;
    use crate::vendor::vsp;

    /// Element framing as it lands on the wire: `[tag u16][len u16][value]`.
    fn elems(msg: &CtrlMsg) -> Vec<(u16, Vec<u8>)> {
        msg.elems.iter().map(|e| (e.tag, e.data.clone())).collect()
    }

    #[test]
    fn reset_request_matches_ac100_layout() {
        let msg = reset_request(7, b"all_version", RESET_MASK_RESTART);
        assert_eq!(msg.hdr.msg_type, MsgType::RESET_REQ);
        let e = elems(&msg);
        assert_eq!(e.len(), 2);
        // Image Identifier: vendor id 0x12345678 then the bare name, no NUL.
        assert_eq!(e[0].0, MsgElemType::IMAGE_ID);
        let mut want = vec![0x12, 0x34, 0x56, 0x78];
        want.extend_from_slice(b"all_version");
        assert_eq!(e[0].1, want);
        // Vendor Specific Payload wrapping private 35 (reset mask, u32).
        assert_eq!(e[1].0, MsgElemType::VENDOR_SPECIFIC_PAYLOAD);
        assert_eq!(
            e[1].1,
            vsp::join_value(VENDOR_ID, 0, &[(35, vec![0, 0, 0, 1])])
        );
        let (vendor, _, tlvs) = vsp::split_value(&e[1].1).unwrap();
        assert_eq!(vendor, VENDOR_ID);
        assert_eq!(tlvs, vec![(35u16, vec![0u8, 0, 0, 1])]);
    }

    #[test]
    fn led_update_request_wraps_private_57() {
        let msg = led_update_request(11, true);
        assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        let e = elems(&msg);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].0, MsgElemType::VENDOR_SPECIFIC_PAYLOAD);
        let (vendor, reserved, tlvs) = vsp::split_value(&e[0].1).unwrap();
        assert_eq!(vendor, VENDOR_ID);
        assert_eq!(reserved, 0);
        assert_eq!(tlvs, vec![(57u16, vec![0u8, 0, 0, 1])]);
        assert_eq!(
            elems(&led_update_request(12, false))[0].1,
            vsp::join_value(VENDOR_ID, 0, &[(57, vec![0, 0, 0, 0])])
        );
    }

    #[test]
    fn led_status_is_parsed_from_private_56() {
        let on = vsp::join_value(VENDOR_ID, 0, &[(56, vec![0, 0, 0, 1])]);
        assert_eq!(parse_led_status(&on), Some(true));
        let off = vsp::join_value(VENDOR_ID, 0, &[(56, vec![0, 0, 0, 0])]);
        assert_eq!(parse_led_status(&off), Some(false));
        // Other private records alongside the LED one are ignored.
        let mixed = vsp::join_value(
            VENDOR_ID,
            0,
            &[(32, vec![0, 0, 0, 0]), (56, vec![0, 0, 0, 1])],
        );
        assert_eq!(parse_led_status(&mixed), Some(true));
        // Missing / short / foreign payloads yield no state.
        assert_eq!(parse_led_status(&vsp::join_value(VENDOR_ID, 0, &[])), None);
        assert_eq!(
            parse_led_status(&vsp::join_value(VENDOR_ID, 0, &[(56, vec![0, 1])])),
            None
        );
        assert_eq!(
            parse_led_status(&vsp::join_value(0x0000_0001, 0, &[(56, vec![0, 0, 0, 1])])),
            None
        );
    }

    #[test]
    fn model_name_is_parsed_from_private_81() {
        // Captured private 81 payload of a TL-AP1300GI join request: 16-byte
        // header (model code 0x13008e02 at offset 4) then `[type][len][value]`.
        let body = hex(
            "0100020013008e020000000000000006010f544c2d41503133303047492d506f45040102080101092035454442324530363931303242453946343541334238373531313932424146360718000500000102000802020064030200110402000505020011071b0106000001020008020200640302000f040200050502000f060101",
        );
        let value = vsp::join_value(VENDOR_ID, 0, &[(priv_id::AP_MODEL_INFO, body)]);
        assert_eq!(parse_model_info(&value).as_deref(), Some("TL-AP1300GI-PoE"));
        // A vendor payload without private 81 (or a foreign vendor) is ignored.
        assert_eq!(parse_model_info(&vsp::join_value(VENDOR_ID, 0, &[])), None);
        assert_eq!(
            parse_model_info(&vsp::join_value(0xdead_beef, 0, &[(81, vec![0; 32])])),
            None
        );
    }

    #[test]
    fn descriptor_versions_match_ac100_display() {
        // Captured WTP Descriptor (element 39) value: 6-byte prefix then vendor
        // records id 0 (hardware) and id 1 (software).
        let body = hex(
            "020001010000123456780000000400020000123456780001000e00010000000407e30a0e0000f75c12345678000200040012d688",
        );
        let versions = parse_descriptor_versions(&body).unwrap();
        assert_eq!(versions.hardware.as_deref(), Some("2.0"));
        assert_eq!(versions.software.as_deref(), Some("1.0.4"));
        // A value without the enterprise-number chain yields nothing.
        assert_eq!(parse_descriptor_versions(&[0; 16]), None);
    }

    #[test]
    fn image_update_request_is_image_identifier_only() {
        let msg = image_update_request(9, b"sw-version 1.0");
        assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        let e = elems(&msg);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].0, MsgElemType::IMAGE_ID);
        assert_eq!(e[0].1.len(), 4 + 14);
        assert_eq!(e[0].1[..4], [0x12, 0x34, 0x56, 0x78]);
    }

    /// The 14-byte version blob AC100 sends in the Image Identifier, recovered
    /// from a TP-Link AP image file name.
    #[test]
    fn image_version_from_file_name() {
        let v = image_version("TL-AP1300GI-PoE_V2.0_1.0.6_Build_20200311_Rel.13347.bin");
        assert_eq!(&v[0..2], &1u16.to_be_bytes()); // major
        assert_eq!(&v[2..4], &0u16.to_be_bytes()); // minor
        assert_eq!(&v[4..6], &6u16.to_be_bytes()); // patch
        assert_eq!(&v[6..10], &20200311u32.to_be_bytes()); // build date
        assert_eq!(&v[10..14], &13347u32.to_be_bytes()); // rel
        // An unparsable name carries no version (all zeros).
        assert_eq!(image_version("unparsable.bin"), [0u8; 14]);
    }

    #[test]
    fn config_update_request_producer_b_order() {
        let sync = ConfigSync {
            base_para: &[0xaa],
            offline: (0, 300),
            timers: (20, 60),
            idle_timeout: 300,
            wire_vlan: (48, &[0x01, 0x02]),
            ap_user: &[0x11; 128],
            trunk: Some(7),
        };
        let msg = config_update_request(3, &sync);
        assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        let e = elems(&msg);
        assert_eq!(e.len(), 6);
        assert_eq!(e[0].0, MsgElemType::VENDOR_SPECIFIC_PAYLOAD);
        let (_, _, tlvs) = vsp::split_value(&e[0].1).unwrap();
        assert_eq!(vsp::find(&tlvs, 5), Some(&[0xaau8][..]));
        // private 60 = two u32, the second being the 300-second interval
        assert_eq!(vsp::find(&tlvs, 60), Some(&[0u8, 0, 0, 0, 0, 0, 1, 44][..]));
        assert_eq!(e[1].0, MsgElemType::CAPWAP_TIMERS);
        assert_eq!(e[1].1, vec![20, 60]);
        assert_eq!(e[2].0, MsgElemType::IDLE_TIMEOUT);
        assert_eq!(e[2].1, 300u32.to_be_bytes());
        assert_eq!(e[3].0, MsgElemType::VENDOR_SPECIFIC_PAYLOAD);
        assert_eq!(
            vsp::split_value(&e[3].1).unwrap().2,
            vec![(48u16, vec![1, 2])]
        );
        assert_eq!(e[4].0, MsgElemType::VENDOR_SPECIFIC_PAYLOAD);
        assert_eq!(
            vsp::split_value(&e[4].1).unwrap().2,
            vec![(61u16, vec![0x11; 128])]
        );
        assert_eq!(e[5].0, MsgElemType::VENDOR_SPECIFIC_PAYLOAD);
        assert_eq!(
            vsp::split_value(&e[5].1).unwrap().2,
            vec![(68u16, 7u32.to_be_bytes().to_vec())]
        );
    }

    #[test]
    fn config_status_response_element_order() {
        let inp = ConfigStatusResp {
            seq: 11,
            timers: (20, 20),
            ac_ip: Ipv4Addr::new(192, 168, 5, 253),
            ap_user: &[0x22; 4],
            band_steer: true,
            dms: false,
        };
        let msg = config_status_response(&inp);
        assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_STATUS_RESP);
        // Only the base types the WTP parser dispatches on: no RFC 33 and no
        // 1024 (both would make the WTP drop the message). Element order and
        // values mirror AC100's own response.
        let tags: Vec<u16> = msg.elems.iter().map(|e| e.tag).collect();
        assert_eq!(
            tags,
            vec![
                MsgElemType::CAPWAP_TIMERS,
                MsgElemType::DECRYPT_ERR_REPORT_PERIOD,
                MsgElemType::IDLE_TIMEOUT,
                MsgElemType::WTP_FALLBACK,
                MsgElemType::AC_IPV4_LIST,
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 38
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 5
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 60
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 61
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 58
            ]
        );
        assert_eq!(msg.elems[0].data, vec![20, 20]);
        assert_eq!(msg.elems[1].data, DECRYPT_ERR_REPORT_PERIOD.to_vec());
        assert_eq!(msg.elems[2].data, IDLE_TIMEOUT_SECS.to_be_bytes().to_vec());
        assert_eq!(msg.elems[3].data, vec![1]);
        // Element 2 value is the bare address, no count octet (len % 4 == 0).
        assert_eq!(msg.elems[4].data, vec![192, 168, 5, 253]);
        // private 38 carries msgMask/swMask as two u32 (8 bytes) plus AC100's
        // non-zero reserved word.
        let (_, rsv38, tlvs38) = vsp::split_value(&msg.elems[5].data).unwrap();
        assert_eq!(rsv38, SPEC_MSG_RSV);
        assert_eq!(tlvs38, vec![(38u16, SPEC_MSG_MASKS.to_vec())]);
        assert_eq!(SPEC_MSG_MASKS, [0, 0, 0, 0x6e, 0, 0, 0, 0x6e]);
        // private 5 (AP base parameters) and 60 (AP offline behaviour) carry
        // AC100's own reserved words.
        let (_, rsv5, tlvs5) = vsp::split_value(&msg.elems[6].data).unwrap();
        assert_eq!(rsv5, AP_BASE_PARA_RSV);
        assert_eq!(tlvs5, vec![(5u16, AP_BASE_PARA_VALUE.to_vec())]);
        let (_, rsv60, tlvs60) = vsp::split_value(&msg.elems[7].data).unwrap();
        assert_eq!(rsv60, AP_OFFLINE_RSV);
        assert_eq!(tlvs60, vec![(60u16, AP_OFFLINE_VALUE.to_vec())]);
        // private 61 (AP_USER) follows, with its own reserved word.
        let (_, rsv61, tlvs61) = vsp::split_value(&msg.elems[8].data).unwrap();
        assert_eq!(rsv61, AP_USER_RSV);
        assert_eq!(tlvs61, vec![(61u16, vec![0x22; 4])]);
        // private 58 closes the message; the enable octet follows the policy.
        let (_, rsv58, tlvs58) = vsp::split_value(&msg.elems[9].data).unwrap();
        assert_eq!(rsv58, AP_BAND_STEER_RSV);
        assert_eq!(tlvs58, vec![(58u16, vec![0x01, 0x28, 0x08, 0x0a])]);
    }

    #[test]
    fn band_steering_follows_the_policy_switch() {
        // Captured AC100 record, minus the enable octet.
        assert_eq!(band_steer_value(true), [0x01, 0x28, 0x08, 0x0a]);
        assert_eq!(band_steer_value(false), [0x00, 0x28, 0x08, 0x0a]);
        // The three counts stay inside the ranges the WTP clamps to.
        let counts = band_steer_value(true);
        assert!((2..=40).contains(&counts[1]));
        assert!((1..=8).contains(&counts[2]));
        assert!(counts[3] <= 100);
    }

    #[test]
    fn wsrv_para_psk_layout() {
        let w = config::WlanConfig {
            radio_id: 2,
            wlan_id: 3,
            vlan_id: 7,
            client_count: 32,
            isolate: true,
            rekey_period: 3600,
            security: config::SecurityPolicy {
                akm: config::Akm::Psk,
                cipher: config::Cipher::Ccmp,
                psk: Some("abcdefgh".into()),
                radius: None,
                pmf: config::Pmf::Disabled,
            },
            ..config::WlanConfig::default()
        };
        let v = wsrv_para(&w).unwrap();
        // 17-byte fixed part plus the 8-byte key.
        assert_eq!(v.len(), 17 + 8);
        assert_eq!(v[0], 2); // radio id
        assert_eq!(v[1], 3); // WLAN id
        assert_eq!(&v[2..4], &7u16.to_be_bytes()); // VLAN id
        assert_eq!(&v[4..6], &32u16.to_be_bytes()); // max users
        assert_eq!(v[6], 1); // network type (AC100)
        assert_eq!(v[7], 1); // isolation
        assert_eq!(v[8], wlan_sec::PSK); // security option
        assert_eq!(v[9], 2); // auth type (WPA2-PSK)
        assert_eq!(v[10], 2); // cipher (AES)
        assert_eq!(&v[11..15], &3600u32.to_be_bytes()); // rekey period
        assert_eq!(&v[15..17], &8u16.to_be_bytes()); // key length
        assert_eq!(&v[17..], b"abcdefgh");
    }

    #[test]
    fn client_limit_maps_no_limit_to_ceiling() {
        // 0 means "no limit" in miniac, which this product cannot express.
        assert_eq!(client_limit(0), 100);
        assert_eq!(client_limit(1), 1);
        assert_eq!(client_limit(32), 32);
        assert_eq!(client_limit(200), 100);
    }

    #[test]
    fn wsrv_para_enterprise_is_not_encoded() {
        // The verified AP parser accepts security option 1 only; never emit a
        // PSK block for an enterprise WLAN (fail closed).
        let w = config::WlanConfig {
            security: config::SecurityPolicy {
                akm: config::Akm::Dot1x,
                cipher: config::Cipher::Ccmp,
                psk: None,
                pmf: config::Pmf::Disabled,
                radius: Some(config::RadiusPolicy {
                    source: config::RadiusSource::Builtin,
                    auth_server: "192.168.5.1".into(),
                    auth_port: 1812,
                    acct_server: String::new(),
                    acct_port: 0,
                    secret: Some("s3cret".into()),
                }),
            },
            ..config::WlanConfig::default()
        };
        assert_eq!(wsrv_para(&w), None);
    }

    #[test]
    fn wsrv_para_omitted_without_key() {
        let w = config::WlanConfig {
            security: config::SecurityPolicy::default(),
            ..config::WlanConfig::default()
        };
        assert_eq!(wsrv_para(&w), None);
    }

    #[test]
    fn wlan_config_update_request_matches_ac100_order() {
        let w = config::WlanConfig {
            radio_id: 1,
            wlan_id: 1,
            ssid: b"office".to_vec(),
            broadcast: false,
            security: config::SecurityPolicy {
                akm: config::Akm::Psk,
                cipher: config::Cipher::Ccmp,
                psk: Some("person0finterest".into()),
                radius: None,
                pmf: config::Pmf::Disabled,
            },
            ..config::WlanConfig::default()
        };
        let msg = wlan_config_update_request(21, &w);
        assert_eq!(msg.hdr.msg_type, MsgType::WLAN_CONFIG_UPDATE_REQ);
        let e = elems(&msg);
        assert_eq!(e.len(), 3);
        // AC100's own order: Add WLAN, then the private 9 security payload,
        // then the private 7 (Add MAC ACL) trailer. The WTP applies the WLAN on
        // the presence of the Add WLAN element, so the order is parity, not a
        // precondition.
        assert_eq!(e[0].0, MsgElemType::ADD_WLAN);
        let body = &e[0].1;
        assert_eq!(body[0], 1);
        assert_eq!(body[1], 1);
        assert_eq!(&body[2..4], &[0x80, 0x00]); // AC100 capability
        assert_eq!(&body[17..19], &[0x01, 0x00]); // tunnel, then hidden SSID
        assert_eq!(body.len(), 19 + 6);
        assert_eq!(&body[19..], b"office");
        assert_eq!(e[1].0, MsgElemType::VENDOR_SPECIFIC_PAYLOAD);
        let (_, _, tlvs) = vsp::split_value(&e[1].1).unwrap();
        let para = wsrv_para(&w);
        assert_eq!(vsp::find(&tlvs, priv_id::WSRV_PARA), para.as_deref());
        assert_eq!(e[2].0, MsgElemType::ADD_MAC_ACL_ENTRY);
        assert_eq!(e[2].1, WLAN_CFG_MAC_ACL.to_vec());
    }

    #[test]
    fn radio_config_request_matches_ac100_wire() {
        for (radio, percent, power_dbm, mode, width) in [
            (1u8, 76u32, 0x0du8, 0x06u8, 2u8),
            (2, 100, 0x0f, 0x09, 2),
        ] {
            let msg = radio_config_request(2, radio, 0, percent, 0, 0);
            assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
            let e = elems(&msg);
            assert_eq!(
                e.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
                vec![
                    MsgElemType::RADIO_ADMIN_STATE,
                    RADIO_CFG_CHAN,
                    RADIO_CFG_TX,
                    MsgElemType::RADIO_TX_POWER,
                    MsgElemType::WTP_RADIO_CONFIGURATION,
                    MsgElemType::VENDOR_SPECIFIC_PAYLOAD,
                ]
            );
            // RADIO_ADMIN_STATE: radio id then admin state 1 (enabled).
            assert_eq!(e[0].1, vec![radio, 1]);
            assert_eq!(e[1].1.len(), 19);
            assert_eq!(e[2].1.len(), 16);
            // Tx Power: radio id, reserved, dBm.
            assert_eq!(e[3].1, vec![radio, 0, 0, power_dbm]);
            assert_eq!(e[4].1.len(), 16);
            // Private 8 payload inside the VSP, reserved word 0x0008.
            let (_, rsv, tlvs) = vsp::split_value(&e[5].1).unwrap();
            assert_eq!(rsv, 0x0008);
            let v = vsp::find(&tlvs, 8).unwrap();
            assert_eq!(v.len(), 20);
            assert_eq!(v[0], radio);
            assert_eq!(v[1], mode);
            assert_eq!(v[2], width);
        }
    }

    #[test]
    fn radio_admin_state_request_is_bare_state() {
        let msg = radio_admin_state_request(1, 1, 2);
        assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        let e = elems(&msg);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].0, MsgElemType::RADIO_ADMIN_STATE);
        assert_eq!(e[0].1, vec![1, 2]);
    }

    fn hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(char::is_ascii_hexdigit).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn radio_config_request_wire_matches_ac100_seq2() {
        let wire =
            crate::vendor::framing::CtrlFrame::Rfc.frame(&radio_config_request(2, 1, 0, 76, 0, 0));
        // Byte-identical to AC100's Configuration Update Request seq 2: a
        // 16-byte RFC control header then these 111 element bytes.
        assert_eq!(wire.len(), 127);
        let want = hex(
            "001f0002 0101 \
             04040013 01000002000000000100000800320064001400 \
             04060010 0100092a0000092a0000000000000000 \
             04110004 0100000d \
             04160010 010108010000000000000064434e2000 \
             0025001e 1234567800080008001401060201006400010100000000000a0000000000",
        );
        assert_eq!(&wire[16..], &want[..]);
    }

    #[test]
    fn radio_power_mode_and_width_selectors() {
        // 100% is the band ceiling from the AP product database: 17/15 dBm.
        assert_eq!(tx_power_dbm(1, 100), 17);
        assert_eq!(tx_power_dbm(2, 100), 15);
        assert_eq!(tx_power_dbm(1, 76), 13);
        assert_eq!(tx_power_dbm(2, 0), 0);
        // AUTO keeps the AC100 band defaults (6 / 9); normalized modes map to
        // AC100's own selector codes.
        assert_eq!(mode_field(1, mode::AUTO), 6);
        assert_eq!(mode_field(2, mode::AUTO), 9);
        assert_eq!(mode_field(1, mode::B), 1);
        assert_eq!(mode_field(1, mode::G), 2);
        assert_eq!(mode_field(1, mode::BG), 5);
        assert_eq!(mode_field(1, mode::N), 3);
        assert_eq!(mode_field(2, mode::N), 4);
        assert_eq!(mode_field(1, mode::BGN), 6);
        assert_eq!(mode_field(2, mode::A), 0);
        assert_eq!(mode_field(2, mode::AN), 7);
        assert_eq!(mode_field(2, mode::AC), 8);
        assert_eq!(mode_field(2, mode::ANAC), 9);
        assert_eq!(mode_field(1, mode::BGNAX), 10);
        assert_eq!(mode_field(2, mode::ANACAX), 11);
        assert_eq!(mode_field(1, mode::BGNAXBE), 12);
        assert_eq!(mode_field(2, mode::ANACAXBE), 13);
        // A mode of the other band never reaches the wire; it uses the default.
        assert_eq!(mode_field(1, mode::AC), 6);
        assert_eq!(mode_field(2, mode::B), 9);
        // 20/40/80 MHz -> 0/1/2; auto and 160 fall back to 2.
        assert_eq!(channel_width_field(20), 0);
        assert_eq!(channel_width_field(40), 1);
        assert_eq!(channel_width_field(80), 2);
        assert_eq!(channel_width_field(0), 2);
        assert_eq!(channel_width_field(160), 2);
    }

    #[test]
    fn channel_field_defaults_to_acs_and_pins_only_manual() {
        // 0 keeps ACS on both bands; a non-zero channel number lands in byte 2
        // of the 0x0404 record.
        assert_eq!(channel_field(0), CHANNEL_ACS);
        assert_eq!(channel_field(11), 11);
        let e = elems(&radio_config_request(
            2,
            1,
            channel_field(11),
            100,
            0,
            0,
        ));
        assert_eq!(e[1].1[2], 11);
    }

    #[test]
    fn wlan_config_update_request_without_key_omits_wsrv() {
        let w = config::WlanConfig {
            ssid: b"guest".to_vec(),
            security: config::SecurityPolicy::default(),
            ..config::WlanConfig::default()
        };
        let msg = wlan_config_update_request(5, &w);
        let e = elems(&msg);
        // No private 9 without a key, but the Add WLAN and trailing private 7
        // elements are still present.
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].0, MsgElemType::ADD_WLAN);
        assert_eq!(e[1].0, MsgElemType::ADD_MAC_ACL_ENTRY);
    }

    #[test]
    fn wlan_config_del_request_is_del_wlan_only() {
        let msg = wlan_config_del_request(31, 2, 5);
        assert_eq!(msg.hdr.msg_type, MsgType::WLAN_CONFIG_UPDATE_REQ);
        let e = elems(&msg);
        assert_eq!(e.len(), 1);
        // RFC 5416 6.4 value: radio id then WLAN id. The Delete WLAN element is
        // what routes the message to the WTP delete branch.
        assert_eq!(e[0].0, MsgElemType::DEL_WLAN);
        assert_eq!(e[0].1, vec![2, 5]);
    }

    #[test]
    fn config_status_response_omits_empty_ap_user() {
        let inp = ConfigStatusResp {
            seq: 1,
            timers: (20, 20),
            ac_ip: Ipv4Addr::new(192, 168, 5, 253),
            ap_user: &[],
            band_steer: false,
            dms: false,
        };
        let msg = config_status_response(&inp);
        let tags: Vec<u16> = msg.elems.iter().map(|e| e.tag).collect();
        assert_eq!(
            tags,
            vec![
                MsgElemType::CAPWAP_TIMERS,
                MsgElemType::DECRYPT_ERR_REPORT_PERIOD,
                MsgElemType::IDLE_TIMEOUT,
                MsgElemType::WTP_FALLBACK,
                MsgElemType::AC_IPV4_LIST,
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 38
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 5
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 60
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 58
            ]
        );
    }

    #[test]
    fn dms_config_status_response_keeps_only_private_5() {
        // The dms generation reads 38/58/60/61 with AC100-unrelated meanings,
        // so only the shared private 5 record rides after the base elements.
        let inp = ConfigStatusResp {
            seq: 2,
            timers: (20, 20),
            ac_ip: Ipv4Addr::new(192, 168, 5, 253),
            ap_user: &[0x22; 128],
            band_steer: true,
            dms: true,
        };
        let msg = config_status_response(&inp);
        let tags: Vec<u16> = msg.elems.iter().map(|e| e.tag).collect();
        assert_eq!(
            tags,
            vec![
                MsgElemType::CAPWAP_TIMERS,
                MsgElemType::DECRYPT_ERR_REPORT_PERIOD,
                MsgElemType::IDLE_TIMEOUT,
                MsgElemType::WTP_FALLBACK,
                MsgElemType::AC_IPV4_LIST,
                MsgElemType::VENDOR_SPECIFIC_PAYLOAD, // private 5
            ]
        );
        let (vendor_id, rsv, tlvs) = vsp::split_value(&msg.elems[5].data).unwrap();
        assert_eq!(vendor_id, VENDOR_ID);
        assert_eq!(rsv, 0);
        assert_eq!(tlvs, vec![(5u16, AP_BASE_PARA_VALUE.to_vec())]);
    }

    #[test]
    fn station_report_parses_radio_count_and_macs() {
        // Live wire value with one station on radio 2: `02 00000001` then the
        // 6-byte MAC and its RSSI byte.
        let v = hex("0200000001 ee2281ceabaf cd");
        let rep = parse_station_report(&v).unwrap();
        assert_eq!(rep.radio_id, 2);
        assert_eq!(
            rep.stations,
            vec![StationRecord {
                mac: [0xee, 0x22, 0x81, 0xce, 0xab, 0xaf],
                rssi: -51,
            }]
        );
        // The no-station form is the bare 5-byte value.
        let empty = parse_station_report(&hex("0100000000")).unwrap();
        assert_eq!(empty.radio_id, 1);
        assert!(empty.stations.is_empty());
        // A count larger than the value carries is rejected, not half-read.
        assert_eq!(parse_station_report(&hex("0200000002ee2281ceabafcd")), None);
        assert_eq!(parse_station_report(&[]), None);
        assert_eq!(parse_station_report(&hex("01")), None);
    }

    #[test]
    fn wlan_list_parses_radio_ids_and_ssids() {
        // Live wire value from the WTP's Configuration Status Request: a two-word
        // header then two records of `[u8 radio_id][32B NUL-padded SSID]` holding
        // "miniac", one per radio.
        let mut v = hex("0000000100000002");
        for id in [1u8, 2] {
            v.push(id);
            let mut name = [0u8; 32];
            name[..6].copy_from_slice(b"miniac");
            v.extend_from_slice(&name);
        }
        assert_eq!(
            parse_wlan_list(&v).unwrap(),
            vec![
                SavedWlan {
                    radio_id: 1,
                    ssid: "miniac".into()
                },
                SavedWlan {
                    radio_id: 2,
                    ssid: "miniac".into()
                },
            ]
        );
        // A zero count is a valid empty list: a blank WTP holds no WLAN.
        assert_eq!(parse_wlan_list(&hex("0000000100000000")).unwrap(), vec![]);
        // A count larger than the records carried is rejected, not half-read.
        assert_eq!(parse_wlan_list(&hex("0000000100000002016d696e696163")), None);
        assert_eq!(parse_wlan_list(&hex("00000001")), None);
    }

    #[test]
    fn smart_roam_payload_shape() {
        let payload = smart_roam_payload(&SmartRoam::default());
        assert_eq!(payload.len(), 36);
        assert_eq!(&payload[0..3], &[1, 1, 1]); // 11k / 11v / 11r
        assert_eq!(payload[4], 0xb5); // 2.4G rssi -75
        assert_eq!(payload[6], 0xb0); // 2.4G rssi kick threshold -80
        assert_eq!(payload[11], 0xb5); // 5G rssi -75
        assert_eq!(payload[13], 0xb0); // 5G rssi kick threshold -80
        assert_eq!(&payload[17..21], &[5, 5, 3, 0]);
        assert_eq!(&payload[21..36], &[0u8; 15]);
    }

    #[test]
    fn smart_roam_from_policy_maps_rate_thresholds() {
        let policy = crate::roaming::RoamingPolicy {
            rate_steer: true,
            rate: 30,
            kick_rate: 12,
            ..crate::roaming::RoamingPolicy::default()
        };
        let cfg = SmartRoam::from_policy(&policy);
        for band in [cfg.band_2g, cfg.band_5g] {
            assert_eq!(band.sr_rate, 30);
            assert!(band.rate_kick_en);
            assert_eq!(band.rate_kick_th, 12);
        }
        let payload = smart_roam_payload(&cfg);
        assert_eq!(&payload[7..10], &[30, 1, 12]);
        assert_eq!(&payload[14..17], &[30, 1, 12]);
    }

    #[test]
    fn smart_roam_element_87_request_carries_payload() {
        let cfg = SmartRoam::default();
        let msg = smart_roam_element_87_request(4, &cfg);
        assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        let e = elems(&msg);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].0, 87);
        assert_eq!(e[0].1.len(), 36);
        assert_eq!(e[0].1, smart_roam_payload(&cfg).to_vec());
    }

    #[test]
    fn smart_roam_vendor_payload_request_matches_7ap3602hi() {
        let cfg = SmartRoam::default();
        let msg = smart_roam_vendor_payload_request(5, &cfg);
        assert_eq!(msg.hdr.msg_type, MsgType::CONFIG_UPDATE_REQ);
        let e = elems(&msg);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].0, 0x0025);
        assert_eq!(e[0].1.len(), 46);
        assert_eq!(&e[0].1[0..4], &VENDOR_ID.to_be_bytes());
        assert_eq!(&e[0].1[4..6], &[0, 0]);
        assert_eq!(&e[0].1[6..8], &0x0057u16.to_be_bytes());
        assert_eq!(&e[0].1[8..10], &0x0024u16.to_be_bytes());
        assert_eq!(&e[0].1[10..], &smart_roam_payload(&cfg)[..]);
    }

    #[test]
    fn join_response_capabilities_enable_smart_roam() {
        let msg = join_response(6, Ipv4Addr::new(192, 168, 1, 1), b"ac", true);
        let elem = msg
            .elems
            .iter()
            .find(|e| e.tag == MsgElemType::CAPWAP_LOCAL_IPV6_ADDR)
            .expect("element 50 present");
        assert_eq!(&elem.data[..4], &[0x02, 0x20, 0x1f, 0x4b]);
        let caps = u32::from_be_bytes([elem.data[0], elem.data[1], elem.data[2], elem.data[3]]);
        assert_ne!(caps & 0x0200_0000, 0);
    }
}
