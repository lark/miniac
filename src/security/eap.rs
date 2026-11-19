//! Built-in EAP authenticators: EAP-TLS, EAP-TTLS/MS-CHAPv2 and
//! PEAPv0/MS-CHAPv2.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! The AC acts as the RADIUS server for its WTPs. Each SSID selects one of two
//! providers: the built-in methods below, or a proxy to an upstream RADIUS
//! server (see `server.rs`). The conversation is driven packet by packet: the
//! server feeds every EAP-Response in and gets the next EAP-Request, an accept
//! with the MSK, or a reject.
//!
//! Method references: EAP packet format RFC 3748 §4; EAP-TLS RFC 5216 §2;
//! EAP-TTLS RFC 5281 §2/§7/§10; PEAPv0 draft-kamath-pppext-peapv0-00;
//! MS-CHAPv2 RFC 2759 §8.

use std::collections::VecDeque;
use std::io::{Cursor, Read, Write};
use std::sync::Arc;

use anyhow::{bail, Result};
use rand::Rng;

use crate::security::certs::{sha256_hex, CertStore};
use crate::security::creds::{Dot1xStore, EapKind, EapUser};
use crate::security::mschap;
use crate::security::tls::EapTls;
use crate::security::{EapCode, EapMethod, EapPkt};

/// Largest EAP payload put in one EAP packet. RADIUS can carry 253-byte
/// EAP-Message attributes, but the WTP's EAP MTU (~1400) is the tighter bound.
const EAP_FRAGMENT: usize = 1000;

/// PEAPv0 Result TLV indicating success (type 3, length 4, value 1).
const PEAP_RESULT_SUCCESS: [u8; 4] = [0x03, 0x04, 0x00, 0x01];

/// EAP-TLS flags octet version bits (RFC 5216 §2.1; L=0x80, M=0x40).
const TLS_FLAGS_VERSION: u8 = 0x01;

/// Result of one step of an authenticator.
#[derive(Debug, Clone)]
pub enum Step {
    /// Continue the conversation: the EAP packet to send to the station.
    Challenge(Vec<u8>),
    /// Authentication succeeded. `eap` is the EAP-Success to relay; `msk` is
    /// 64 octets (PMK first), when the method produced one.
    Accept { eap: Vec<u8>, msk: Option<Vec<u8>> },
    /// Authentication failed; `eap` is the EAP-Failure to relay.
    Reject { eap: Vec<u8> },
}

/// One in-flight built-in conversation.
pub enum Session {
    Tls(TlsAuth),
    Ttls(TtlsAuth),
    Peap(PeapAuth),
}

impl Session {
    pub fn new(
        kind: EapKind,
        tls: Arc<EapTls>,
        store: Arc<Dot1xStore>,
        certs: Arc<CertStore>,
    ) -> Result<Self> {
        Ok(match kind {
            EapKind::Tls => Session::Tls(TlsAuth::new(tls, store, certs)?),
            EapKind::Ttls => Session::Ttls(TtlsAuth::new(tls, store)?),
            EapKind::Peap => Session::Peap(PeapAuth::new(tls, store)?),
        })
    }

    pub fn step(&mut self, eap: &EapPkt) -> Result<Step> {
        match self {
            Session::Tls(s) => s.step(eap),
            Session::Ttls(s) => s.step(eap),
            Session::Peap(s) => s.step(eap),
        }
    }
}

// ---------------------------------------------------------------------------
// TLS-over-EAP transport shared by both methods
// ---------------------------------------------------------------------------

struct TlsStream {
    conn: rustls::ServerConnection,
    inbound: Vec<u8>,
    outbound: Vec<u8>,
    msk: Option<Vec<u8>>,
}

impl TlsStream {
    fn new(config: Arc<rustls::ServerConfig>) -> Result<Self> {
        Ok(TlsStream {
            conn: rustls::ServerConnection::new(config)?,
            inbound: Vec::new(),
            outbound: Vec::new(),
            msk: None,
        })
    }

    fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    /// Append a complete EAP-TLS/PEAP payload (flags byte already removed).
    /// `length_included` means a 4-byte TLS message length precedes the data
    /// (RFC 5216 §2.1.5).
    fn feed(&mut self, data: &[u8], length_included: bool) -> Result<()> {
        let data = if length_included {
            if data.len() < 4 {
                bail!("EAP-TLS fragment carries no length");
            }
            &data[4..]
        } else {
            data
        };
        self.inbound.extend_from_slice(data);
        Ok(())
    }

    /// Process buffered TLS data; returns decrypted application data.
    fn process(&mut self) -> Result<Vec<u8>> {
        if !self.inbound.is_empty() {
            let buf = std::mem::take(&mut self.inbound);
            let mut cursor = Cursor::new(buf.as_slice());
            while (cursor.position() as usize) < buf.len() {
                let n = self.conn.read_tls(&mut cursor)?;
                if n == 0 {
                    break;
                }
                self.conn.process_new_packets()?;
            }
        }
        let mut app = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match self.conn.reader().read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => app.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        self.drain_out()?;
        Ok(app)
    }

    fn write_app(&mut self, data: &[u8]) -> Result<()> {
        self.conn.writer().write_all(data)?;
        self.drain_out()?;
        Ok(())
    }

    fn drain_out(&mut self) -> Result<()> {
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut self.outbound)? == 0 {
                break;
            }
        }
        Ok(())
    }

    fn take_out(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outbound)
    }

    /// SHA-256 of the peer's leaf certificate, if one was presented.
    fn peer_cert_sha256(&self) -> Option<String> {
        self.conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|der| sha256_hex(der.as_ref()))
    }

    /// Export the 802.1X MSK (64 octets) once the handshake is complete.
    /// `label12` is the TLS 1.2 PRF label, `label13` the TLS 1.3 exporter
    /// label defined for that EAP method.
    fn msk_with(&mut self, label12: &[u8], label13: &[u8]) -> Result<Vec<u8>> {
        if let Some(m) = &self.msk {
            return Ok(m.clone());
        }
        let tls13 = self.conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        let label: &[u8] = if tls13 { label13 } else { label12 };
        // 128 octets: the first 64 are the MSK, the rest the EMSK.
        let mut material = vec![0u8; 128];
        self.conn
            .export_keying_material(&mut material[..], label, None)?;
        let msk = material[..64].to_vec();
        self.msk = Some(msk.clone());
        Ok(msk)
    }

    /// EAP-TLS / PEAP key derivation (RFC 5216 §2.3 / RFC 9190 §2.3).
    fn msk(&mut self) -> Result<Vec<u8>> {
        self.msk_with(b"client EAP encryption", b"EXPORTER_EAP_TLS_Key_Material")
    }
}

struct Fragment {
    more: bool,
    length_included: bool,
    data: Vec<u8>,
}

/// Split one TLS byte stream into EAP-TLS/PEAP payloads, including the flags
/// octet (RFC 5216 §2.1.5). `version` is 0x01 for EAP-TLS and 0x00 for PEAPv0.
fn fragments(out: &[u8], version: u8) -> Vec<Vec<u8>> {
    if out.is_empty() {
        return vec![vec![version]];
    }
    if out.len() <= EAP_FRAGMENT {
        let mut v = Vec::with_capacity(1 + out.len());
        v.push(version);
        v.extend_from_slice(out);
        return vec![v];
    }
    let chunks: Vec<&[u8]> = out.chunks(EAP_FRAGMENT).collect();
    let mut result = Vec::with_capacity(chunks.len());
    for (i, chunk) in chunks.iter().enumerate() {
        let last = i + 1 == chunks.len();
        let mut v = Vec::with_capacity(5 + chunk.len());
        let mut flags = version;
        if !last {
            flags |= 0x40; // more fragments
        }
        if i == 0 {
            flags |= 0x80; // length included
        }
        v.push(flags);
        if i == 0 {
            v.extend_from_slice(&(out.len() as u32).to_be_bytes());
        }
        v.extend_from_slice(chunk);
        result.push(v);
    }
    result
}

fn parse_flags(data: &[u8]) -> Fragment {
    let Some(&flags) = data.first() else {
        return Fragment {
            more: false,
            length_included: false,
            data: Vec::new(),
        };
    };
    Fragment {
        more: flags & 0x40 != 0,
        length_included: flags & 0x80 != 0,
        data: data[1..].to_vec(),
    }
}

/// EAP Identity from a Response/Identity, falling back to a caller default.
fn identity_of(eap: &EapPkt, fallback: &str) -> String {
    let name = String::from_utf8_lossy(&eap.data).trim().to_string();
    if name.is_empty() {
        fallback.to_string()
    } else {
        name
    }
}

/// A TLS flight larger than one EAP packet is delivered in fragments: the first
/// goes out immediately, the rest are released as the peer acknowledges each.
fn split_flight(out: &[u8], version: u8, pending: &mut VecDeque<Vec<u8>>) -> Vec<u8> {
    let mut frags = fragments(out, version);
    let first = frags.remove(0);
    pending.extend(frags);
    first
}

// ---------------------------------------------------------------------------
// EAP-TLS (RFC 5216 §2)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum TlsStage {
    Identity,
    Handshake,
}

pub struct TlsAuth {
    tls: TlsStream,
    store: Arc<Dot1xStore>,
    certs: Arc<CertStore>,
    stage: TlsStage,
    next_id: u8,
    identity: String,
    pending: VecDeque<Vec<u8>>,
}

impl TlsAuth {
    fn new(tls: Arc<EapTls>, store: Arc<Dot1xStore>, certs: Arc<CertStore>) -> Result<Self> {
        Ok(TlsAuth {
            tls: TlsStream::new(tls.tls_config()?)?,
            store,
            certs,
            stage: TlsStage::Identity,
            next_id: 0,
            identity: String::new(),
            pending: VecDeque::new(),
        })
    }

    fn next_id(&mut self) -> u8 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    fn step(&mut self, eap: &EapPkt) -> Result<Step> {
        if eap.code != EapCode::Response {
            return Ok(reject(eap.id));
        }
        // Release a queued fragment before interpreting the packet: while
        // fragments are outstanding the peer is only acknowledging them.
        if let Some(payload) = self.pending.pop_front() {
            let id = self.next_id();
            return Ok(Step::Challenge(
                EapPkt::request(id, EapMethod::Tls, payload).encode(),
            ));
        }
        match (eap.method, self.stage) {
            (Some(EapMethod::Identity), TlsStage::Identity) => {
                self.identity = identity_of(eap, "");
                let user = self.store.user(realm_user(&self.identity))?;
                if !tls_allowed(user.as_ref()) {
                    return Ok(reject(eap.id));
                }
                self.stage = TlsStage::Handshake;
                let id = self.next_id();
                Ok(Step::Challenge(
                    EapPkt::request(id, EapMethod::Tls, Vec::new()).encode(),
                ))
            }
            (Some(EapMethod::Tls), TlsStage::Handshake) => {
                let frag = parse_flags(&eap.data);
                self.tls.feed(&frag.data, frag.length_included)?;
                if frag.more {
                    let id = self.next_id();
                    return Ok(Step::Challenge(
                        EapPkt::request(id, EapMethod::Tls, vec![TLS_FLAGS_VERSION]).encode(),
                    ));
                }
                self.tls.process()?;
                let out = self.tls.take_out();
                if self.tls.is_handshaking() || !out.is_empty() {
                    return Ok(self.flight(out));
                }
                // Accept only certificates issued here, unrevoked and owned by
                // the EAP identity: the certificate is the credential, so it
                // must not be usable to claim another user's name.
                let Some(fingerprint) = self.tls.peer_cert_sha256() else {
                    return Ok(reject(eap.id));
                };
                let Some(cert_user) = self.certs.cert_identity(&fingerprint)? else {
                    return Ok(reject(eap.id));
                };
                if !same_identity(&cert_user, &self.identity) {
                    return Ok(reject(eap.id));
                }
                let msk = self.tls.msk()?;
                Ok(Step::Accept {
                    eap: EapPkt::success(eap.id).encode(),
                    msk: Some(msk),
                })
            }
            (Some(EapMethod::Nak), _) => Ok(reject(eap.id)),
            _ => Ok(reject(eap.id)),
        }
    }

    fn flight(&mut self, out: Vec<u8>) -> Step {
        let first = split_flight(&out, TLS_FLAGS_VERSION, &mut self.pending);
        let id = self.next_id();
        Step::Challenge(EapPkt::request(id, EapMethod::Tls, first).encode())
    }
}

// ---------------------------------------------------------------------------
// PEAPv0 (draft-kamath-pppext-peapv0-00) / MS-CHAPv2 (RFC 2759 §8)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum PeapStage {
    Start,
    Handshake,
    InnerIdentity,
    InnerChallenge,
    /// MS-CHAPv2 Success sent; waiting for the peer's acknowledgement.
    InnerAck,
    /// Inner EAP-Success + Result TLV sent; waiting for the empty PEAP reply.
    InnerSuccess,
}

pub struct PeapAuth {
    tls: TlsStream,
    store: Arc<Dot1xStore>,
    stage: PeapStage,
    next_id: u8,
    inner_id: u8,
    outer_identity: String,
    challenge: [u8; 16],
    user: Option<EapUser>,
    pending: VecDeque<Vec<u8>>,
}

impl PeapAuth {
    fn new(tls: Arc<EapTls>, store: Arc<Dot1xStore>) -> Result<Self> {
        Ok(PeapAuth {
            tls: TlsStream::new(tls.peap_config()?)?,
            store,
            stage: PeapStage::Start,
            next_id: 0,
            inner_id: 0,
            outer_identity: String::new(),
            challenge: [0u8; 16],
            user: None,
            pending: VecDeque::new(),
        })
    }

    fn next_id(&mut self) -> u8 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    fn next_inner_id(&mut self) -> u8 {
        self.inner_id = self.inner_id.wrapping_add(1);
        self.inner_id
    }

    fn step(&mut self, eap: &EapPkt) -> Result<Step> {
        if eap.code != EapCode::Response {
            return Ok(reject(eap.id));
        }
        if let Some(payload) = self.pending.pop_front() {
            let id = self.next_id();
            return Ok(Step::Challenge(
                EapPkt::request(id, EapMethod::Peap, payload).encode(),
            ));
        }
        match (eap.method, self.stage) {
            (Some(EapMethod::Identity), PeapStage::Start) => {
                self.outer_identity = identity_of(eap, "");
                self.stage = PeapStage::Handshake;
                let id = self.next_id();
                // PEAPv0 start: version 0, no TLS data.
                Ok(Step::Challenge(
                    EapPkt::request(id, EapMethod::Peap, vec![0x00]).encode(),
                ))
            }
            (Some(EapMethod::Peap), _) => self.peap_packet(eap),
            _ => Ok(reject(eap.id)),
        }
    }

    fn peap_packet(&mut self, eap: &EapPkt) -> Result<Step> {
        let frag = parse_flags(&eap.data);
        self.tls.feed(&frag.data, frag.length_included)?;
        if frag.more {
            let id = self.next_id();
            return Ok(Step::Challenge(
                EapPkt::request(id, EapMethod::Peap, vec![0x00]).encode(),
            ));
        }
        let app = self.tls.process()?;

        if self.stage == PeapStage::Handshake {
            let out = self.tls.take_out();
            if !self.tls.is_handshaking() && out.is_empty() {
                self.stage = PeapStage::InnerIdentity;
                let id = self.next_inner_id();
                let inner = EapPkt::request(id, EapMethod::Identity, Vec::new()).encode();
                return self.send_inner(&inner);
            }
            return Ok(self.flight(out));
        }

        if self.stage == PeapStage::InnerSuccess {
            let msk = self.tls.msk()?;
            return Ok(Step::Accept {
                eap: EapPkt::success(eap.id).encode(),
                msk: Some(msk),
            });
        }

        let Some(inner) = EapPkt::decode(&app).ok() else {
            return Ok(reject(eap.id));
        };
        match self.stage {
            PeapStage::InnerIdentity => {
                let name = identity_of(&inner, &self.outer_identity);
                let user = self.store.user(&name)?;
                let Some(user) = user.filter(|u| u.enabled && u.nt_hash.is_some()) else {
                    return Ok(reject(eap.id));
                };
                self.user = Some(user);
                rand::rng().fill_bytes(&mut self.challenge);
                let id = self.next_inner_id();
                let mut value = Vec::with_capacity(16 + 6);
                value.push(1); // opcode: Challenge
                value.push(0); // MS-CHAPv2 id
                value.extend_from_slice(&16u16.to_be_bytes());
                value.extend_from_slice(&self.challenge);
                value.extend_from_slice(b"miniac");
                let req = EapPkt::request(id, EapMethod::Mschapv2, value).encode();
                self.stage = PeapStage::InnerChallenge;
                self.send_inner(&req)
            }
            PeapStage::InnerChallenge => {
                let hash = self.user.as_ref().and_then(|u| u.nt_hash);
                let Some(hash) = hash else {
                    return Ok(reject(eap.id));
                };
                let Some((chap_id, peer, nt_response, name)) = parse_mschap_response(&inner.data)
                else {
                    return Ok(reject(eap.id));
                };
                // The MS-CHAPv2 response name must match the inner identity
                // that selected this account.
                let Some(user) = self.user.as_ref() else {
                    return Ok(reject(eap.id));
                };
                if !name.eq_ignore_ascii_case(&user.username) {
                    return Ok(reject(eap.id));
                }
                let expected = mschap::nt_response_from_hash(&hash, &name, &self.challenge, &peer);
                if !constant_time_eq(&expected, &nt_response) {
                    return Ok(reject(eap.id));
                }
                let auth_resp = mschap::authenticator_response_from_hash(&hash, &nt_response);
                let id = self.next_inner_id();
                let text = format!(
                    "S={}",
                    auth_resp
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<String>()
                );
                // RFC 2759 §8.7: the Success packet must carry the same
                // MS-CHAPv2-ID as the Response it answers.
                let mut value = vec![3u8, chap_id];
                value.extend_from_slice(&(text.len() as u16).to_be_bytes());
                value.extend_from_slice(text.as_bytes());
                let req = EapPkt::request(id, EapMethod::Mschapv2, value).encode();
                self.stage = PeapStage::InnerAck;
                self.send_inner(&req)
            }
            PeapStage::InnerAck => {
                let id = self.next_inner_id();
                let mut payload = EapPkt::success(id).encode();
                payload.extend_from_slice(&PEAP_RESULT_SUCCESS);
                self.stage = PeapStage::InnerSuccess;
                self.send_inner(&payload)
            }
            PeapStage::Start | PeapStage::Handshake | PeapStage::InnerSuccess => Ok(reject(eap.id)),
        }
    }

    fn send_inner(&mut self, inner: &[u8]) -> Result<Step> {
        self.tls.write_app(inner)?;
        let out = self.tls.take_out();
        Ok(self.flight(out))
    }

    fn flight(&mut self, out: Vec<u8>) -> Step {
        let first = split_flight(&out, 0x00, &mut self.pending);
        let id = self.next_id();
        Step::Challenge(EapPkt::request(id, EapMethod::Peap, first).encode())
    }
}

// ---------------------------------------------------------------------------
// EAP-TTLS (RFC 5281 §2 packet format, §7 phase 2, §10 AVPs), phase 2 = MS-CHAPv2
// ---------------------------------------------------------------------------

const AVP_USER_NAME: u32 = 1;
const AVP_MS_CHAP_CHALLENGE: u32 = 11;
const AVP_MS_CHAP2_RESPONSE: u32 = 25;
const AVP_MS_CHAP2_SUCCESS: u32 = 26;

/// Encode one TTLS AVP (RFC 5281 §10.1): code, flags (M), 3-byte length, value.
fn encode_avp(code: u32, value: &[u8]) -> Vec<u8> {
    let len = 8 + value.len();
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(&code.to_be_bytes());
    v.push(0x40); // M (mandatory)
    v.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    v.extend_from_slice(value);
    v
}

fn parse_avps(buf: &[u8]) -> Result<Vec<(u32, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 8 <= buf.len() {
        let code = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        let flags = buf[pos + 4];
        let len = u32::from_be_bytes([0, buf[pos + 5], buf[pos + 6], buf[pos + 7]]) as usize;
        if len < 8 || pos + len > buf.len() {
            bail!("malformed TTLS AVP (code {code}, len {len})");
        }
        let mut start = pos + 8;
        if flags & 0x80 != 0 {
            start += 4; // Vendor-Id present
        }
        if start > pos + len {
            bail!("TTLS AVP {code} truncated");
        }
        out.push((code, buf[start..pos + len].to_vec()));
        pos += len;
    }
    Ok(out)
}

fn avp_value(avps: &[(u32, Vec<u8>)], code: u32) -> Option<&[u8]> {
    avps.iter()
        .find(|(c, _)| *c == code)
        .map(|(_, v)| v.as_slice())
}

/// Parse the MS-CHAP2-Response AVP value: Ident(1), Flags(1),
/// PeerChallenge(16), Reserved(8), NTResponse(24).
fn parse_ttls_mschap2_response(value: &[u8]) -> Option<(u8, [u8; 16], [u8; 24])> {
    if value.len() < 50 {
        return None;
    }
    let ident = value[0];
    let mut peer = [0u8; 16];
    peer.copy_from_slice(&value[2..18]);
    let mut nt = [0u8; 24];
    nt.copy_from_slice(&value[26..50]);
    Some((ident, peer, nt))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TtlsStage {
    Start,
    Handshake,
    UserName,
    Challenge,
    /// MS-CHAP2-Success sent; the peer answers with an empty AVP list.
    SuccessAck,
}

pub struct TtlsAuth {
    tls: TlsStream,
    store: Arc<Dot1xStore>,
    stage: TtlsStage,
    next_id: u8,
    outer_identity: String,
    identity: String,
    challenge: [u8; 16],
    user: Option<EapUser>,
    pending: VecDeque<Vec<u8>>,
}

impl TtlsAuth {
    fn new(tls: Arc<EapTls>, store: Arc<Dot1xStore>) -> Result<Self> {
        Ok(TtlsAuth {
            // TTLS uses the same server-only TLS profile as PEAP.
            tls: TlsStream::new(tls.peap_config()?)?,
            store,
            stage: TtlsStage::Start,
            next_id: 0,
            outer_identity: String::new(),
            identity: String::new(),
            challenge: [0u8; 16],
            user: None,
            pending: VecDeque::new(),
        })
    }

    fn next_id(&mut self) -> u8 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }

    fn step(&mut self, eap: &EapPkt) -> Result<Step> {
        if eap.code != EapCode::Response {
            return Ok(reject(eap.id));
        }
        if let Some(payload) = self.pending.pop_front() {
            let id = self.next_id();
            return Ok(Step::Challenge(
                EapPkt::request(id, EapMethod::Ttls, payload).encode(),
            ));
        }
        match (eap.method, self.stage) {
            (Some(EapMethod::Identity), TtlsStage::Start) => {
                self.outer_identity = identity_of(eap, "");
                self.stage = TtlsStage::Handshake;
                let id = self.next_id();
                // Version 0, no TLS data: the TTLS start message (RFC 5281 §2.1).
                Ok(Step::Challenge(
                    EapPkt::request(id, EapMethod::Ttls, vec![0x00]).encode(),
                ))
            }
            (Some(EapMethod::Ttls), _) => self.ttls_packet(eap),
            _ => Ok(reject(eap.id)),
        }
    }

    fn ttls_packet(&mut self, eap: &EapPkt) -> Result<Step> {
        let frag = parse_flags(&eap.data);
        self.tls.feed(&frag.data, frag.length_included)?;
        if frag.more {
            let id = self.next_id();
            return Ok(Step::Challenge(
                EapPkt::request(id, EapMethod::Ttls, vec![0x00]).encode(),
            ));
        }
        let app = self.tls.process()?;

        if self.stage == TtlsStage::Handshake {
            let out = self.tls.take_out();
            if !self.tls.is_handshaking() && out.is_empty() {
                self.stage = TtlsStage::UserName;
                return self.send_phase2(encode_avp(AVP_USER_NAME, &[]));
            }
            return Ok(self.flight(out));
        }

        if self.stage == TtlsStage::SuccessAck {
            let msk = self
                .tls
                .msk_with(b"ttls keying material", b"EXPORTER_EAP_TTLS_Key_Material")?;
            return Ok(Step::Accept {
                eap: EapPkt::success(eap.id).encode(),
                msk: Some(msk),
            });
        }

        let avps = parse_avps(&app)?;
        match self.stage {
            TtlsStage::UserName => {
                let name = avp_value(&avps, AVP_USER_NAME)
                    .map(|v| String::from_utf8_lossy(v).trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| self.outer_identity.clone());
                let user = self.store.user(&name)?;
                let Some(user) = user.filter(|u| u.enabled && u.nt_hash.is_some()) else {
                    return Ok(reject(eap.id));
                };
                self.identity = name;
                self.user = Some(user);
                rand::rng().fill_bytes(&mut self.challenge);
                self.stage = TtlsStage::Challenge;
                self.send_phase2(encode_avp(AVP_MS_CHAP_CHALLENGE, &self.challenge))
            }
            TtlsStage::Challenge => {
                let hash = self.user.as_ref().and_then(|u| u.nt_hash);
                let Some(hash) = hash else {
                    return Ok(reject(eap.id));
                };
                let Some(value) = avp_value(&avps, AVP_MS_CHAP2_RESPONSE) else {
                    return Ok(reject(eap.id));
                };
                let Some((ident, peer, nt_response)) = parse_ttls_mschap2_response(value) else {
                    return Ok(reject(eap.id));
                };
                let expected =
                    mschap::nt_response_from_hash(&hash, &self.identity, &self.challenge, &peer);
                if !constant_time_eq(&expected, &nt_response) {
                    return Ok(reject(eap.id));
                }
                let auth_resp = mschap::authenticator_response_from_hash(&hash, &nt_response);
                let mut success = vec![ident];
                success.extend_from_slice(
                    format!(
                        "S={}",
                        auth_resp
                            .iter()
                            .map(|b| format!("{b:02X}"))
                            .collect::<String>()
                    )
                    .as_bytes(),
                );
                self.stage = TtlsStage::SuccessAck;
                self.send_phase2(encode_avp(AVP_MS_CHAP2_SUCCESS, &success))
            }
            TtlsStage::Start | TtlsStage::Handshake | TtlsStage::SuccessAck => Ok(reject(eap.id)),
        }
    }

    /// Write plaintext AVPs into the tunnel and send the next EAP packet.
    fn send_phase2(&mut self, avps: Vec<u8>) -> Result<Step> {
        self.tls.write_app(&avps)?;
        let out = self.tls.take_out();
        Ok(self.flight(out))
    }

    fn flight(&mut self, out: Vec<u8>) -> Step {
        let first = split_flight(&out, 0x00, &mut self.pending);
        let id = self.next_id();
        Step::Challenge(EapPkt::request(id, EapMethod::Ttls, first).encode())
    }
}

/// Parse an MS-CHAPv2 Response value: MS-CHAPv2-ID, PeerChallenge(16),
/// Reserved(8), NTResponse(24), Flags(1), Name.
fn parse_mschap_response(data: &[u8]) -> Option<(u8, [u8; 16], [u8; 24], String)> {
    if data.len() < 4 || data[0] != 2 {
        return None;
    }
    let chap_id = data[1];
    let value_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let value = data.get(4..4 + value_len)?;
    if value.len() < 16 + 8 + 24 + 1 {
        return None;
    }
    let mut peer = [0u8; 16];
    peer.copy_from_slice(&value[..16]);
    let mut nt = [0u8; 24];
    nt.copy_from_slice(&value[24..48]);
    let name = String::from_utf8_lossy(&value[49..]).trim().to_string();
    Some((chap_id, peer, nt, name))
}

fn tls_allowed(user: Option<&EapUser>) -> bool {
    user.is_some_and(|u| u.enabled && u.allow_tls)
}

/// EAP-TLS identities may carry a realm (`user@corp`); users and certificates
/// are stored by their bare user name.
fn realm_user(identity: &str) -> &str {
    identity.split('@').next().unwrap_or_default().trim()
}

/// Compare an EAP identity with the certificate owner. Both sides are reduced
/// to the bare user name so either form may carry a realm.
fn same_identity(cert_user: &str, identity: &str) -> bool {
    let owner = realm_user(cert_user);
    let claimed = realm_user(identity);
    !owner.is_empty() && !claimed.is_empty() && claimed.eq_ignore_ascii_case(owner)
}

fn reject(id: u8) -> Step {
    Step::Reject {
        eap: EapPkt::failure(id).encode(),
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    use crate::db::Db;
    use crate::security::creds::Dot1xStore;
    use crate::security::tls::EapTls;

    #[test]
    fn fragmentation_marks_first_and_last() {
        let data = vec![0x41u8; EAP_FRAGMENT + 10];
        let frags = fragments(&data, 0x01);
        assert_eq!(frags.len(), 2);
        assert_eq!(frags[0][0] & 0x80, 0x80);
        assert_eq!(frags[0][0] & 0x40, 0x40);
        assert_eq!(frags[1][0] & 0x40, 0);
        assert_eq!(&frags[0][1..5], &(data.len() as u32).to_be_bytes());
    }

    #[test]
    fn certificate_identity_matches_eap_identity() {
        assert!(same_identity("alice", "alice"));
        assert!(same_identity("alice", "Alice"));
        // Supplicants may append a realm to the EAP identity.
        assert!(same_identity("alice", "alice@corp.example"));
        assert!(same_identity("alice@corp.example", "alice"));
        assert!(!same_identity("alice", "bob"));
        assert!(!same_identity("alice", "@corp.example"));
        assert!(!same_identity("alice", ""));
        assert!(!same_identity("", "alice"));
    }

    #[test]
    fn parse_mschap_response_layout() {
        let mut value = Vec::new();
        value.extend_from_slice(&[2u8, 7]);
        value.extend_from_slice(&54u16.to_be_bytes());
        value.extend_from_slice(&[1u8; 16]); // peer challenge
        value.extend_from_slice(&[0u8; 8]); // reserved
        value.extend_from_slice(&[2u8; 24]); // NT response
        value.push(0); // flags
        value.extend_from_slice(b"alice");
        let (chap_id, peer, nt, name) = parse_mschap_response(&value).unwrap();
        assert_eq!(chap_id, 7);
        assert_eq!(peer, [1u8; 16]);
        assert_eq!(nt, [2u8; 24]);
        assert_eq!(name, "alice");
    }

    #[test]
    fn avp_roundtrip_and_vendor_flag() {
        let encoded = encode_avp(AVP_USER_NAME, b"alice");
        assert_eq!(encoded[4], 0x40);
        let avps = parse_avps(&encoded).unwrap();
        assert_eq!(avp_value(&avps, AVP_USER_NAME), Some(&b"alice"[..]));

        // A vendor AVP (V flag) skips its 4-byte Vendor-Id.
        let mut v = Vec::new();
        v.extend_from_slice(&311u32.to_be_bytes());
        v.push(0xc0);
        v.extend_from_slice(&14u32.to_be_bytes()[1..]);
        v.extend_from_slice(&311u32.to_be_bytes());
        v.extend_from_slice(b"hi");
        assert_eq!(parse_avps(&v).unwrap(), vec![(311, b"hi".to_vec())]);
    }

    #[derive(Debug)]
    struct AcceptAnyServerCert;

    impl ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    /// Minimal EAP-TTLS supplicant used to exercise the built-in server.
    struct TestClient {
        conn: rustls::ClientConnection,
    }

    impl TestClient {
        fn new() -> Self {
            let config =
                rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
                    .with_no_client_auth();
            let name = ServerName::try_from("miniac-eap".to_string()).unwrap();
            TestClient {
                conn: rustls::ClientConnection::new(Arc::new(config), name).unwrap(),
            }
        }

        fn drain(&mut self) -> Vec<u8> {
            let mut out = Vec::new();
            while self.conn.wants_write() {
                if self.conn.write_tls(&mut out).unwrap_or(0) == 0 {
                    break;
                }
            }
            out
        }

        fn feed(&mut self, data: &[u8]) -> Vec<u8> {
            let mut cursor = Cursor::new(data);
            while (cursor.position() as usize) < data.len() {
                let n = self.conn.read_tls(&mut cursor).unwrap();
                if n == 0 {
                    break;
                }
                self.conn.process_new_packets().unwrap();
            }
            self.drain()
        }

        fn read_app(&mut self) -> Vec<u8> {
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match self.conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            out
        }

        fn write_app(&mut self, data: &[u8]) -> Vec<u8> {
            self.conn.writer().write_all(data).unwrap();
            self.drain()
        }

        fn respond(&mut self, req: &EapPkt) -> EapPkt {
            let frag = parse_flags(&req.data);
            let mut out = self.feed(&frag.data);
            if !self.conn.is_handshaking() {
                let app = self.read_app();
                if !app.is_empty() {
                    let avps = parse_avps(&app).unwrap();
                    if let Some(challenge) = avp_value(&avps, AVP_MS_CHAP_CHALLENGE) {
                        let mut peer = [0u8; 16];
                        rand::rng().fill_bytes(&mut peer);
                        let challenge: [u8; 16] = challenge.try_into().unwrap();
                        let nt = mschap::nt_response("pass", "alice", &challenge, &peer);
                        let mut value = vec![0u8, 0u8];
                        value.extend_from_slice(&peer);
                        value.extend_from_slice(&[0u8; 8]);
                        value.extend_from_slice(&nt);
                        out = self.write_app(&encode_avp(AVP_MS_CHAP2_RESPONSE, &value));
                    } else if avp_value(&avps, AVP_USER_NAME).is_some() {
                        out = self.write_app(&encode_avp(AVP_USER_NAME, b"alice"));
                    } else if avp_value(&avps, AVP_MS_CHAP2_SUCCESS).is_some() {
                        out = self.write_app(&[]);
                    }
                }
            }
            let mut payload = vec![0x00];
            payload.extend_from_slice(&out);
            EapPkt::response(req.id, EapMethod::Ttls, payload)
        }
    }

    #[test]
    fn ttls_mschapv2_end_to_end() {
        let dir = std::env::temp_dir().join(format!("miniac-eap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let eap_tls = Arc::new(EapTls::load_or_create(&dir).unwrap());
        let db = Arc::new(Db::open_in_memory().unwrap());
        let store = Arc::new(Dot1xStore::new(db));
        store
            .upsert_user("alice", Some("pass"), false, true, "")
            .unwrap();

        let mut auth = TtlsAuth::new(eap_tls, store).unwrap();
        let mut client = TestClient::new();
        let mut eap = EapPkt::response(1, EapMethod::Identity, b"alice".to_vec());

        for round in 0..40 {
            match auth.step(&eap).unwrap() {
                Step::Challenge(bytes) => {
                    let req = EapPkt::decode(&bytes).unwrap();
                    assert_eq!(req.method, Some(EapMethod::Ttls));
                    eap = client.respond(&req);
                }
                Step::Accept { msk, .. } => {
                    assert!(msk.is_some_and(|m| m.len() == 64));
                    let _ = std::fs::remove_dir_all(&dir);
                    return;
                }
                Step::Reject { .. } => panic!("TTLS rejected at round {round}"),
            }
        }
        panic!("TTLS did not converge");
    }
}
