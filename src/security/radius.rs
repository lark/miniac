//! RADIUS wire codec (RFC 2865 §3, RFC 2869, RFC 3579) plus the Microsoft
//! MS-MPPE key transport (RFC 2548 §2.4) used to hand EAP keying material to
//! the WTP's authenticator.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! Only what the 802.1X paths need is implemented: Access-Request/Challenge/
//! Accept/Reject, EAP-Message concatenation, Message-Authenticator, State and
//! the encrypted MS-MPPE-Recv/ Send-Key attributes.

use anyhow::{bail, Result};
use md5::{Digest, Md5};
use rand::Rng;

pub const ACCESS_REQUEST: u8 = 1;
pub const ACCESS_ACCEPT: u8 = 2;
pub const ACCESS_REJECT: u8 = 3;
pub const ACCESS_CHALLENGE: u8 = 11;

pub mod attr {
    pub const USER_NAME: u8 = 1; // RFC 2865 §5.1
    pub const NAS_IP_ADDRESS: u8 = 4; // RFC 2865 §5.4
    pub const NAS_PORT: u8 = 5; // RFC 2865 §5.5
    pub const STATE: u8 = 24; // RFC 2865 §5.24
    pub const VENDOR_SPECIFIC: u8 = 26; // RFC 2865 §5.26
    pub const CALLED_STATION_ID: u8 = 30; // RFC 2865 §5.30 / RFC 3580 §3.20
    pub const CALLING_STATION_ID: u8 = 31; // RFC 2865 §5.31 / RFC 3580 §3.21
    pub const NAS_IDENTIFIER: u8 = 32; // RFC 2865 §5.32
    pub const NAS_PORT_TYPE: u8 = 61; // RFC 2865 §5.41
    pub const EAP_MESSAGE: u8 = 79; // RFC 3579 §3.1
    pub const MESSAGE_AUTHENTICATOR: u8 = 80; // RFC 3579 §3.2
}

/// Microsoft vendor id, owner of the MS-MPPE key attributes (RFC 2548 §2).
pub const MS_VENDOR_ID: u32 = 311;
pub const MS_MPPE_SEND_KEY: u8 = 16; // RFC 2548 §2.4
pub const MS_MPPE_RECV_KEY: u8 = 17; // RFC 2548 §2.4

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub kind: u8,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub code: u8,
    pub id: u8,
    pub authenticator: [u8; 16],
    pub attrs: Vec<Attribute>,
}

impl Packet {
    /// Decode a datagram (RFC 2865 §3). Trailing bytes shorter than an
    /// attribute header are tolerated because some WTPs pad; anything else
    /// must lie within bounds.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 20 {
            bail!("RADIUS packet too short ({})", buf.len());
        }
        let code = buf[0];
        let id = buf[1];
        let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if len < 20 || len > buf.len() {
            bail!("invalid RADIUS length {len} (datagram {})", buf.len());
        }
        let mut authenticator = [0u8; 16];
        authenticator.copy_from_slice(&buf[4..20]);

        let mut attrs = Vec::new();
        let mut pos = 20;
        while pos + 2 <= len {
            let kind = buf[pos];
            let alen = buf[pos + 1] as usize;
            if alen < 2 || pos + alen > len {
                bail!("invalid RADIUS attribute (type {kind}, len {alen})");
            }
            attrs.push(Attribute {
                kind,
                value: buf[pos + 2..pos + alen].to_vec(),
            });
            pos += alen;
        }
        Ok(Packet {
            code,
            id,
            authenticator,
            attrs,
        })
    }

    /// Encode the packet exactly as the attributes are stored. Attribute order
    /// matters for the Message-Authenticator and Response Authenticator.
    pub fn encode(&self) -> Vec<u8> {
        let total = 20 + self.attrs.iter().map(|a| 2 + a.value.len()).sum::<usize>();
        let mut v = Vec::with_capacity(total);
        v.push(self.code);
        v.push(self.id);
        v.extend_from_slice(&(total as u16).to_be_bytes());
        v.extend_from_slice(&self.authenticator);
        for a in &self.attrs {
            v.push(a.kind);
            v.push((2 + a.value.len()) as u8);
            v.extend_from_slice(&a.value);
        }
        v
    }

    pub fn add(&mut self, kind: u8, value: impl Into<Vec<u8>>) {
        self.attrs.push(Attribute {
            kind,
            value: value.into(),
        });
    }

    pub fn get(&self, kind: u8) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|a| a.kind == kind)
            .map(|a| a.value.as_slice())
    }

    pub fn get_str(&self, kind: u8) -> Option<String> {
        self.get(kind).map(|v| {
            String::from_utf8_lossy(v)
                .trim_end_matches('\0')
                .to_string()
        })
    }

    /// Concatenate every EAP-Message attribute (RFC 3579 §3.1): one EAP packet
    /// may span several attributes.
    pub fn eap_message(&self) -> Option<Vec<u8>> {
        let parts: Vec<&[u8]> = self
            .attrs
            .iter()
            .filter(|a| a.kind == attr::EAP_MESSAGE)
            .map(|a| a.value.as_slice())
            .collect();
        if parts.is_empty() {
            return None;
        }
        Some(parts.concat())
    }

    /// Append an EAP packet, splitting it across 253-byte attributes.
    pub fn add_eap_message(&mut self, eap: &[u8]) {
        for chunk in eap.chunks(253) {
            self.add(attr::EAP_MESSAGE, chunk.to_vec());
        }
    }

    /// Verify the Message-Authenticator of an Access-Request. Packets without
    /// the attribute are accepted by the caller's policy, so this returns
    /// `false` rather than an error when it is absent.
    pub fn verify_message_authenticator(&self, secret: &[u8]) -> bool {
        let Some(received) = self.get(attr::MESSAGE_AUTHENTICATOR) else {
            return false;
        };
        if received.len() != 16 {
            return false;
        }
        let want = self.compute_message_authenticator(secret, &self.authenticator);
        constant_time_eq(&want, received)
    }

    /// Verify the Message-Authenticator of a response. RFC 3579 computes it
    /// with the *Request* Authenticator in the header, not the response one.
    pub fn verify_response_message_authenticator(
        &self,
        request_authenticator: &[u8; 16],
        secret: &[u8],
    ) -> bool {
        let Some(received) = self.get(attr::MESSAGE_AUTHENTICATOR) else {
            return false;
        };
        if received.len() != 16 {
            return false;
        }
        let want = self.compute_message_authenticator(secret, request_authenticator);
        constant_time_eq(&want, received)
    }

    fn compute_message_authenticator(&self, secret: &[u8], auth: &[u8; 16]) -> [u8; 16] {
        let mut attrs = Vec::with_capacity(self.attrs.len());
        for a in &self.attrs {
            let value = if a.kind == attr::MESSAGE_AUTHENTICATOR {
                vec![0u8; a.value.len().max(16)]
            } else {
                a.value.clone()
            };
            attrs.push(Attribute {
                kind: a.kind,
                value,
            });
        }
        let len = 20 + attrs.iter().map(|a| 2 + a.value.len()).sum::<usize>();
        let mut buf = Vec::with_capacity(len);
        buf.push(self.code);
        buf.push(self.id);
        buf.extend_from_slice(&(len as u16).to_be_bytes());
        buf.extend_from_slice(auth);
        for a in &attrs {
            buf.push(a.kind);
            buf.push((2 + a.value.len()) as u8);
            buf.extend_from_slice(&a.value);
        }
        hmac_md5(secret, &buf)
    }

    /// Fill in the Message-Authenticator of an Access-Request. The request
    /// authenticator must already be set to its random value.
    pub fn sign_request(&mut self, secret: &[u8]) {
        if self.get(attr::MESSAGE_AUTHENTICATOR).is_none() {
            return;
        }
        let ma = self.compute_message_authenticator(secret, &self.authenticator);
        for a in &mut self.attrs {
            if a.kind == attr::MESSAGE_AUTHENTICATOR {
                a.value = ma.to_vec();
            }
        }
    }

    /// Finish a response packet: compute the Message-Authenticator (when the
    /// packet carries one) and then the Response Authenticator (RFC 2865 §3).
    pub fn sign_response(&mut self, request_authenticator: &[u8; 16], secret: &[u8]) {
        if self.get(attr::MESSAGE_AUTHENTICATOR).is_some() {
            let ma = self.compute_message_authenticator(secret, request_authenticator);
            for a in &mut self.attrs {
                if a.kind == attr::MESSAGE_AUTHENTICATOR {
                    a.value = ma.to_vec();
                }
            }
        }
        let mut buf = Vec::new();
        buf.push(self.code);
        buf.push(self.id);
        let len = 20 + self.attrs.iter().map(|a| 2 + a.value.len()).sum::<usize>();
        buf.extend_from_slice(&(len as u16).to_be_bytes());
        buf.extend_from_slice(request_authenticator);
        for a in &self.attrs {
            buf.push(a.kind);
            buf.push((2 + a.value.len()) as u8);
            buf.extend_from_slice(&a.value);
        }
        buf.extend_from_slice(secret);
        self.authenticator = md5(&buf);
    }

    /// Verify a response's Response Authenticator against the request's
    /// authenticator and the shared secret.
    pub fn verify_response(&self, request_authenticator: &[u8; 16], secret: &[u8]) -> bool {
        // Compute with the request authenticator in the header position.
        let mut buf = Vec::new();
        buf.push(self.code);
        buf.push(self.id);
        let len = 20 + self.attrs.iter().map(|a| 2 + a.value.len()).sum::<usize>();
        buf.extend_from_slice(&(len as u16).to_be_bytes());
        buf.extend_from_slice(request_authenticator);
        for a in &self.attrs {
            buf.push(a.kind);
            buf.push((2 + a.value.len()) as u8);
            buf.extend_from_slice(&a.value);
        }
        buf.extend_from_slice(secret);
        constant_time_eq(&md5(&buf), &self.authenticator)
    }

    /// Decrypt an MS-MPPE-Recv-Key / Send-Key attribute (RFC 2548 §2.4.2). The
    /// Request Authenticator is the one carried by the Access-Request that the
    /// response answers.
    pub fn ms_mppe_key(
        &self,
        vendor_type: u8,
        request_authenticator: &[u8; 16],
        secret: &[u8],
    ) -> Option<Vec<u8>> {
        for a in &self.attrs {
            if a.kind != attr::VENDOR_SPECIFIC || a.value.len() < 6 {
                continue;
            }
            let vendor = u32::from_be_bytes([a.value[0], a.value[1], a.value[2], a.value[3]]);
            if vendor != MS_VENDOR_ID || a.value[4] != vendor_type {
                continue;
            }
            let vlen = a.value[5] as usize;
            if vlen < 4 || 6 + (vlen - 2) > a.value.len() {
                continue;
            }
            return unhide_ms_mppe(secret, request_authenticator, &a.value[6..6 + vlen - 2]);
        }
        None
    }
}

/// Build a Vendor-Specific attribute carrying an encrypted MS-MPPE key.
pub fn ms_mppe_attribute(
    vendor_type: u8,
    key: &[u8],
    request_authenticator: &[u8; 16],
    secret: &[u8],
) -> Attribute {
    let mut salt = [0u8; 2];
    rand::rng().fill_bytes(&mut salt);
    salt[0] |= 0x80;
    let hidden = hide_ms_mppe(secret, request_authenticator, key, salt);

    let mut value = Vec::with_capacity(6 + hidden.len());
    value.extend_from_slice(&MS_VENDOR_ID.to_be_bytes());
    value.push(vendor_type);
    value.push((2 + hidden.len()) as u8);
    value.extend_from_slice(&hidden);
    Attribute {
        kind: attr::VENDOR_SPECIFIC,
        value,
    }
}

fn hide_ms_mppe(
    secret: &[u8],
    request_authenticator: &[u8; 16],
    key: &[u8],
    salt: [u8; 2],
) -> Vec<u8> {
    // Plaintext: 2-octet length, the key, then zero padding to a 16-byte block.
    let mut plain = Vec::with_capacity(2 + key.len() + 15);
    plain.extend_from_slice(&(key.len() as u16).to_be_bytes());
    plain.extend_from_slice(key);
    while plain.len() % 16 != 0 {
        plain.push(0);
    }

    let mut out = Vec::with_capacity(2 + plain.len());
    out.extend_from_slice(&salt);
    let mut prev = md5(&[secret, request_authenticator, &salt].concat());
    for block in plain.chunks(16) {
        let c: Vec<u8> = block.iter().zip(prev.iter()).map(|(p, b)| p ^ b).collect();
        out.extend_from_slice(&c);
        prev = md5(&[secret, &c].concat());
    }
    out
}

fn unhide_ms_mppe(
    secret: &[u8],
    request_authenticator: &[u8; 16],
    hidden: &[u8],
) -> Option<Vec<u8>> {
    if hidden.len() < 4 || (hidden.len() - 2) % 16 != 0 {
        return None;
    }
    let salt = [hidden[0], hidden[1]];
    let mut prev = md5(&[secret, request_authenticator, &salt].concat());
    let mut plain = Vec::with_capacity(hidden.len() - 2);
    for block in hidden[2..].chunks(16) {
        let p: Vec<u8> = block.iter().zip(prev.iter()).map(|(c, b)| c ^ b).collect();
        prev = md5(&[secret, &block.to_vec()].concat());
        plain.extend_from_slice(&p);
    }
    let key_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
    if key_len == 0 || 2 + key_len > plain.len() {
        return None;
    }
    Some(plain[2..2 + key_len].to_vec())
}

fn md5(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut r = [0u8; 16];
    r.copy_from_slice(&out);
    r
}

/// HMAC-MD5 (RFC 2104). Implemented locally so the codec needs no extra crate
/// besides the MD5 implementation already used for firmware hashing.
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..16].copy_from_slice(&md5(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let inner = md5(&[ipad.as_slice(), data].concat());
    md5(&[opad.as_slice(), inner.as_slice()].concat())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Parse an RFC 3580 Called-Station-Id ("AA-BB-CC-DD-EE-FF:ssid") into its SSID
/// (§3.20). The MAC may use either '-' or ':' as separator, and the SSID may
/// itself contain ':'.
pub fn called_station_ssid(value: &str) -> Option<&str> {
    let bytes = value.as_bytes();
    if bytes.len() <= 18 || bytes[17] != b':' {
        return None;
    }
    let sep = bytes[2];
    if sep != b'-' && sep != b':' {
        return None;
    }
    let mac_ok = (0..17).all(|i| {
        if i % 3 == 2 {
            bytes[i] == sep
        } else {
            bytes[i].is_ascii_hexdigit()
        }
    });
    let ssid = &value[18..];
    (mac_ok && !ssid.is_empty()).then_some(ssid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Packet {
        let mut p = Packet {
            code: ACCESS_REQUEST,
            id: 7,
            authenticator: [0x11; 16],
            attrs: Vec::new(),
        };
        p.add(attr::USER_NAME, b"alice".to_vec());
        p.add(attr::CALLING_STATION_ID, b"00-11-22-33-44-55".to_vec());
        p.add(attr::MESSAGE_AUTHENTICATOR, vec![0u8; 16]);
        p
    }

    #[test]
    fn roundtrip_and_message_authenticator() {
        let secret = b"s3cret";
        let mut p = request();
        // Fill in a correct Message-Authenticator the way a NAS would.
        let mut copy = p.clone();
        let ma = copy.compute_message_authenticator(secret, &p.authenticator);
        for a in &mut copy.attrs {
            if a.kind == attr::MESSAGE_AUTHENTICATOR {
                a.value = ma.to_vec();
            }
        }
        p = copy;
        let wire = p.encode();
        let back = Packet::decode(&wire).unwrap();
        assert_eq!(back, p);
        assert!(back.verify_message_authenticator(secret));
        assert!(!back.verify_message_authenticator(b"wrong"));
    }

    #[test]
    fn eap_message_concatenates_fragments() {
        let mut p = request();
        let eap = vec![0x42u8; 300];
        p.add_eap_message(&eap);
        let attrs: Vec<&Attribute> = p
            .attrs
            .iter()
            .filter(|a| a.kind == attr::EAP_MESSAGE)
            .collect();
        assert_eq!(attrs.len(), 2);
        assert_eq!(p.eap_message().unwrap(), eap);
    }

    #[test]
    fn mppe_key_roundtrip() {
        let secret = b"shared secret";
        let req_auth = [0x42; 16];
        let key = (0u8..32).collect::<Vec<u8>>();
        let a = ms_mppe_attribute(MS_MPPE_RECV_KEY, &key, &req_auth, secret);
        let hidden = a.value[6..].to_vec();
        // The vendor header is stripped by the packet accessor path.
        let p = Packet {
            code: ACCESS_ACCEPT,
            id: 1,
            authenticator: [0; 16],
            attrs: vec![a],
        };
        assert_eq!(
            p.ms_mppe_key(MS_MPPE_RECV_KEY, &req_auth, secret).unwrap(),
            key
        );
        assert_eq!(unhide_ms_mppe(secret, &req_auth, &hidden).unwrap(), key);
        assert!(p.ms_mppe_key(MS_MPPE_SEND_KEY, &req_auth, secret).is_none());
    }

    #[test]
    fn response_signing() {
        let secret = b"topsecret";
        let req_auth = [0x24; 16];
        let mut p = Packet {
            code: ACCESS_ACCEPT,
            id: 9,
            authenticator: [0; 16],
            attrs: Vec::new(),
        };
        p.add(attr::MESSAGE_AUTHENTICATOR, vec![0u8; 16]);
        p.sign_response(&req_auth, secret);
        assert!(p.verify_response(&req_auth, secret));
        assert!(!p.verify_response(&req_auth, b"other"));
        assert!(!p.verify_message_authenticator(secret));
        assert!(p.verify_response_message_authenticator(&req_auth, secret));
    }

    #[test]
    fn called_station_parse() {
        assert_eq!(called_station_ssid("00-11-22-33-44-55:corp"), Some("corp"));
        // Colon-separated MACs are accepted, and the SSID keeps its own colons.
        assert_eq!(
            called_station_ssid("00:11:22:33:44:55:corp:guest"),
            Some("corp:guest")
        );
        assert_eq!(called_station_ssid("00-11-22-33-44-55"), None);
        assert_eq!(called_station_ssid("not-a-mac:corp"), None);
    }
}
