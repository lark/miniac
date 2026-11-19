//! MS-CHAPv2 (RFC 2759 §8) primitives used by the built-in PEAPv0/TTLS server.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! MD4 and DES are implemented locally: MD4 only exists for the NT password
//! hash and DES only for the three single-block encryptions of the NT-Response,
//! so a dependency on a full crypto suite would be disproportionate.

use sha1::{Digest, Sha1};

/// RFC 2759 magic constants for the AuthenticatorResponse.
const MAGIC1: [u8; 39] = [
    0x4d, 0x61, 0x67, 0x69, 0x63, 0x20, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x20, 0x74, 0x6f, 0x20,
    0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74, 0x20, 0x73, 0x69, 0x67, 0x6e, 0x69, 0x6e, 0x67, 0x20, 0x63,
    0x6f, 0x6e, 0x73, 0x74, 0x61, 0x6e, 0x74,
];

/// NT password hash: MD4 of the UTF-16LE password (RFC 2759 §8.1).
pub fn nt_hash(password: &str) -> [u8; 16] {
    let mut utf16 = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        utf16.extend_from_slice(&unit.to_le_bytes());
    }
    md4(&utf16)
}

/// The 8-byte challenge actually encrypted by the peer: the first 8 octets of
/// SHA1(PeerChallenge || AuthenticatorChallenge || UserName) (§8.2).
pub fn challenge_hash(
    peer_challenge: &[u8; 16],
    auth_challenge: &[u8; 16],
    username: &str,
) -> [u8; 8] {
    let mut h = Sha1::new();
    h.update(peer_challenge);
    h.update(auth_challenge);
    h.update(username.as_bytes());
    let out = h.finalize();
    let mut ch = [0u8; 8];
    ch.copy_from_slice(&out[..8]);
    ch
}

/// Compute the NT-Response (24 octets) for a known password (§8.3).
pub fn nt_response(
    password: &str,
    username: &str,
    auth_challenge: &[u8; 16],
    peer_challenge: &[u8; 16],
) -> [u8; 24] {
    nt_response_from_hash(&nt_hash(password), username, auth_challenge, peer_challenge)
}

/// NT-Response from a stored NT hash, so the server never needs the plaintext
/// password.
pub fn nt_response_from_hash(
    hash: &[u8; 16],
    username: &str,
    auth_challenge: &[u8; 16],
    peer_challenge: &[u8; 16],
) -> [u8; 24] {
    let ch = challenge_hash(peer_challenge, auth_challenge, username);
    let mut z = [0u8; 21];
    z[..16].copy_from_slice(hash);
    let mut out = [0u8; 24];
    for i in 0..3 {
        let key = des_key_from_7(&z[i * 7..i * 7 + 7]);
        let block = des_encrypt(u64::from_be_bytes(ch), key);
        out[i * 8..i * 8 + 8].copy_from_slice(&block.to_be_bytes());
    }
    out
}

/// The server's AuthenticatorResponse sent in the MS-CHAPv2 Success packet:
/// MD4(SHA1(PasswordHashHash || NTResponse || Magic1))[0..8] (§8.5).
pub fn authenticator_response(password: &str, nt_response: &[u8; 24]) -> [u8; 8] {
    authenticator_response_from_hash(&nt_hash(password), nt_response)
}

/// AuthenticatorResponse from a stored NT hash.
pub fn authenticator_response_from_hash(hash: &[u8; 16], nt_response: &[u8; 24]) -> [u8; 8] {
    let hash_hash = md4(hash);
    let mut h = Sha1::new();
    h.update(hash_hash);
    h.update(nt_response);
    h.update(MAGIC1);
    let digest = h.finalize();
    let resp = md4(&digest);
    let mut out = [0u8; 8];
    out.copy_from_slice(&resp[..8]);
    out
}

/// Expand a 7-octet key into a DES key with odd parity bits filled in, which
/// is how the 21-byte NT hash is split across the three encryptions.
fn des_key_from_7(b: &[u8]) -> u64 {
    let mut k = [0u8; 8];
    k[0] = b[0] & 0xfe;
    k[1] = ((b[0] << 7) | (b[1] >> 1)) & 0xfe;
    k[2] = ((b[1] << 6) | (b[2] >> 2)) & 0xfe;
    k[3] = ((b[2] << 5) | (b[3] >> 3)) & 0xfe;
    k[4] = ((b[3] << 4) | (b[4] >> 4)) & 0xfe;
    k[5] = ((b[4] << 3) | (b[5] >> 5)) & 0xfe;
    k[6] = ((b[5] << 2) | (b[6] >> 6)) & 0xfe;
    k[7] = (b[6] << 1) & 0xfe;
    for byte in &mut k {
        // Set the low (parity) bit so each octet has odd parity.
        if byte.count_ones() % 2 == 0 {
            *byte |= 1;
        }
    }
    u64::from_be_bytes(k)
}

// ---------------------------------------------------------------------------
// MD4 (RFC 1320)
// ---------------------------------------------------------------------------

const H: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];

fn ff(a: u32, b: u32, c: u32, d: u32, x: u32, s: u32) -> u32 {
    a.wrapping_add((b & c) | (!b & d))
        .wrapping_add(x)
        .rotate_left(s)
}

fn gg(a: u32, b: u32, c: u32, d: u32, x: u32, s: u32) -> u32 {
    a.wrapping_add((b & c) | (b & d) | (c & d))
        .wrapping_add(x)
        .wrapping_add(0x5a82_7999)
        .rotate_left(s)
}

fn hh(a: u32, b: u32, c: u32, d: u32, x: u32, s: u32) -> u32 {
    a.wrapping_add(b ^ c ^ d)
        .wrapping_add(x)
        .wrapping_add(0x6ed9_eba1)
        .rotate_left(s)
}

pub fn md4(data: &[u8]) -> [u8; 16] {
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a: u32 = 0x6745_2301;
    let mut b: u32 = 0xefcd_ab89;
    let mut c: u32 = 0x98ba_dcfe;
    let mut d: u32 = 0x1032_5476;

    for block in msg.chunks(64) {
        let mut x = [0u32; 16];
        for (i, word) in block.chunks(4).enumerate() {
            x[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }
        let (aa, bb, cc, dd) = (a, b, c, d);

        // Round 1: FF(a,b,c,d,x[k],s), cycling a,d,c,b.
        for i in 0..16 {
            let (s, k) = ([3u32, 7, 11, 19][i % 4], i);
            match i % 4 {
                0 => a = ff(a, b, c, d, x[k], s),
                1 => d = ff(d, a, b, c, x[k], s),
                2 => c = ff(c, d, a, b, x[k], s),
                _ => b = ff(b, c, d, a, x[k], s),
            }
        }

        // Round 2: GG(a,b,c,d,x[(i%4)*4 + i/4],s).
        for i in 0..16 {
            let (s, k) = ([3u32, 5, 9, 13][i % 4], (i % 4) * 4 + i / 4);
            match i % 4 {
                0 => a = gg(a, b, c, d, x[k], s),
                1 => d = gg(d, a, b, c, x[k], s),
                2 => c = gg(c, d, a, b, x[k], s),
                _ => b = gg(b, c, d, a, x[k], s),
            }
        }

        // Round 3: HH with the reversed index order 0,8,4,12,2,10,...
        for i in 0..16 {
            let (s, k) = ([3u32, 9, 11, 15][i % 4], H[i]);
            match i % 4 {
                0 => a = hh(a, b, c, d, x[k], s),
                1 => d = hh(d, a, b, c, x[k], s),
                2 => c = hh(c, d, a, b, x[k], s),
                _ => b = hh(b, c, d, a, x[k], s),
            }
        }

        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// DES (FIPS 46-3) — single block encryption only
// ---------------------------------------------------------------------------

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const SHIFTS: [u8; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const SBOX: [[[u8; 16]; 4]; 8] = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
];

fn permute(input: u64, table: &[u8], in_bits: u32) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        out = (out << 1) | ((input >> (in_bits - pos as u32)) & 1);
    }
    out
}

fn subkeys(key: u64) -> [u64; 16] {
    let k = permute(key, &PC1, 64);
    let mut c = (k >> 28) & 0x0fff_ffff;
    let mut d = k & 0x0fff_ffff;
    let mut keys = [0u64; 16];
    for (i, shift) in SHIFTS.iter().enumerate() {
        c = ((c << shift) | (c >> (28 - shift))) & 0x0fff_ffff;
        d = ((d << shift) | (d >> (28 - shift))) & 0x0fff_ffff;
        let cd = (c << 28) | d;
        keys[i] = permute(cd, &PC2, 56);
    }
    keys
}

/// Encrypt one 64-bit block under a 64-bit DES key.
pub fn des_encrypt(block: u64, key: u64) -> u64 {
    let keys = subkeys(key);
    let ip = permute(block, &IP, 64);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;
    for k in keys {
        let expanded = permute(r as u64, &E, 32) ^ k;
        let mut s = 0u64;
        for i in 0..8 {
            let six = ((expanded >> (42 - i * 6)) & 0x3f) as usize;
            let row = ((six & 0x20) >> 4) | (six & 1);
            let col = (six >> 1) & 0x0f;
            s = (s << 4) | SBOX[i][row][col] as u64;
        }
        let f = permute(s, &P, 32) as u32;
        let next = l ^ f;
        l = r;
        r = next;
    }
    let pre = ((r as u64) << 32) | l as u64;
    permute(pre, &FP, 64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn md4_vectors() {
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
    }

    #[test]
    fn nt_hash_vector() {
        assert_eq!(
            hex(&nt_hash("password")),
            "8846f7eaee8fb117ad06bdd830b7586c"
        );
    }

    #[test]
    fn des_vectors() {
        assert_eq!(
            des_encrypt(0x0123_4567_89ab_cdef, 0x1334_5779_9bbc_dff1),
            0x85e8_1354_0f0a_b405
        );
        assert_eq!(
            des_encrypt(0x4e6f_7720_6973_2074, 0x0123_4567_89ab_cdef),
            0x3fa4_0e8a_984d_4815
        );
    }

    #[test]
    fn mschapv2_self_consistency() {
        let auth = [0x11u8; 16];
        let peer = [0x22u8; 16];
        let resp = nt_response("pass", "user", &auth, &peer);
        let ar = authenticator_response("pass", &resp);
        assert_ne!(resp, [0u8; 24]);
        assert_ne!(ar, [0u8; 8]);
    }
}
