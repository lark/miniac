//! Generic PSK bootstrap helpers for CAPWAP DTLS onboarding.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! Vendors that cannot verify an AC certificate on first contact can onboard
//! over a short plaintext CAPWAP session, receive a PSK, and reconnect with a
//! PSK cipher suite. The PSK policy is vendor-neutral; each vendor profile
//! supplies the wire encoding and the no-auth discovery steering.

use rand::RngExt;

/// Minimum PSK length accepted by the WTP provisioning path (AirEngine: 6).
pub const MIN_PSK_LEN: usize = 6;

/// Maximum PSK length accepted by the WTP provisioning path (AirEngine: 32).
pub const MAX_PSK_LEN: usize = 32;

/// Printable ASCII alphabet used for generated PSKs. The AP stores the PSK as
/// a NUL-terminated string, so avoiding whitespace and control bytes keeps the
/// wire form unambiguous.
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Whether `psk` is accepted by the WTP provisioning path.
pub fn valid_psk(psk: &str) -> bool {
    (MIN_PSK_LEN..=MAX_PSK_LEN).contains(&psk.len()) && psk.bytes().all(|b| b.is_ascii_graphic())
}

/// Generate a fresh per-device PSK.
pub fn generate_psk() -> String {
    let mut rng = rand::rng();
    (0..MAX_PSK_LEN)
        .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_psk_is_valid_and_random() {
        let a = generate_psk();
        let b = generate_psk();
        assert!(valid_psk(&a));
        assert!(valid_psk(&b));
        assert_ne!(a, b);
    }

    #[test]
    fn psk_length_and_charset_are_enforced() {
        assert!(!valid_psk("12345"));
        assert!(valid_psk("123456"));
        assert!(valid_psk(&"x".repeat(MAX_PSK_LEN)));
        assert!(!valid_psk(&"x".repeat(MAX_PSK_LEN + 1)));
        assert!(!valid_psk("bad key"));
        assert!(!valid_psk("bad\u{7f}key"));
    }
}
