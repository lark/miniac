//! AC-side implementation levels for this miniac version.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! `AcCap` answers “what can this AC actually push right now?”. It is kept in
//! code (not in the product data file) because it changes with every miniac
//! release, while the device-support data layer records AP-side facts.

use super::features::{Feature, SupportLevel};

/// Stateless AC capability table.
pub struct AcCap;

impl AcCap {
    /// Whether this AC can push (or, for `Native`, need not push) a feature.
    ///
    /// `vendor` is part of the signature because the wire path can differ per
    /// vendor; today the only pushed family is H3C steering. AP-side `Native`
    /// (default-on) overrides this table entirely.
    pub fn level(vendor: &str, feature: Feature) -> SupportLevel {
        use Feature::*;
        match feature {
            // 802.11k / 11v / 11r and PMK distribution have no downlink path in
            // this version. They are modelled so the planner can explain the gap.
            RrmCapabilityIe
            | RrmNeighborReport
            | RrmBeaconReportPassive
            | RrmBeaconReportActive
            | RrmReportCollect
            | BtmApLocal
            | BtmAcAssisted
            | BtmPolicy
            | BtmDisassocImminent
            | BtmCivicLocation
            | FtPsk
            | FtEap
            | FtSae
            | FtOverAir
            | FtOverDs
            | FtMdid
            | FtR0kh
            | FtR1kh
            | FtPmkR0Local
            | FtPmkR0FromEap
            | PmkAcRelay
            | PmkOverDs
            | PmkLocal
            | PmkCacheWpa2 => SupportLevel::Unsupported,

            // H3C already receives fixed RSSI thresholds (fe0c/fe1a/fe1b) and
            // optional band navigation (fe31) from this AC. The other vendors
            // have no steering push implementation yet; an AP whose steering
            // is default-on is still usable through AP-side `Native`.
            SteerRssiKick | SteerBandSteer if vendor.eq_ignore_ascii_case("h3c") => {
                SupportLevel::AcAssisted
            }
            SteerRssiKick | SteerBandSteer | SteerLoadBalance | SteerBtmTrigger => {
                SupportLevel::Unsupported
            }

            // FT AKM selectors are not carried by the WLAN push. FT-PSK is
            // enabled through the AP's 11r switch, while FT-EAP/FT-SAE and the
            // SHA-256/Suite-B variants need key management or RSN fields this
            // AC does not send. Keep them explicit so the catch-all below
            // cannot claim them.
            AkmFtPsk
            | AkmFtPskSha256
            | AkmFtEap
            | AkmFtEapSha256
            | AkmFtEapSha384
            | AkmFtSae
            | AkmPskSha256
            | AkmEapSha256
            | AkmEapSuiteB => SupportLevel::Unsupported,

            // Security selectors are carried by the existing WLAN push.
            _ => SupportLevel::Native,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ac_side_gaps_are_explicit() {
        assert_eq!(
            AcCap::level("tplink", Feature::RrmNeighborReport),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", Feature::BtmApLocal),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("h3c", Feature::FtPsk),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("h3c", Feature::SteerRssiKick),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("tplink", Feature::SteerRssiKick),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("h3c", Feature::SteerBandSteer),
            SupportLevel::AcAssisted
        );
        assert_eq!(AcCap::level("h3c", Feature::AkmEap), SupportLevel::Native);
    }
}
