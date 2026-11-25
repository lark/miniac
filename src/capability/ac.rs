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
    /// `vendor` is part of the signature because the wire path differs per
    /// vendor: H3C uses mtype 29/33, TP-Link uses smart-roam, and Ruijie has no
    /// AC push path for 11k/v/r. An AP-side `Native` (default-on) overrides
    /// this table only for AP-local behaviour; WLAN selectors still need an AC
    /// encoder (see `Feature::needs_wlan_encoder`).
    pub fn level(vendor: &str, feature: Feature) -> SupportLevel {
        use Feature::*;
        let h3c = vendor.eq_ignore_ascii_case("h3c");
        let tplink = vendor.eq_ignore_ascii_case("tplink");
        let ruijie = vendor.eq_ignore_ascii_case("ruijie");
        match feature {
            // H3C AX60/M60: 11r rides the mtype 29/33 fe0c/fe1a/fe1b chain.
            // 11k/11v and FT-EAP have no FIT configuration surface, and
            // mtype 29/33 has no MDID field, so the mobility domain is not
            // pushable by this AC.
            FtPsk | FtOverAir | AkmFtPsk if h3c => SupportLevel::AcAssisted,

            // TP-Link smart-roam (mtype 7): 11k/11v/11r and the RSSI/rate
            // kick parameters ride element 87 (AP1300GI) or vendor payload
            // type 0x57 (7AP). FT-PSK rides the 11r switch; FT-EAP would also
            // need the PMK relay, which this AC does not implement.
            RrmCapabilityIe
            | RrmNeighborReport
            | RrmBeaconReportActive
            | BtmApLocal
            | FtPsk
            | FtSae
            | FtOverAir
            | AkmFtPsk
            | AkmFtSae
            | SteerRssiKick
            | SteerBandSteer
                if tplink =>
            {
                SupportLevel::AcAssisted
            }

            // Enterprise AKM has no encoder yet: H3C FIT has no 802.1X mode,
            // TP-Link private 9 carries PSK only, and the Ruijie RSN IE builder
            // emits PSK/SAE suites. Keep the gap explicit so an AP-side
            // `akm.eap native` row cannot leak into an enterprise plan.
            AkmEap | AkmEapSha256 | AkmEapSuiteB if h3c || tplink || ruijie => {
                SupportLevel::Unsupported
            }

            // FT AKM selectors are not carried as separate RSN fields: FT-PSK
            // is enabled through the 11r switch above, and TP-Link's WPA3
            // configuration supplies FT-SAE. FT-EAP and the SHA-256/Suite-B
            // variants still need key management this AC does not send.
            AkmFtPsk
            | AkmFtPskSha256
            | AkmFtEap
            | AkmFtEapSha256
            | AkmFtEapSha384
            | AkmFtSae
            | AkmPskSha256
            | AkmEapSha256
            | AkmEapSuiteB => SupportLevel::Unsupported,

            // Ruijie: 0x13EB is a per-STA RIPT PMK/state sync, not a WLAN
            // configuration channel; dot11r has no AC push path. 11v needs the
            // data plane, and the Add WLAN capability bits are not calibrated.
            // Any remaining feature in these families has no AC push path.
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
            | PmkCacheWpa2
            | SteerLoadBalance
            | SteerBtmTrigger => SupportLevel::Unsupported,

            // H3C RSSI/band navigation are already pushed by this AC.
            SteerRssiKick | SteerBandSteer if h3c => SupportLevel::AcAssisted,
            SteerRssiKick | SteerBandSteer => SupportLevel::Unsupported,

            // Security selectors are carried by the existing WLAN push.
            _ => SupportLevel::Native,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ac_side_capabilities_and_gaps() {
        assert_eq!(
            AcCap::level("tplink", Feature::RrmNeighborReport),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("tplink", Feature::BtmApLocal),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("h3c", Feature::FtPsk),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("h3c", Feature::FtMdid),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", Feature::FtEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", Feature::AkmFtEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", Feature::FtSae),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("ruijie", Feature::AkmFtSae),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", Feature::PmkAcRelay),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("ruijie", Feature::FtPsk),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("h3c", Feature::FtEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("h3c", Feature::SteerRssiKick),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("tplink", Feature::SteerRssiKick),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("h3c", Feature::SteerBandSteer),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("h3c", Feature::AkmEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", Feature::AkmEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("ruijie", Feature::AkmEap),
            SupportLevel::Unsupported
        );
    }
}
