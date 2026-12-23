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
    /// `vendor` is the device vendor as stored (`tp-link`, `h3c`, …): the wire
    /// path differs per vendor (H3C uses mtype 29/33, TP-Link uses smart-roam,
    /// Ruijie has no AC push path for 11k/v/r). `model` discriminates
    /// generations that share a vendor but differ on the wire, such as
    /// TP-Link's AC100 and dms (TL-7AP…) firmware. An AP-side `Native`
    /// (default-on) overrides this table only for AP-local behaviour; WLAN
    /// selectors still need an AC encoder (see `Feature::needs_wlan_encoder`).
    pub fn level(vendor: &str, model: &str, feature: Feature) -> SupportLevel {
        use Feature::*;
        // Device rows store the display name ("tp-link"); normalize so the
        // vendor families match regardless of punctuation.
        let vendor: String = vendor
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(|c| c.to_lowercase())
            .collect();
        let h3c = vendor == "h3c";
        let huawei = vendor == "huawei";
        let tplink = vendor == "tplink";
        let ruijie = vendor == "ruijie";
        let tplink_dms = tplink && crate::vendor::tplink_dms::is_dms_generation(model);
        if huawei {
            // AirEngine: the standard WLAN configuration (Add WLAN + RSN IE)
            // carries PSK/SAE, cipher and PMF; the private configuration
            // message carries enterprise profiles and the RADIUS endpoint.
            // Per-VAP roaming switches ride WCTRL TLVs inside element 37
            // (11k, 11v, 11r over-air/over-DS and band steering); per-radio
            // WCTRL TLVs under message type 7 carry smart-roam SNR/rate
            // thresholds and load balancing. Remaining PMK/FT details still
            // fail closed.
            return match feature {
                AkmEap => SupportLevel::AcAssisted,
                AkmPsk | AkmSae | CipherCcmp | PmfDisabled | PmfCapable | PmfRequired => {
                    SupportLevel::Native
                }
                RrmCapabilityIe
                | RrmNeighborReport
                | RrmBeaconReportPassive
                | RrmBeaconReportActive
                | BtmApLocal
                | BtmDisassocImminent
                | FtPsk
                | FtEap
                | FtOverAir
                | FtOverDs
                | FtPmkR0Local
                | FtPmkR0FromEap
                | AkmFtPsk
                | AkmFtEap
                | PmkOverDs
                | PmkLocal
                | SteerRssiKick
                | SteerBandSteer
                | SteerLoadBalance
                | SteerBtmTrigger => SupportLevel::AcAssisted,
                _ => SupportLevel::Unsupported,
            };
        }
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

            // Enterprise AKM: TP-Link dms (TL-7AP…) parses the SEC_OPTION
            // enterprise form and applies the RADIUS endpoint. AC100, H3C and
            // Ruijie still fail closed: the AP1300GI parser accepts security
            // option 1 (PSK) only, and H3C/Ruijie have no 802.1X push path.
            // (Huawei's private configuration is handled above.)
            AkmEap if tplink_dms => SupportLevel::AcAssisted,
            AkmEap | AkmEapSha256 | AkmEapSuiteB if h3c || tplink || ruijie => {
                SupportLevel::Unsupported
            }

            // FT AKM selectors are not carried as separate RSN fields: FT-PSK
            // is enabled through the 11r switch above, and TP-Link's WPA3
            // configuration supplies FT-SAE. FT-EAP and the SHA-256/Suite-B
            // variants still need key management this AC does not send.
            AkmFtPsk | AkmFtPskSha256 | AkmFtEap | AkmFtEapSha256 | AkmFtEapSha384 | AkmFtSae
            | AkmPskSha256 | AkmEapSha256 | AkmEapSuiteB => SupportLevel::Unsupported,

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
            AcCap::level("tplink", "", Feature::RrmNeighborReport),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("tplink", "", Feature::BtmApLocal),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("h3c", "", Feature::FtPsk),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("h3c", "", Feature::FtMdid),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", "", Feature::FtEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", "", Feature::AkmFtEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", "", Feature::FtSae),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("ruijie", "", Feature::AkmFtSae),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", "", Feature::PmkAcRelay),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("ruijie", "", Feature::FtPsk),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("h3c", "", Feature::FtEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("h3c", "", Feature::SteerRssiKick),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("tplink", "", Feature::SteerRssiKick),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("h3c", "", Feature::SteerBandSteer),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("h3c", "", Feature::AkmEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("tplink", "", Feature::AkmEap),
            SupportLevel::Unsupported
        );
        assert_eq!(
            AcCap::level("ruijie", "", Feature::AkmEap),
            SupportLevel::Unsupported
        );
        // Huawei carries the enterprise endpoint in its private configuration.
        assert_eq!(
            AcCap::level("huawei", "", Feature::AkmEap),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            AcCap::level("huawei", "", Feature::AkmEapSha256),
            SupportLevel::Unsupported
        );
    }

    #[test]
    fn huawei_ac_capabilities_fail_closed_outside_the_wlan_push() {
        use Feature::*;
        for (feature, level) in [
            (AkmPsk, SupportLevel::Native),
            (AkmSae, SupportLevel::Native),
            (CipherCcmp, SupportLevel::Native),
            (PmfDisabled, SupportLevel::Native),
            (PmfCapable, SupportLevel::Native),
            (PmfRequired, SupportLevel::Native),
            (AkmEap, SupportLevel::AcAssisted),
            // WCTRL TLVs carry 11k/11v/11r (air + DS), band steering,
            // smart-roam SNR thresholds and load balance; GCMP-256,
            // enterprise SHA variants, PMK relay/cache and MAB/accounting
            // still fail closed.
            (AkmEapSha256, SupportLevel::Unsupported),
            (AkmEapSuiteB, SupportLevel::Unsupported),
            (AkmFtPsk, SupportLevel::AcAssisted),
            (AkmFtEap, SupportLevel::AcAssisted),
            (AkmFtSae, SupportLevel::Unsupported),
            (RrmNeighborReport, SupportLevel::AcAssisted),
            (BtmApLocal, SupportLevel::AcAssisted),
            (FtPsk, SupportLevel::AcAssisted),
            (FtSae, SupportLevel::Unsupported),
            (FtOverDs, SupportLevel::AcAssisted),
            (FtPmkR0Local, SupportLevel::AcAssisted),
            (FtPmkR0FromEap, SupportLevel::AcAssisted),
            (PmkLocal, SupportLevel::AcAssisted),
            (PmkOverDs, SupportLevel::AcAssisted),
            (SteerRssiKick, SupportLevel::AcAssisted),
            (SteerBandSteer, SupportLevel::AcAssisted),
            (SteerLoadBalance, SupportLevel::AcAssisted),
            (CipherGcmp256, SupportLevel::Unsupported),
            (SecMab, SupportLevel::Unsupported),
            (SecAccounting, SupportLevel::Unsupported),
        ] {
            assert_eq!(AcCap::level("huawei", "", feature), level, "{feature:?}");
        }
    }

    #[test]
    fn tplink_dms_generation_carries_enterprise() {
        // Device rows store the display name, so normalization matters.
        assert_eq!(
            AcCap::level("tp-link", "TL-7AP3602HI-PoE", Feature::AkmEap),
            SupportLevel::AcAssisted
        );
        // The AC100 generation keeps failing closed.
        assert_eq!(
            AcCap::level("tp-link", "TL-AP1300GI-PoE", Feature::AkmEap),
            SupportLevel::Unsupported
        );
        // SHA-256 / Suite-B enterprise suites have no calibrated selector.
        assert_eq!(
            AcCap::level("tp-link", "TL-7AP3602HI-PoE", Feature::AkmEapSha256),
            SupportLevel::Unsupported
        );
    }
}
