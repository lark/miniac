//! Feature catalog and the two-layer capability model.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! A feature is a single composable behaviour (RRM neighbour reports, BTM,
//! FT-PSK, PMK relay, an AKM, a PMF state, RSSI steering, ...). Features use a
//! lowercase dotted id (`ft.sae`) for the persisted text and a Rust enum for
//! code. The AP-side level and the AC-side implementation level are tracked
//! separately; the effective level is the smaller of the two.

use std::collections::BTreeMap;

use super::ac::AcCap;

/// One composable roaming/security capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    // 802.11k (RRM)
    RrmCapabilityIe,
    RrmNeighborReport,
    RrmBeaconReportPassive,
    RrmBeaconReportActive,
    RrmReportCollect,
    // 802.11v (BTM)
    BtmApLocal,
    BtmAcAssisted,
    BtmPolicy,
    BtmDisassocImminent,
    BtmCivicLocation,
    // 802.11r (FT)
    FtPsk,
    FtEap,
    FtSae,
    FtOverAir,
    FtOverDs,
    FtMdid,
    FtR0kh,
    FtR1kh,
    FtPmkR0Local,
    FtPmkR0FromEap,
    // PMK distribution
    PmkAcRelay,
    PmkOverDs,
    PmkLocal,
    PmkNone,
    /// WPA2 PMKID/pre-auth cache. This is not an FT PMK-R0/R1 path.
    PmkCacheWpa2,
    // AKM
    AkmPsk,
    AkmPskSha256,
    AkmEap,
    AkmEapSha256,
    AkmEapSuiteB,
    AkmFtPsk,
    AkmFtPskSha256,
    AkmFtEap,
    AkmFtEapSha256,
    AkmFtEapSha384,
    AkmFtSae,
    AkmSae,
    // Cipher / PMF
    CipherCcmp,
    CipherGcmp256,
    PmfDisabled,
    PmfCapable,
    PmfRequired,
    // Other security (not planned this phase)
    SecMab,
    SecAccounting,
    // Steering (A axis)
    SteerRssiKick,
    SteerBandSteer,
    SteerLoadBalance,
    SteerBtmTrigger,
}

/// Which layer owns the effective level of a feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureScope {
    /// AP-local behaviour; the AC capability must not lower it (e.g. a
    /// default-on steering action).
    Ap,
    /// AC-side behaviour; the AP capability is irrelevant.
    Ac,
    /// Needs both layers (security configuration, FT, PMK distribution, ...).
    Both,
}

impl Feature {
    /// Layer ownership. AC-only features are not constrained by `ApCap`, and
    /// AP-only features are not constrained by `AcCap`.
    pub fn scope(self) -> FeatureScope {
        match self {
            Feature::RrmReportCollect | Feature::BtmPolicy => FeatureScope::Ac,
            // Pure AP facts: no AC action can change them.
            Feature::PmkNone | Feature::PmkCacheWpa2 => FeatureScope::Ap,
            _ => FeatureScope::Both,
        }
    }

    /// Persisted text id.
    pub fn as_str(self) -> &'static str {
        use Feature::*;
        match self {
            RrmCapabilityIe => "rrm.capability_ie",
            RrmNeighborReport => "rrm.neighbor_report",
            RrmBeaconReportPassive => "rrm.beacon_report.passive",
            RrmBeaconReportActive => "rrm.beacon_report.active",
            RrmReportCollect => "rrm.report_collect",
            BtmApLocal => "btm.ap_local",
            BtmAcAssisted => "btm.ac_assisted",
            BtmPolicy => "btm.policy",
            BtmDisassocImminent => "btm.disassoc_imminent",
            BtmCivicLocation => "btm.civic_location",
            FtPsk => "ft.psk",
            FtEap => "ft.eap",
            FtSae => "ft.sae",
            FtOverAir => "ft.over_air",
            FtOverDs => "ft.over_ds",
            FtMdid => "ft.mdid",
            FtR0kh => "ft.r0kh",
            FtR1kh => "ft.r1kh",
            FtPmkR0Local => "ft.pmk_r0.local",
            FtPmkR0FromEap => "ft.pmk_r0.from_eap",
            PmkAcRelay => "pmk.ac_relay",
            PmkOverDs => "pmk.over_ds",
            PmkLocal => "pmk.local",
            PmkNone => "pmk.none",
            PmkCacheWpa2 => "pmk.cache.wpa2",
            AkmPsk => "akm.psk",
            AkmPskSha256 => "akm.psk_sha256",
            AkmEap => "akm.eap",
            AkmEapSha256 => "akm.eap_sha256",
            AkmEapSuiteB => "akm.eap_suite_b",
            AkmFtPsk => "akm.ft_psk",
            AkmFtPskSha256 => "akm.ft_psk_sha256",
            AkmFtEap => "akm.ft_eap",
            AkmFtEapSha256 => "akm.ft_eap_sha256",
            AkmFtEapSha384 => "akm.ft_eap_sha384",
            AkmFtSae => "akm.ft_sae",
            AkmSae => "akm.sae",
            CipherCcmp => "cipher.ccmp",
            CipherGcmp256 => "cipher.gcmp256",
            PmfDisabled => "pmf.disabled",
            PmfCapable => "pmf.capable",
            PmfRequired => "pmf.required",
            SecMab => "sec.mab",
            SecAccounting => "sec.accounting",
            SteerRssiKick => "steer.rssi_kick",
            SteerBandSteer => "steer.band_steer",
            SteerLoadBalance => "steer.load_balance",
            SteerBtmTrigger => "steer.btm_trigger",
        }
    }

    pub fn from_str(s: &str) -> Option<Feature> {
        use Feature::*;
        Some(match s.trim() {
            "rrm.capability_ie" => RrmCapabilityIe,
            "rrm.neighbor_report" => RrmNeighborReport,
            "rrm.beacon_report.passive" => RrmBeaconReportPassive,
            "rrm.beacon_report.active" => RrmBeaconReportActive,
            "rrm.report_collect" => RrmReportCollect,
            "btm.ap_local" => BtmApLocal,
            "btm.ac_assisted" => BtmAcAssisted,
            "btm.policy" => BtmPolicy,
            "btm.disassoc_imminent" => BtmDisassocImminent,
            "btm.civic_location" => BtmCivicLocation,
            "ft.psk" => FtPsk,
            "ft.eap" => FtEap,
            "ft.sae" => FtSae,
            "ft.over_air" => FtOverAir,
            "ft.over_ds" => FtOverDs,
            "ft.mdid" => FtMdid,
            "ft.r0kh" => FtR0kh,
            "ft.r1kh" => FtR1kh,
            "ft.pmk_r0.local" => FtPmkR0Local,
            "ft.pmk_r0.from_eap" => FtPmkR0FromEap,
            "pmk.ac_relay" => PmkAcRelay,
            "pmk.over_ds" => PmkOverDs,
            "pmk.local" => PmkLocal,
            "pmk.none" => PmkNone,
            "pmk.cache.wpa2" | "pmk.pmkid_cache" => PmkCacheWpa2,
            "akm.psk" => AkmPsk,
            "akm.psk_sha256" => AkmPskSha256,
            "akm.eap" => AkmEap,
            "akm.eap_sha256" => AkmEapSha256,
            "akm.eap_suite_b" => AkmEapSuiteB,
            "akm.ft_psk" => AkmFtPsk,
            "akm.ft_psk_sha256" => AkmFtPskSha256,
            "akm.ft_eap" => AkmFtEap,
            "akm.ft_eap_sha256" => AkmFtEapSha256,
            "akm.ft_eap_sha384" => AkmFtEapSha384,
            "akm.ft_sae" => AkmFtSae,
            "akm.sae" => AkmSae,
            "cipher.ccmp" => CipherCcmp,
            "cipher.gcmp256" => CipherGcmp256,
            "pmf.disabled" => PmfDisabled,
            "pmf.capable" => PmfCapable,
            "pmf.required" => PmfRequired,
            "sec.mab" => SecMab,
            "sec.accounting" => SecAccounting,
            "steer.rssi_kick" => SteerRssiKick,
            "steer.band_steer" => SteerBandSteer,
            "steer.load_balance" => SteerLoadBalance,
            "steer.btm_trigger" => SteerBtmTrigger,
            _ => return None,
        })
    }

    /// Whether the feature only exists inside the WLAN profile the AC pushes.
    ///
    /// AKM, cipher and PMF selectors are part of that profile, so an AP that
    /// reports them as default-on still cannot use them without an AC encoder.
    pub fn needs_wlan_encoder(self) -> bool {
        use Feature::*;
        matches!(
            self,
            AkmPsk
                | AkmPskSha256
                | AkmEap
                | AkmEapSha256
                | AkmEapSuiteB
                | AkmSae
                | AkmFtPsk
                | AkmFtPskSha256
                | AkmFtEap
                | AkmFtEapSha256
                | AkmFtEapSha384
                | AkmFtSae
                | CipherCcmp
                | CipherGcmp256
                | PmfDisabled
                | PmfCapable
                | PmfRequired
        )
    }
}

/// FIT-mode usability level for a feature.
///
/// The capability question is deliberately *not* "does the driver have a
/// primitive?". A feature counts only if it is usable in FIT mode: either on
/// by default, or turnable on by the AC. Driver-only primitives are
/// `Unsupported` for planning purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportLevel {
    /// FIT default: usable as-is, no AC action required.
    Native,
    /// AP supports it, but the AC must push the switch/parameters to turn it
    /// on. Usable only when the AC side has the matching implementation.
    AcAssisted,
    /// Local configuration only; FIT/AC cannot turn it on. Kept as a
    /// diagnostic level, never satisfies a requirement.
    ConfigOnly,
    /// Needs the data/forwarding plane; unusable for control-plane policy.
    RequiresDataPlane,
    /// Not supported.
    Unsupported,
}

impl SupportLevel {
    /// Whether the level is usable in FIT mode. `ConfigOnly` and
    /// `RequiresDataPlane` are not: the AC cannot turn them on.
    pub fn satisfied(self) -> bool {
        matches!(self, SupportLevel::Native | SupportLevel::AcAssisted)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SupportLevel::Native => "native",
            SupportLevel::AcAssisted => "ac_assisted",
            SupportLevel::ConfigOnly => "config_only",
            SupportLevel::RequiresDataPlane => "requires_data_plane",
            SupportLevel::Unsupported => "unsupported",
        }
    }

    pub fn from_str(s: &str) -> Option<SupportLevel> {
        Some(match s.trim() {
            "native" => SupportLevel::Native,
            "ac_assisted" => SupportLevel::AcAssisted,
            "config_only" => SupportLevel::ConfigOnly,
            "requires_data_plane" => SupportLevel::RequiresDataPlane,
            "unsupported" => SupportLevel::Unsupported,
            _ => return None,
        })
    }
}

/// Sparse feature → level map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeatureSet {
    levels: BTreeMap<Feature, SupportLevel>,
}

impl FeatureSet {
    pub fn new() -> Self {
        FeatureSet::default()
    }

    pub fn get(&self, feature: Feature) -> Option<SupportLevel> {
        self.levels.get(&feature).copied()
    }

    pub fn insert(&mut self, feature: Feature, level: SupportLevel) {
        self.levels.insert(feature, level);
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Feature, &SupportLevel)> {
        self.levels.iter()
    }

    pub fn len(&self) -> usize {
        self.levels.len()
    }

    pub fn is_empty(&self) -> bool {
        self.levels.is_empty()
    }
}

/// AP-side capabilities for one (vendor, model, version).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceCaps {
    pub vendor: String,
    pub model: String,
    pub version: String,
    pub features: FeatureSet,
    /// Why each feature got its level (firmware strings, config keys, ...).
    pub evidence: BTreeMap<Feature, String>,
}

impl DeviceCaps {
    /// The AP-side level, or `None` when the product has not been characterized
    /// for this feature.
    pub fn level(&self, feature: Feature) -> Option<SupportLevel> {
        self.features.get(feature)
    }

    /// Effective FIT-mode level.
    ///
    /// - AP `Native` means default-on. It overrides the AC table for AP-local
    ///   behaviour; a WLAN selector still needs an AC encoder (see
    ///   [`Feature::needs_wlan_encoder`]).
    /// - AP `AcAssisted` needs an AC push; the result is usable only if the AC
    ///   has the matching implementation.
    /// - AP `ConfigOnly` / `RequiresDataPlane` / `Unsupported` stay unusable.
    /// - Uncharacterized is treated as `ConfigOnly`: not proven usable in FIT.
    /// - AC-only features ignore the AP side; AP-only features ignore the AC.
    pub fn effective(&self, feature: Feature) -> SupportLevel {
        let ap = self.level(feature);
        let ac = AcCap::level(&self.vendor, &self.model, feature);
        match feature.scope() {
            FeatureScope::Ac => ac,
            FeatureScope::Ap => ap.unwrap_or(SupportLevel::ConfigOnly),
            FeatureScope::Both => match ap {
                Some(SupportLevel::Native) => {
                    if feature.needs_wlan_encoder() && !ac.satisfied() {
                        ac
                    } else {
                        SupportLevel::Native
                    }
                }
                Some(SupportLevel::AcAssisted) => {
                    if ac.satisfied() {
                        SupportLevel::AcAssisted
                    } else {
                        ac
                    }
                }
                Some(level) => level,
                None => SupportLevel::ConfigOnly,
            },
        }
    }

    /// Whether any row was registered for this product.
    pub fn characterized(&self) -> bool {
        !self.features.is_empty()
    }

    /// Effective levels for every feature the product registered.
    pub fn effective_set(&self) -> FeatureSet {
        let mut out = FeatureSet::new();
        for (f, _) in self.features.iter() {
            out.insert(*f, self.effective(*f));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_ids_roundtrip() {
        for f in [
            Feature::RrmNeighborReport,
            Feature::BtmApLocal,
            Feature::FtSae,
            Feature::PmkAcRelay,
            Feature::AkmFtEapSha256,
            Feature::PmfRequired,
            Feature::SteerRssiKick,
        ] {
            assert_eq!(Feature::from_str(f.as_str()), Some(f));
        }
        assert_eq!(Feature::from_str("ft.nope"), None);
    }

    #[test]
    fn support_level_orders_and_parses() {
        assert!(SupportLevel::AcAssisted.satisfied());
        assert!(!SupportLevel::ConfigOnly.satisfied());
        assert!(!SupportLevel::RequiresDataPlane.satisfied());
        for l in [
            SupportLevel::Native,
            SupportLevel::AcAssisted,
            SupportLevel::ConfigOnly,
            SupportLevel::RequiresDataPlane,
            SupportLevel::Unsupported,
        ] {
            assert_eq!(SupportLevel::from_str(l.as_str()), Some(l));
        }
    }

    fn caps(feature: Feature, level: SupportLevel) -> DeviceCaps {
        let mut features = FeatureSet::new();
        features.insert(feature, level);
        DeviceCaps {
            vendor: "acme".into(),
            model: "ap".into(),
            version: String::new(),
            features,
            evidence: BTreeMap::new(),
        }
    }

    #[test]
    fn default_on_ap_feature_ignores_ac_gap() {
        // AP default-on: usable even though this AC cannot push FT.
        let c = caps(Feature::FtPsk, SupportLevel::Native);
        assert_eq!(c.effective(Feature::FtPsk), SupportLevel::Native);
    }

    #[test]
    fn wlan_selector_still_needs_an_ac_encoder() {
        // Default-on enterprise AKM on an AP whose AC encoder is missing or
        // uncalibrated must stay unsupported.
        for vendor in ["tplink", "h3c", "ruijie"] {
            let c = DeviceCaps {
                vendor: vendor.into(),
                ..caps(Feature::AkmEap, SupportLevel::Native)
            };
            assert_eq!(
                c.effective(Feature::AkmEap),
                SupportLevel::Unsupported,
                "{vendor}"
            );
        }
        // AP-local behaviour keeps the AP's native level.
        let c = DeviceCaps {
            vendor: "tplink".into(),
            ..caps(Feature::RrmNeighborReport, SupportLevel::Native)
        };
        assert_eq!(
            c.effective(Feature::RrmNeighborReport),
            SupportLevel::Native
        );
    }

    #[test]
    fn ac_assisted_feature_requires_ac_push() {
        let c = caps(Feature::FtPsk, SupportLevel::AcAssisted);
        assert_eq!(c.effective(Feature::FtPsk), SupportLevel::Unsupported);
    }

    #[test]
    fn uncharacterized_is_not_usable() {
        let c = DeviceCaps {
            vendor: "acme".into(),
            model: "ap".into(),
            version: String::new(),
            features: FeatureSet::new(),
            evidence: BTreeMap::new(),
        };
        assert_eq!(c.effective(Feature::PmfCapable), SupportLevel::ConfigOnly);
        assert!(!c.effective(Feature::PmfCapable).satisfied());
    }

    #[test]
    fn ac_only_feature_ignores_ap_side() {
        let c = caps(Feature::RrmReportCollect, SupportLevel::Unsupported);
        assert_eq!(
            c.effective(Feature::RrmReportCollect),
            SupportLevel::Unsupported
        );
    }
}
