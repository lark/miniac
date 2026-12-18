//! Reason codes and per-feature explanations.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! An explanation names the layer that blocks a feature (AP, AC or the data
//! plane), so the UI never has to re-derive the two-layer capability rule.

use super::ac::AcCap;
use super::features::{DeviceCaps, Feature, SupportLevel};

/// Why a feature is effective, degraded or unavailable.
///
/// `Supported`, `FirmwareConflict` and `SecurityOverride` are shared vocabulary
/// localized by the web UI even when the planner does not emit them.
#[allow(dead_code)] // reason vocabulary shared with the web UI
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReasonCode {
    Supported,
    /// The target tier's required feature is not met.
    TierNotMet(Feature),
    /// An `AnyOf` requirement was met only through a degraded branch.
    DegradedBy(Feature),
    /// The AP is outside the SSID's deployment scope.
    ScopeExcluded,
    /// The AP supports it, but this miniac has no implementation.
    AcNotImplemented(Feature),
    /// The AP supports it, but the AC has no channel to push it.
    NoAcChannel(Feature),
    /// Missing an AKM suite needed by the requested combination.
    MissingAkm(Feature),
    /// FT-EAP was requested without a usable PMK distribution path.
    MissingPmkPath,
    /// The feature needs the data/forwarding plane.
    RequiresDataPlane(Feature),
    /// The firmware combination conflicts (e.g. PMF with FT).
    FirmwareConflict(Feature),
    /// Security policy took precedence.
    SecurityOverride,
    /// The capability bit is not actually advertised.
    NotAdvertised,
}

impl ReasonCode {
    pub fn code(&self) -> &'static str {
        match self {
            ReasonCode::Supported => "supported",
            ReasonCode::TierNotMet(_) => "tier_not_met",
            ReasonCode::DegradedBy(_) => "degraded_by",
            ReasonCode::ScopeExcluded => "scope_excluded",
            ReasonCode::AcNotImplemented(_) => "ac_not_implemented",
            ReasonCode::NoAcChannel(_) => "no_ac_channel",
            ReasonCode::MissingAkm(_) => "missing_akm",
            ReasonCode::MissingPmkPath => "missing_pmk_path",
            ReasonCode::RequiresDataPlane(_) => "requires_data_plane",
            ReasonCode::FirmwareConflict(_) => "firmware_conflict",
            ReasonCode::SecurityOverride => "security_override",
            ReasonCode::NotAdvertised => "not_advertised",
        }
    }

    pub fn message(&self) -> String {
        match self {
            ReasonCode::Supported => "supported".into(),
            ReasonCode::TierNotMet(f) => format!("{} is required by the tier", f.as_str()),
            ReasonCode::DegradedBy(f) => {
                format!("{} is the degraded way this requirement is met", f.as_str())
            }
            ReasonCode::ScopeExcluded => "AP is outside this SSID's deployment scope".into(),
            ReasonCode::AcNotImplemented(f) => {
                format!(
                    "{} is supported by the AP but not implemented by this AC",
                    f.as_str()
                )
            }
            ReasonCode::NoAcChannel(f) => {
                format!(
                    "{} is supported by the AP but the AC has no push channel",
                    f.as_str()
                )
            }
            ReasonCode::MissingAkm(f) => format!("missing AKM/feature {}", f.as_str()),
            ReasonCode::MissingPmkPath => {
                "FT-EAP needs a PMK distribution path, but none is usable".into()
            }
            ReasonCode::RequiresDataPlane(f) => {
                format!("{} requires the data/forwarding plane", f.as_str())
            }
            ReasonCode::FirmwareConflict(f) => {
                format!(
                    "firmware conflicts on {}; the safer option was kept",
                    f.as_str()
                )
            }
            ReasonCode::SecurityOverride => "security policy took precedence".into(),
            ReasonCode::NotAdvertised => "capability bit is not actually advertised".into(),
        }
    }
}

/// Effective status of one feature on one AP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureStatus {
    pub feature: Feature,
    pub ap: Option<SupportLevel>,
    pub ac: SupportLevel,
    pub effective: SupportLevel,
    pub reason: Option<ReasonCode>,
    /// Firmware/config evidence retained by the registry, if any.
    pub evidence: Option<String>,
}

/// Explain a feature's effective FIT-mode level using the AP and AC layers.
pub fn explain(caps: &DeviceCaps, feature: Feature) -> FeatureStatus {
    let ap = caps.level(feature);
    let ac = AcCap::level(&caps.vendor, &caps.model, feature);
    let effective = caps.effective(feature);
    let reason = if effective.satisfied() {
        None
    } else {
        match ap {
            Some(SupportLevel::RequiresDataPlane) => Some(ReasonCode::RequiresDataPlane(feature)),
            Some(SupportLevel::ConfigOnly) => Some(ReasonCode::NoAcChannel(feature)),
            Some(SupportLevel::AcAssisted) if !ac.satisfied() => {
                Some(ReasonCode::AcNotImplemented(feature))
            }
            Some(SupportLevel::Unsupported) => Some(ReasonCode::TierNotMet(feature)),
            None if feature.scope() == crate::capability::features::FeatureScope::Ac => {
                Some(ReasonCode::AcNotImplemented(feature))
            }
            None => Some(ReasonCode::NotAdvertised),
            _ => Some(ReasonCode::TierNotMet(feature)),
        }
    };
    FeatureStatus {
        feature,
        ap,
        ac,
        effective,
        reason,
        evidence: caps.evidence.get(&feature).cloned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::features::FeatureSet;

    fn caps(feature: Feature, level: SupportLevel) -> DeviceCaps {
        let mut features = FeatureSet::new();
        features.insert(feature, level);
        DeviceCaps {
            vendor: "test".into(),
            model: "test".into(),
            version: String::new(),
            features,
            evidence: Default::default(),
        }
    }

    #[test]
    fn config_only_ap_without_ac_channel_is_explained() {
        let st = explain(
            &caps(Feature::RrmNeighborReport, SupportLevel::ConfigOnly),
            Feature::RrmNeighborReport,
        );
        assert_eq!(st.ap, Some(SupportLevel::ConfigOnly));
        assert_eq!(st.effective, SupportLevel::ConfigOnly);
        assert_eq!(
            st.reason,
            Some(ReasonCode::NoAcChannel(Feature::RrmNeighborReport))
        );
    }

    #[test]
    fn data_plane_feature_is_explained() {
        let st = explain(
            &caps(Feature::BtmApLocal, SupportLevel::RequiresDataPlane),
            Feature::BtmApLocal,
        );
        assert_eq!(st.effective, SupportLevel::RequiresDataPlane);
        assert_eq!(
            st.reason,
            Some(ReasonCode::RequiresDataPlane(Feature::BtmApLocal))
        );
    }
}
