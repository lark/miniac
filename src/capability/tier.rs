//! Experience tiers, requirement sets and SSID deployment scope.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! A tier is a set of composable requirements rather than a product list: an AP
//! reaches a tier when its effective capabilities satisfy every requirement.
//! `AnyOf` already allows a degraded fallback, so callers can distinguish "met"
//! from "met well" without a second policy.

use super::features::{DeviceCaps, Feature};

/// User-visible roaming experience tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Tier {
    /// Single AP usable; roaming means disconnect + reconnect.
    #[default]
    T0Baseline,
    /// Stickiness has an upper bound (BTM or an RSSI kick).
    T1Responsive,
    /// Roaming without re-authentication (FT-PSK).
    T2Fast,
    /// 802.1X roaming without re-authentication.
    T3Enterprise,
    /// WPA3-Enterprise/FT-SAE roaming.
    T4Wpa3Enterprise,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::T0Baseline => "t0_baseline",
            Tier::T1Responsive => "t1_responsive",
            Tier::T2Fast => "t2_fast",
            Tier::T3Enterprise => "t3_enterprise",
            Tier::T4Wpa3Enterprise => "t4_wpa3_enterprise",
        }
    }

    pub fn from_str(s: &str) -> Option<Tier> {
        Some(match s.trim() {
            "t0" | "t0_baseline" => Tier::T0Baseline,
            "t1" | "t1_responsive" => Tier::T1Responsive,
            "t2" | "t2_fast" => Tier::T2Fast,
            "t3" | "t3_enterprise" => Tier::T3Enterprise,
            "t4" | "t4_wpa3_enterprise" => Tier::T4Wpa3Enterprise,
            _ => return None,
        })
    }

    pub fn rank(self) -> u8 {
        match self {
            Tier::T0Baseline => 0,
            Tier::T1Responsive => 1,
            Tier::T2Fast => 2,
            Tier::T3Enterprise => 3,
            Tier::T4Wpa3Enterprise => 4,
        }
    }

    /// The requirement set that defines this experience tier.
    pub fn requirements(self) -> RequirementSet {
        let a_axis = Requirement::AnyOf(vec![
            Feature::BtmApLocal,
            Feature::BtmAcAssisted,
            Feature::SteerRssiKick,
        ]);
        match self {
            // T0 is the AES floor. The AKM and PMF are properties of the SSID
            // security intent, checked separately by the planner; requiring
            // `pmf.capable` here would wrongly reject WPA2-only APs.
            Tier::T0Baseline => {
                RequirementSet::new(vec![Requirement::Feature(Feature::CipherCcmp)])
            }
            Tier::T1Responsive => RequirementSet::new(vec![a_axis]),
            Tier::T2Fast => RequirementSet::new(vec![a_axis, Requirement::Feature(Feature::FtPsk)]),
            Tier::T3Enterprise => RequirementSet::new(vec![
                a_axis,
                Requirement::Feature(Feature::AkmEap),
                Requirement::Feature(Feature::AkmFtEap),
                Requirement::AnyOf(vec![
                    Feature::PmkAcRelay,
                    Feature::PmkOverDs,
                    Feature::PmkLocal,
                ]),
            ]),
            Tier::T4Wpa3Enterprise => RequirementSet::new(vec![
                a_axis,
                Requirement::AnyOf(vec![Feature::AkmFtEapSha256, Feature::AkmFtSae]),
                Requirement::Feature(Feature::PmfRequired),
            ]),
        }
    }
}

/// One requirement: a single feature or any-of a feature set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requirement {
    Feature(Feature),
    AnyOf(Vec<Feature>),
}

/// All requirements of a tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequirementSet {
    pub all: Vec<Requirement>,
}

impl RequirementSet {
    pub fn new(all: Vec<Requirement>) -> Self {
        RequirementSet { all }
    }
}

/// Result of evaluating a tier against one AP's effective capabilities.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TierEvaluation {
    pub met: bool,
    /// Features that satisfied an `AnyOf` only through the RSSI-kick fallback.
    pub degraded_by: Vec<Feature>,
    /// One representative feature per unmet requirement.
    pub unmet: Vec<Feature>,
}

fn push_unique(v: &mut Vec<Feature>, f: Feature) {
    if !v.contains(&f) {
        v.push(f);
    }
}

/// Evaluate a tier against the effective capabilities of one AP.
pub fn evaluate(tier: Tier, caps: &DeviceCaps) -> TierEvaluation {
    let mut ev = TierEvaluation {
        met: true,
        ..TierEvaluation::default()
    };
    for req in tier.requirements().all {
        match req {
            Requirement::Feature(f) => {
                if !caps.effective(f).satisfied() {
                    ev.met = false;
                    push_unique(&mut ev.unmet, f);
                }
            }
            Requirement::AnyOf(fs) => {
                // A real BTM implementation is the strong branch. An RSSI kick
                // is always the degraded way, even when the AP has it on by
                // default.
                let strong = fs.iter().any(|f| {
                    *f != Feature::SteerRssiKick
                        && matches!(
                            caps.effective(*f),
                            super::features::SupportLevel::Native
                                | super::features::SupportLevel::AcAssisted
                        )
                });
                if strong {
                    continue;
                }
                if let Some(f) = fs.iter().find(|f| caps.effective(**f).satisfied()) {
                    push_unique(&mut ev.degraded_by, *f);
                } else {
                    ev.met = false;
                    if let Some(f) = fs.first() {
                        push_unique(&mut ev.unmet, *f);
                    }
                }
            }
        }
    }
    ev
}

/// SSID deployment scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Scope {
    /// Every AP carries the SSID (legacy behaviour).
    #[default]
    All,
    /// Only APs whose effective capabilities meet this tier.
    Tier(Tier),
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::All => "all",
            Scope::Tier(t) => t.as_str(),
        }
    }

    pub fn from_str(s: &str) -> Option<Scope> {
        if s.trim() == "all" {
            Some(Scope::All)
        } else {
            Tier::from_str(s).map(Scope::Tier)
        }
    }

    pub fn kind_str(self) -> &'static str {
        match self {
            Scope::All => "all",
            Scope::Tier(_) => "tier",
        }
    }
}

/// Security family of an SSID intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SsidSecurity {
    #[default]
    Psk,
    Sae,
    Eap,
}

impl SsidSecurity {
    pub fn from_str(s: &str) -> Option<SsidSecurity> {
        Some(match s.trim() {
            "psk" => SsidSecurity::Psk,
            "sae" | "wpa3" => SsidSecurity::Sae,
            "eap" | "802.1x" | "dot1x" => SsidSecurity::Eap,
            _ => return None,
        })
    }
}

/// Auto / force-on / force-off for a derived option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TriState {
    #[default]
    Auto,
    On,
    Off,
}

impl TriState {
    pub fn from_str(s: &str) -> Option<TriState> {
        Some(match s.trim() {
            "auto" => TriState::Auto,
            "on" | "true" | "1" => TriState::On,
            "off" | "false" | "0" => TriState::Off,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::features::{FeatureSet, SupportLevel};

    fn caps(features: &[(Feature, SupportLevel)]) -> DeviceCaps {
        let mut set = FeatureSet::new();
        for (f, l) in features {
            set.insert(*f, *l);
        }
        DeviceCaps {
            vendor: "test".into(),
            model: "test".into(),
            version: String::new(),
            features: set,
            evidence: Default::default(),
        }
    }

    #[test]
    fn tier_ids_roundtrip() {
        for t in [
            Tier::T0Baseline,
            Tier::T1Responsive,
            Tier::T2Fast,
            Tier::T3Enterprise,
            Tier::T4Wpa3Enterprise,
        ] {
            assert_eq!(Tier::from_str(t.as_str()), Some(t));
        }
        assert_eq!(Scope::from_str("all"), Some(Scope::All));
        assert_eq!(Scope::from_str("t2_fast"), Some(Scope::Tier(Tier::T2Fast)));
    }

    #[test]
    fn config_only_anyof_is_degraded() {
        let c = caps(&[(Feature::SteerRssiKick, SupportLevel::Native)]);
        let ev = evaluate(Tier::T1Responsive, &c);
        assert!(ev.met);
        assert_eq!(ev.degraded_by, vec![Feature::SteerRssiKick]);
    }

    #[test]
    fn t0_does_not_require_pmf() {
        let c = caps(&[
            (Feature::CipherCcmp, SupportLevel::Native),
            (Feature::PmfCapable, SupportLevel::Unsupported),
        ]);
        let ev = evaluate(Tier::T0Baseline, &c);
        assert!(ev.met);
        assert!(ev.unmet.is_empty());
    }

    #[test]
    fn missing_mandatory_feature_is_unmet() {
        let c = caps(&[
            (Feature::SteerRssiKick, SupportLevel::Native),
            (Feature::AkmEap, SupportLevel::Unsupported),
        ]);
        let ev = evaluate(Tier::T3Enterprise, &c);
        assert!(!ev.met);
        assert!(ev.unmet.contains(&Feature::AkmEap));
    }
}
