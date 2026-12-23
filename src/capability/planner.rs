//! Dry-run fleet planner: intent + tier → per-AP verdict, gap and scope.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! The planner is pure: it classifies a fleet against an SSID intent without
//! writing the DB or sending wire actions. Security feasibility is checked on
//! top of the tier because an SSID cannot use an AKM the AP cannot express;
//! `FleetMode` then decides whether an ineligible AP is dropped or degraded.

use crate::config::Pmf;
use crate::device::Mac;

use super::explain::{explain, ReasonCode};
use super::features::{DeviceCaps, Feature, FeatureSet};
use super::registry::FeatureRegistry;
use super::tier::{self, Scope, SsidSecurity, Tier, TriState};

/// One AP in the fleet, resolved from the device store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetMember {
    pub mac: Mac,
    pub vendor: String,
    pub model: String,
    pub version: String,
}

/// How strictly the tier is enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FleetMode {
    /// Ineligible APs do not join the tier SSID; gaps are blocking.
    Strict,
    /// Degrade per AP, keep one SSID, emit fleet-wide warnings.
    #[default]
    BestEffort,
}

impl FleetMode {
    pub fn as_str(self) -> &'static str {
        match self {
            FleetMode::Strict => "strict",
            FleetMode::BestEffort => "best_effort",
        }
    }

    pub fn from_str(s: &str) -> Option<FleetMode> {
        Some(match s.trim() {
            "strict" => FleetMode::Strict,
            "best_effort" | "best-effort" | "besteffort" => FleetMode::BestEffort,
            _ => return None,
        })
    }
}

/// What the operator wants from one SSID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsidIntent {
    pub ssid: String,
    pub tier: Tier,
    pub security: SsidSecurity,
    pub pmf: Pmf,
    pub ft: TriState,
    pub scope: Scope,
}

/// Per-AP plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberPlan {
    pub mac: Mac,
    pub vendor: String,
    pub model: String,
    pub version: String,
    pub eligible: bool,
    pub degraded_by: Vec<Feature>,
    pub included: bool,
    /// The A-axis feature actually used (`btm.ap_local` >
    /// `btm.ac_assisted` > `steer.rssi_kick`).
    pub trigger: Option<Feature>,
    /// FT feature kept after the PMF/PMK checks.
    pub ft: Option<Feature>,
    pub reasons: Vec<ReasonCode>,
    pub effective: FeatureSet,
}

/// SSID deployment result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsidPlan {
    pub ssid: String,
    pub tier: Tier,
    pub included: Vec<Mac>,
    pub excluded: Vec<(Mac, Vec<ReasonCode>)>,
}

/// Whole-fleet plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetPlan {
    pub tier: Tier,
    pub mode: FleetMode,
    pub members: Vec<MemberPlan>,
    pub ssid: SsidPlan,
    pub warnings: Vec<String>,
}

fn push_reason(v: &mut Vec<ReasonCode>, r: ReasonCode) {
    if !v.contains(&r) {
        v.push(r);
    }
}

fn push_unique_feature(v: &mut Vec<Feature>, f: Feature) {
    if !v.contains(&f) {
        v.push(f);
    }
}

fn required_security_feature(security: SsidSecurity) -> Feature {
    match security {
        SsidSecurity::Psk => Feature::AkmPsk,
        SsidSecurity::Sae => Feature::AkmSae,
        SsidSecurity::Eap => Feature::AkmEap,
    }
}

fn ft_feature(security: SsidSecurity) -> Feature {
    match security {
        SsidSecurity::Psk => Feature::FtPsk,
        SsidSecurity::Sae => Feature::FtSae,
        SsidSecurity::Eap => Feature::FtEap,
    }
}

fn pmk_path(caps: &DeviceCaps) -> Option<Feature> {
    [Feature::PmkAcRelay, Feature::PmkOverDs, Feature::PmkLocal]
        .into_iter()
        .find(|f| caps.effective(*f).satisfied())
}

/// Plan a fleet against an SSID intent. This is pure: it neither writes the DB
/// nor sends wire actions.
pub fn plan_fleet(
    registry: &FeatureRegistry,
    intent: &SsidIntent,
    mode: FleetMode,
    members: &[FleetMember],
) -> FleetPlan {
    let mut plans = Vec::with_capacity(members.len());
    let mut included = Vec::new();
    let mut excluded = Vec::new();
    let mut warnings = Vec::new();

    for m in members {
        let caps = registry.caps_for(&m.vendor, &m.model, &m.version);
        let tier_eval = tier::evaluate(intent.tier, &caps);
        let mut eligible = tier_eval.met;
        let mut degraded = tier_eval.degraded_by.clone();
        let mut reasons = Vec::new();

        for f in &tier_eval.unmet {
            push_reason(&mut reasons, ReasonCode::TierNotMet(*f));
        }
        for f in &tier_eval.degraded_by {
            push_reason(&mut reasons, ReasonCode::DegradedBy(*f));
        }

        // Security feasibility is an extra requirement on every tier: an SSID
        // cannot use an AKM the AP cannot express. Uncharacterized products
        // stay eligible for BestEffort planning; an explicit miss is hard.
        let mut hard_ok = true;
        let sec_feature = required_security_feature(intent.security);
        if caps.level(sec_feature).is_some() && !caps.effective(sec_feature).satisfied() {
            hard_ok = false;
            eligible = false;
            push_reason(&mut reasons, ReasonCode::MissingAkm(sec_feature));
        }
        // PMF is a security-intent requirement, not a baseline tier property.
        // WPA3-SAE always needs it; WPA2 may opt in.
        let pmf_required = intent.pmf == Pmf::Required || intent.security == SsidSecurity::Sae;
        if pmf_required
            && caps.level(Feature::PmfRequired).is_some()
            && !caps.effective(Feature::PmfRequired).satisfied()
        {
            hard_ok = false;
            eligible = false;
            push_reason(&mut reasons, ReasonCode::MissingAkm(Feature::PmfRequired));
        }

        // FT (B axis). Auto means "when the tier asks for it".
        let want_ft = match intent.ft {
            TriState::On => true,
            TriState::Off => false,
            TriState::Auto => intent.tier.rank() >= Tier::T2Fast.rank(),
        };
        let mut ft = None;
        if want_ft {
            let ft_f = ft_feature(intent.security);
            let mut ft_reason = None;

            // PMF is a hard constraint: if the AKM needed for a protected FT
            // handshake is absent, keep PMF and turn FT off.
            if intent.pmf == Pmf::Required {
                let need = match intent.security {
                    SsidSecurity::Psk => Some(Feature::AkmFtPskSha256),
                    SsidSecurity::Sae => Some(Feature::AkmFtSae),
                    // FT-SAE is a different AKM and cannot stand in for the
                    // SHA-256 FT-EAP selector that an EAP SSID needs under PMF.
                    SsidSecurity::Eap => Some(Feature::AkmFtEapSha256),
                };
                if let Some(need) = need {
                    if !caps.effective(need).satisfied() {
                        ft_reason = Some(ReasonCode::MissingAkm(need));
                    }
                }
            }

            if ft_reason.is_none()
                && intent.security == SsidSecurity::Eap
                && pmk_path(&caps).is_none()
            {
                ft_reason = Some(ReasonCode::MissingPmkPath);
            }

            if ft_reason.is_none() && !caps.effective(ft_f).satisfied() {
                ft_reason = explain(&caps, ft_f)
                    .reason
                    .or(Some(ReasonCode::AcNotImplemented(ft_f)));
            }

            match ft_reason {
                Some(r) => push_reason(&mut reasons, r),
                None => ft = Some(ft_f),
            }
        }

        // Trigger quality (A axis).
        let trigger = [
            Feature::BtmApLocal,
            Feature::BtmAcAssisted,
            Feature::SteerRssiKick,
        ]
        .into_iter()
        .find(|f| caps.effective(*f).satisfied());
        if let Some(f) = trigger {
            // Trigger quality is only a tier concern from T1 onwards. RSSI
            // kick is a hard kick and always the degraded A-axis path, even
            // when the AP has it on by default.
            if intent.tier.rank() >= Tier::T1Responsive.rank()
                && (f == Feature::SteerRssiKick
                    || caps.effective(f) != super::features::SupportLevel::Native)
            {
                push_unique_feature(&mut degraded, f);
                push_reason(&mut reasons, ReasonCode::DegradedBy(f));
            }
        }
        if caps.level(Feature::BtmApLocal) == Some(super::features::SupportLevel::RequiresDataPlane)
        {
            push_reason(
                &mut reasons,
                ReasonCode::RequiresDataPlane(Feature::BtmApLocal),
            );
        }

        // Scope: All, or only APs that meet the scope tier.
        let scope_ok = match intent.scope {
            Scope::All => true,
            Scope::Tier(t) => tier::evaluate(t, &caps).met,
        };
        // Hard requirements (security AKM/PMF) exclude the AP in every mode.
        // BestEffort degrades tier features, not missing security.
        let mut inc = scope_ok && hard_ok;
        if !scope_ok {
            push_reason(&mut reasons, ReasonCode::ScopeExcluded);
        }
        if mode == FleetMode::Strict && !eligible {
            inc = false;
        }

        if !caps.characterized() {
            warnings.push(format!(
                "{} {} {} is uncharacterized; capabilities are assumed, not verified",
                m.vendor, m.model, m.version
            ));
        }

        if inc {
            included.push(m.mac);
        } else {
            excluded.push((m.mac, reasons.clone()));
        }

        plans.push(MemberPlan {
            mac: m.mac,
            vendor: m.vendor.clone(),
            model: m.model.clone(),
            version: m.version.clone(),
            eligible,
            degraded_by: degraded,
            included: inc,
            trigger,
            ft,
            reasons,
            effective: caps.effective_set(),
        });
    }

    if mode == FleetMode::BestEffort {
        let degraded = plans.iter().filter(|p| !p.degraded_by.is_empty()).count();
        if degraded > 0 {
            warnings.push(format!(
                "{degraded} AP(s) meet the tier through a degraded path; see per-AP reasons"
            ));
        }
    }

    FleetPlan {
        tier: intent.tier,
        mode,
        members: plans,
        ssid: SsidPlan {
            ssid: intent.ssid.clone(),
            tier: intent.tier,
            included,
            excluded,
        },
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::registry::{FeatureRegistry, ROAMING_CAPS_TEXT};

    /// Synthetic fixtures: the planner must work from capability data, not
    /// from any particular vendor/model.
    const FIXTURE: &str = "\
acme | ap-basic | | steer.rssi_kick | native | fixture | default-on in FIT
acme | ap-basic | | akm.psk | native | fixture |
acme | ap-basic | | cipher.ccmp | native | fixture |
acme | ap-basic | | akm.eap | unsupported | fixture |
acme | ap-basic | | pmf.required | unsupported | fixture |
acme | ap-basic | | akm.ft_eap_sha256 | unsupported | fixture |
acme | ap-basic | | akm.ft_sae | unsupported | fixture |
acme | ap-eap | | steer.rssi_kick | native | fixture | default-on in FIT
acme | ap-eap | | akm.eap | native | fixture |
acme | ap-eap | | akm.ft_eap | native | fixture |
acme | ap-eap | | ft.eap | ac_assisted | fixture | AC must push 11r
acme | ap-eap | | akm.ft_eap_sha256 | unsupported | fixture |
acme | ap-eap | | akm.ft_sae | unsupported | fixture |
acme | ap-eap | | pmf.required | native | fixture |
acme | ap-btm | | steer.rssi_kick | native | fixture | default-on in FIT
acme | ap-btm | | btm.ap_local | requires_data_plane | fixture |
tplink | ap-ft-sae | | steer.rssi_kick | native | fixture | default-on in FIT
tplink | ap-ft-sae | | akm.eap | native | fixture |
tplink | ap-ft-sae | | akm.ft_eap | native | fixture |
tplink | ap-ft-sae | | akm.ft_sae | native | fixture |
tplink | ap-ft-sae | | akm.ft_eap_sha256 | unsupported | fixture |
tplink | ap-ft-sae | | ft.eap | ac_assisted | fixture | AC must push 11r
tplink | ap-ft-sae | | pmk.local | native | fixture |
tplink | ap-ft-sae | | pmf.required | native | fixture |
";

    fn registry() -> FeatureRegistry {
        FeatureRegistry::from_text(FIXTURE).unwrap()
    }

    fn member(mac: u8, vendor: &str, model: &str) -> FleetMember {
        FleetMember {
            mac: [0, 0, 0, 0, 0, mac],
            vendor: vendor.into(),
            model: model.into(),
            version: String::new(),
        }
    }

    fn intent(tier: Tier, security: SsidSecurity, pmf: Pmf) -> SsidIntent {
        SsidIntent {
            ssid: "miniac".into(),
            tier,
            security,
            pmf,
            ft: TriState::Auto,
            scope: Scope::All,
        }
    }

    fn plan_for(vendor: &str, model: &str, tier: Tier) -> MemberPlan {
        let fleet = [member(1, vendor, model)];
        plan_fleet(
            &registry(),
            &intent(tier, SsidSecurity::Psk, Pmf::Capable),
            FleetMode::BestEffort,
            &fleet,
        )
        .members
        .remove(0)
    }

    #[test]
    fn config_only_anyof_reaches_t1_degraded() {
        let p = plan_for("acme", "ap-basic", Tier::T1Responsive);
        assert!(p.eligible);
        assert_eq!(p.trigger, Some(Feature::SteerRssiKick));
        assert!(p.degraded_by.contains(&Feature::SteerRssiKick));
        assert!(p
            .reasons
            .contains(&ReasonCode::DegradedBy(Feature::SteerRssiKick)));
    }

    #[test]
    fn t3_without_enterprise_akm_is_unmet() {
        let p = plan_for("acme", "ap-basic", Tier::T3Enterprise);
        assert!(!p.eligible);
        assert!(p.reasons.contains(&ReasonCode::TierNotMet(Feature::AkmEap)));
    }

    #[test]
    fn t4_without_pmf_is_unmet() {
        let p = plan_for("acme", "ap-basic", Tier::T4Wpa3Enterprise);
        assert!(!p.eligible);
        assert!(p
            .reasons
            .contains(&ReasonCode::TierNotMet(Feature::PmfRequired)));
    }

    #[test]
    fn t0_accepts_wpa2_without_pmf() {
        let p = plan_for("acme", "ap-basic", Tier::T0Baseline);
        assert!(p.eligible);
        assert!(p.reasons.is_empty());
    }

    #[test]
    fn pmf_required_turns_ft_off_when_sha256_akm_is_missing() {
        let fleet = [member(1, "acme", "ap-eap")];
        let i = intent(Tier::T3Enterprise, SsidSecurity::Eap, Pmf::Required);
        let plan = plan_fleet(&registry(), &i, FleetMode::BestEffort, &fleet);
        let p = &plan.members[0];
        assert!(p
            .reasons
            .contains(&ReasonCode::MissingAkm(Feature::AkmFtEapSha256)));
        assert_eq!(p.ft, None);
    }

    #[test]
    fn pmf_required_does_not_let_ft_sae_stand_in_for_ft_eap_sha256() {
        let fleet = [member(1, "tplink", "ap-ft-sae")];
        let i = intent(Tier::T3Enterprise, SsidSecurity::Eap, Pmf::Required);
        let plan = plan_fleet(&registry(), &i, FleetMode::BestEffort, &fleet);
        let p = &plan.members[0];
        assert!(p
            .reasons
            .contains(&ReasonCode::MissingAkm(Feature::AkmFtEapSha256)));
        assert_eq!(p.ft, None);
    }

    #[test]
    fn data_plane_btm_is_reported() {
        let p = plan_for("acme", "ap-btm", Tier::T1Responsive);
        assert!(p
            .reasons
            .contains(&ReasonCode::RequiresDataPlane(Feature::BtmApLocal)));
    }

    #[test]
    fn scope_tier_excludes_members_without_the_required_feature() {
        let mut i = intent(Tier::T2Fast, SsidSecurity::Psk, Pmf::Capable);
        i.scope = Scope::Tier(Tier::T2Fast);
        let fleet = [member(1, "acme", "ap-basic"), member(2, "acme", "ap-eap")];
        let plan = plan_fleet(&registry(), &i, FleetMode::BestEffort, &fleet);
        assert!(plan.ssid.included.is_empty());
        assert_eq!(plan.ssid.excluded.len(), 2);
        assert!(plan
            .ssid
            .excluded
            .iter()
            .all(|(_, reasons)| reasons.contains(&ReasonCode::ScopeExcluded)));
    }

    #[test]
    fn embedded_data_matches_fit_usability() {
        let r = FeatureRegistry::from_text(ROAMING_CAPS_TEXT).unwrap();
        let t1 = intent(Tier::T1Responsive, SsidSecurity::Psk, Pmf::Capable);
        let ax60 = plan_fleet(&r, &t1, FleetMode::BestEffort, &[member(1, "h3c", "AX60")]);
        assert!(ax60.members[0].eligible);
        assert_eq!(ax60.members[0].trigger, Some(Feature::SteerRssiKick));
        assert!(ax60.members[0]
            .reasons
            .contains(&ReasonCode::DegradedBy(Feature::SteerRssiKick)));

        // TP-Link smart-roam carries 11v, so T1 is met natively by BTM.
        let ap1300 = plan_fleet(
            &r,
            &t1,
            FleetMode::BestEffort,
            &[member(1, "tplink", "AP1300GI")],
        );
        assert!(ap1300.members[0].eligible);
        assert_eq!(ap1300.members[0].trigger, Some(Feature::BtmApLocal));

        // H3C 11r now has an AC downlink (mtype 29/33).
        let t2 = intent(Tier::T2Fast, SsidSecurity::Psk, Pmf::Capable);
        let ax60 = plan_fleet(&r, &t2, FleetMode::BestEffort, &[member(1, "h3c", "AX60")]);
        assert!(ax60.members[0].eligible);

        // Ruijie dot11r has no AC path: it stays local-CLI only.
        let ruijie = plan_fleet(
            &r,
            &t2,
            FleetMode::BestEffort,
            &[member(1, "ruijie", "RG-AP120-A")],
        );
        assert!(!ruijie.members[0].eligible);
        assert!(ruijie.members[0]
            .reasons
            .contains(&ReasonCode::TierNotMet(Feature::FtPsk)));

        // Huawei: WCTRL carries 11k/11v/11r and band steering; the security
        // selectors and roaming tiers are now reachable.
        let t0 = intent(Tier::T0Baseline, SsidSecurity::Psk, Pmf::Capable);
        let hw = plan_fleet(
            &r,
            &t0,
            FleetMode::BestEffort,
            &[member(1, "huawei", "AirEngine 5773")],
        );
        assert!(hw.members[0].eligible);
        assert_eq!(hw.members[0].trigger, Some(Feature::BtmApLocal));

        let hw_t1 = plan_fleet(
            &r,
            &t1,
            FleetMode::BestEffort,
            &[member(1, "huawei", "AirEngine 5773")],
        );
        assert!(hw_t1.members[0].eligible);
        assert_eq!(hw_t1.members[0].trigger, Some(Feature::BtmApLocal));

        let t3 = intent(Tier::T3Enterprise, SsidSecurity::Eap, Pmf::Capable);
        let hw_t3 = plan_fleet(
            &r,
            &t3,
            FleetMode::BestEffort,
            &[member(1, "huawei", "AirEngine 5773")],
        );
        assert!(hw_t3.members[0].eligible);
        assert_eq!(hw_t3.members[0].trigger, Some(Feature::BtmApLocal));
    }

    #[test]
    fn best_effort_does_not_include_missing_security_akm() {
        let fleet = [member(1, "acme", "ap-basic")];
        let i = intent(Tier::T0Baseline, SsidSecurity::Eap, Pmf::Capable);
        let plan = plan_fleet(&registry(), &i, FleetMode::BestEffort, &fleet);
        assert!(plan.ssid.included.is_empty());
        let (_, reasons) = &plan.ssid.excluded[0];
        assert!(reasons.contains(&ReasonCode::MissingAkm(Feature::AkmEap)));
    }

    #[test]
    fn strict_mode_drops_ineligible_aps() {
        let fleet = [member(1, "acme", "ap-basic"), member(2, "acme", "ap-eap")];
        let i = intent(Tier::T2Fast, SsidSecurity::Psk, Pmf::Capable);
        let plan = plan_fleet(&registry(), &i, FleetMode::Strict, &fleet);
        // Both lack FT-PSK in this version (no AC FT downlink), so both are out.
        assert!(plan.ssid.included.is_empty());
        assert_eq!(plan.ssid.excluded.len(), 2);
    }
}
