//! AP-side feature registry keyed by (vendor, model, version).
//!
//! Copyright (c) 2026  Wang Jian
//!
//! The table is authored in `data/roaming_caps.txt`, embedded into the binary
//! and imported into `product_features` on initialization (tests may supply
//! their own text). Lookup is most-specific-first, so a version-specific row
//! overrides a model wildcard. A missing row means the product is
//! *uncharacterized* for that feature, not "unsupported"; uncharacterized is
//! not FIT-proven.

use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use rusqlite::params;

use super::features::{DeviceCaps, Feature, FeatureSet, SupportLevel};
use crate::db::Db;

/// Embedded adaptation data. See `data/roaming_caps.txt` for the format and
/// the FIT-mode usability standard.
pub const ROAMING_CAPS_TEXT: &str = include_str!("../../data/roaming_caps.txt");

/// One parsed registry row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureRow {
    pub vendor: String,
    pub model: String,
    pub version: String,
    pub feature: Feature,
    pub level: SupportLevel,
    pub evidence: String,
    pub notes: String,
}

/// Parse the embedded text: `vendor | model | version | feature | level |
/// evidence | notes`, one record per line. Blank lines and `#` comments are
/// skipped; the notes field may itself contain `|`.
pub fn parse_features(text: &str) -> Result<Vec<FeatureRow>> {
    let mut out = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.splitn(7, '|').map(str::trim).collect();
        if f.len() < 7 {
            anyhow::bail!(
                "capability row line {}: expected 7 '|'-separated fields, got {}",
                n + 1,
                f.len()
            );
        }
        let feature = Feature::from_str(f[3])
            .ok_or_else(|| anyhow!("capability row line {}: unknown feature '{}'", n + 1, f[3]))?;
        let level = SupportLevel::from_str(f[4])
            .ok_or_else(|| anyhow!("capability row line {}: unknown level '{}'", n + 1, f[4]))?;
        out.push(FeatureRow {
            vendor: f[0].to_string(),
            model: f[1].to_string(),
            version: f[2].to_string(),
            feature,
            level,
            evidence: f[5].to_string(),
            notes: f[6].to_string(),
        });
    }
    Ok(out)
}

/// Loaded registry, used by the planner.
#[derive(Debug, Clone, Default)]
pub struct FeatureRegistry {
    rows: Vec<FeatureRow>,
}

impl FeatureRegistry {
    /// Parse a registry from text; used by the tests to run on fixtures.
    #[cfg(test)]
    pub fn from_text(text: &str) -> Result<Self> {
        Ok(FeatureRegistry {
            rows: parse_features(text)?,
        })
    }

    /// Load the registry from the `product_features` table.
    pub fn from_db(db: &Db) -> Result<Self> {
        let conn = db.lock();
        let mut stmt = conn.prepare(
            "SELECT vendor,model,version,feature,level,evidence,notes FROM product_features",
        )?;
        let raw: Vec<(String, String, String, String, String, String, String)> = stmt
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        drop(conn);
        let mut rows = Vec::with_capacity(raw.len());
        for (vendor, model, version, feature, level, evidence, notes) in raw {
            rows.push(FeatureRow {
                vendor,
                model,
                version,
                feature: Feature::from_str(&feature)
                    .ok_or_else(|| anyhow!("unknown feature '{feature}' in product_features"))?,
                level: SupportLevel::from_str(&level)
                    .ok_or_else(|| anyhow!("unknown level '{level}' in product_features"))?,
                evidence,
                notes,
            });
        }
        Ok(FeatureRegistry { rows })
    }

    /// Resolve a device to its effective AP-side capability set.
    ///
    /// Lookup order is exact `(vendor, model, version)` → `(vendor, model, "")`
    /// → `(vendor, "", "")`; the most specific row wins per feature. An empty
    /// result means uncharacterized.
    pub fn caps_for(&self, vendor: &str, model: &str, version: &str) -> DeviceCaps {
        let vendor_key = norm(vendor);
        let mut matched: Vec<(u8, &FeatureRow)> = Vec::new();
        for row in &self.rows {
            if norm(&row.vendor) != vendor_key {
                continue;
            }
            if !model_matches(&row.model, model) {
                continue;
            }
            if !version_matches(&row.version, version) {
                continue;
            }
            let specificity =
                u8::from(!row.model.is_empty()) * 2 + u8::from(!row.version.is_empty());
            matched.push((specificity, row));
        }
        // Most specific first; a feature already filled by a more specific row
        // is not overwritten by a wildcard row.
        matched.sort_by_key(|(specificity, _)| std::cmp::Reverse(*specificity));
        let mut features = FeatureSet::new();
        let mut evidence = BTreeMap::new();
        for (_, row) in matched {
            if features.get(row.feature).is_none() {
                features.insert(row.feature, row.level);
                let mut text = row.evidence.clone();
                if !row.notes.is_empty() {
                    if !text.is_empty() {
                        text.push_str("; ");
                    }
                    text.push_str(&row.notes);
                }
                if !text.is_empty() {
                    evidence.insert(row.feature, text);
                }
            }
        }
        DeviceCaps {
            vendor: vendor.to_string(),
            model: model.to_string(),
            version: version.to_string(),
            features,
            evidence,
        }
    }
}

/// Lowercase, alphanumeric-only form used for vendor/model comparison.
fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Empty model is a wildcard. Otherwise the normalized actual model must contain
/// the normalized row token: a WTP reports its full marketing name
/// (`TL-7AP5100HI-PoE`) while the registry keys the model code (`7ap5100hi`),
/// and Ruijie reports `RG-AP1920` for the row `ap1920`. The reverse containment
/// is deliberately absent: it would match a shorter actual model against a longer
/// row (`AP19` matching `AP1920`).
pub(crate) fn model_matches(row: &str, actual: &str) -> bool {
    if row.is_empty() {
        return true;
    }
    let r = norm(row);
    !r.is_empty() && norm(actual).contains(&r)
}

fn version_matches(row: &str, actual: &str) -> bool {
    row.is_empty() || row.eq_ignore_ascii_case(actual.trim())
}

/// Insert helper used by the DB import.
pub fn insert_rows(conn: &rusqlite::Connection, rows: &[FeatureRow]) -> Result<()> {
    for r in rows {
        conn.execute(
            "INSERT INTO product_features
                (vendor,model,version,feature,level,evidence,notes)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                r.vendor,
                r.model,
                r.version,
                r.feature.as_str(),
                r.level.as_str(),
                r.evidence,
                r.notes
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "\
acme | ap-1 | | ft.psk | native | fixture |
acme | ap-1 | | btm.ap_local | requires_data_plane | fixture |
";

    #[test]
    fn parses_rows() {
        let rows = parse_features(FIXTURE).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].feature, Feature::FtPsk);
        assert_eq!(rows[1].level, SupportLevel::RequiresDataPlane);
    }

    #[test]
    fn embedded_data_uses_fit_levels() {
        let r = FeatureRegistry::from_text(ROAMING_CAPS_TEXT).unwrap();
        let ax60 = r.caps_for("h3c", "AX60", "");
        assert_eq!(
            ax60.level(Feature::SteerRssiKick),
            Some(SupportLevel::AcAssisted)
        );
        assert_eq!(
            ax60.level(Feature::SteerBandSteer),
            Some(SupportLevel::AcAssisted)
        );
        assert_eq!(ax60.level(Feature::FtPsk), Some(SupportLevel::AcAssisted));
        assert_eq!(
            ax60.level(Feature::RrmNeighborReport),
            Some(SupportLevel::ConfigOnly)
        );

        let ap1300 = r.caps_for("tplink", "AP1300GI", "");
        assert_eq!(ap1300.level(Feature::FtPsk), Some(SupportLevel::AcAssisted));
        assert_eq!(
            ap1300.level(Feature::FtEap),
            Some(SupportLevel::Unsupported)
        );
        assert_eq!(
            ap1300.level(Feature::PmfCapable),
            Some(SupportLevel::Unsupported)
        );

        let ap7 = r.caps_for("tplink", "7AP3602HI", "");
        assert_eq!(ap7.level(Feature::FtSae), Some(SupportLevel::Unsupported));
        assert_eq!(ap7.level(Feature::AkmSae), Some(SupportLevel::Unsupported));
        assert_eq!(
            ap7.level(Feature::PmfRequired),
            Some(SupportLevel::ConfigOnly)
        );
        assert_eq!(
            ap7.level(Feature::AkmFtEap),
            Some(SupportLevel::Unsupported)
        );
        // The 5100/5102 register the same dms capabilities; the full marketing
        // name reported by the WTP still matches the model code.
        let ap51 = r.caps_for("tp-link", "TL-7AP5100HI-PoE", "");
        assert_eq!(ap51.level(Feature::AkmEap), Some(SupportLevel::Native));
        assert_eq!(ap51.level(Feature::AkmSae), Some(SupportLevel::Unsupported));
        assert_eq!(
            ap51.level(Feature::PmfRequired),
            Some(SupportLevel::ConfigOnly)
        );
        let ap52 = r.caps_for("tp-link", "TL-7AP5102HI-PoE", "");
        assert_eq!(ap52.level(Feature::FtPsk), Some(SupportLevel::AcAssisted));
        assert_eq!(
            ap52.level(Feature::SteerBandSteer),
            Some(SupportLevel::Unsupported)
        );
    }

    #[test]
    fn embedded_huawei_caps_are_declared_and_effective() {
        let r = FeatureRegistry::from_text(ROAMING_CAPS_TEXT).unwrap();
        let hw = r.caps_for("huawei", "AirEngine 5773", "");
        // AP-side facts from the AirEngine firmware.
        assert_eq!(hw.level(Feature::AkmPsk), Some(SupportLevel::Native));
        assert_eq!(hw.level(Feature::AkmSae), Some(SupportLevel::Native));
        assert_eq!(hw.level(Feature::AkmEap), Some(SupportLevel::AcAssisted));
        assert_eq!(hw.level(Feature::CipherCcmp), Some(SupportLevel::Native));
        assert_eq!(hw.level(Feature::PmfRequired), Some(SupportLevel::Native));
        assert_eq!(
            hw.level(Feature::RrmNeighborReport),
            Some(SupportLevel::AcAssisted)
        );
        assert_eq!(hw.level(Feature::FtSae), Some(SupportLevel::Unsupported));

        // Effective: WLAN selectors work; WCTRL carries 11k/11v/11r and band
        // steering; unsupported details keep failing closed.
        assert_eq!(hw.effective(Feature::CipherCcmp), SupportLevel::Native);
        assert_eq!(hw.effective(Feature::AkmPsk), SupportLevel::Native);
        assert_eq!(hw.effective(Feature::AkmEap), SupportLevel::AcAssisted);
        assert_eq!(hw.effective(Feature::PmfRequired), SupportLevel::Native);
        assert_eq!(
            hw.effective(Feature::RrmNeighborReport),
            SupportLevel::AcAssisted
        );
        assert_eq!(hw.effective(Feature::BtmApLocal), SupportLevel::AcAssisted);
        assert_eq!(hw.effective(Feature::FtPsk), SupportLevel::AcAssisted);
        assert_eq!(hw.effective(Feature::PmkLocal), SupportLevel::AcAssisted);
        assert_eq!(
            hw.effective(Feature::SteerBandSteer),
            SupportLevel::AcAssisted
        );
        assert_eq!(
            hw.effective(Feature::CipherGcmp256),
            SupportLevel::Unsupported
        );
        assert_eq!(hw.effective(Feature::SecMab), SupportLevel::Unsupported);
        // AP-only facts ignore the AC side.
        assert_eq!(hw.effective(Feature::PmkNone), SupportLevel::Native);
    }

    #[test]
    fn lookup_is_case_and_prefix_insensitive() {
        let r = FeatureRegistry::from_text(FIXTURE).unwrap();
        assert_eq!(
            r.caps_for("ACME", "AP1", "").level(Feature::FtPsk),
            Some(SupportLevel::Native)
        );
        assert_eq!(
            r.caps_for("acme", "AP-1", "1.0").level(Feature::BtmApLocal),
            Some(SupportLevel::RequiresDataPlane)
        );
    }

    #[test]
    fn more_specific_rows_win() {
        let text = "\
v | | | ft.psk | native | wildcard |
v | m | | ft.psk | unsupported | model |
v | m | 1.0 | ft.psk | config_only | exact |
";
        let r = FeatureRegistry::from_text(text).unwrap();
        assert_eq!(
            r.caps_for("v", "m", "1.0").level(Feature::FtPsk),
            Some(SupportLevel::ConfigOnly)
        );
        assert_eq!(
            r.caps_for("v", "m", "2.0").level(Feature::FtPsk),
            Some(SupportLevel::Unsupported)
        );
        assert_eq!(
            r.caps_for("v", "other", "").level(Feature::FtPsk),
            Some(SupportLevel::Native)
        );
    }

    #[test]
    fn uncharacterized_product_is_empty() {
        assert!(!FeatureRegistry::default()
            .caps_for("nope", "none", "")
            .characterized());
    }

    #[test]
    fn bad_rows_are_rejected() {
        assert!(FeatureRegistry::from_text("v | m | | ft.nope | native | e | n\n").is_err());
        assert!(FeatureRegistry::from_text("v | m | | ft.psk | sometimes | e | n\n").is_err());
    }
}
