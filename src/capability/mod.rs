//! Capability model: what each AP and this AC can do, and how that maps to an
//! SSID experience tier.
//!
//! Copyright (c) 2026  Wang Jian
//!
//! AP-side facts come from the embedded product data (`data/roaming_caps.txt`);
//! AC-side implementation is compiled in. Keeping the layers apart lets an AP's
//! default-on behaviour survive a release that has not wired an AC push path.
//! This module never encodes vendor wire elements.

pub mod ac;
pub mod explain;
pub mod features;
pub mod planner;
pub mod registry;
pub mod tier;

// Only the types other modules import through this façade; everything else is
// reached through its own module so no re-export goes unused.
pub use explain::ReasonCode;
pub use features::DeviceCaps;
pub use registry::FeatureRegistry;
