//! `mitigator/mitigator_module.h` (81 L, md5 `cb155e77b073ab446480ce98d9ad20a1`).
//!
//! Mitigator module.
//! Ground: `/opt/data/snort3-src/src/mitigator/mitigator_module.h`.
//!
//! Deviations:
//! - The C `MitigatorModule` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `MitigatorModule` (mitigator_module.h:25-77).
/// Mitigator module.
pub struct MitigatorModule {
    // Stub: C integration point.
}
