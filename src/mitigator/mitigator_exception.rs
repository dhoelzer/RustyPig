//! `mitigator/mitigator_exception.h` (46 L, md5 `63e028fc1710f9c9042c00b468999134`).
//!
//! Mitigator exception.
//! Ground: `/opt/data/snort3-src/src/mitigator/mitigator_exception.h`.
//!
//! Deviations:
//! - The C `MitigatorException` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `MitigatorException` (mitigator_exception.h:25-42).
/// Mitigator exception.
pub struct MitigatorException {
    // Stub: C integration point.
}
