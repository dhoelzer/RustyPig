//! `helpers/sigsafe.h` (49 L, md5 `fde3245aa3a1b1e88d4cb2e3205ad3cb`).
//!
//! Signal-safe helpers.
//! Ground: `/opt/data/snort3-src/src/helpers/sigsafe.h`.
//!
//! Deviations:
//! - The C `SigSafe` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `SigSafe` (sigsafe.h:25-45).
/// Signal-safe helpers.
pub struct SigSafe {
    // Stub: C integration point.
}
