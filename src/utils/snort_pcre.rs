//! `utils/snort_pcre.h` (31 L, md5 `f0fddf81f0ce48314f294460c1d60303`).
//!
//! Snort PCRE.
//! Ground: `/opt/data/snort3-src/src/utils/snort_pcre.h`.
//!
//! Deviations:
//! - The C `SnortPcre` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `SnortPcre` (snort_pcre.h:25-30).
/// Snort PCRE.
pub struct SnortPcre {
    // Stub: C integration point.
}
