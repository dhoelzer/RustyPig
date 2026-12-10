//! `helpers/backtrace.h` (33 L, md5 `40d03cf1055239381cef7a7d4dbe757c`).
//!
//! Backtrace helpers.
//! Ground: `/opt/data/snort3-src/src/helpers/backtrace.h`.
//!
//! Deviations:
//! - The C `Backtrace` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `Backtrace` (backtrace.h:25-32).
/// Backtrace.
pub struct Backtrace {
    // Stub: C integration point.
}
