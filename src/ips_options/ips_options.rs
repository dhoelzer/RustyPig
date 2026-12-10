//! `ips_options/ips_options.h` (26 L, md5 `fe4022f5f4d26f870439d3c99703755c`).
//!
//! IPS options loader.
//! Ground: `/opt/data/snort3-src/src/ips_options/ips_options.h`.
//!
//! Deviations:
//! - The C face is a single function `void load_ips_options();` (ips_options.h:23) —
//!   there is NO `IpsOptions` struct in the ground header; the Rust landing
//!   documents the face and leaves the loader body left-open.

/// `load_ips_options` (ips_options.h:23).
///
/// # Safety
/// C integration point — the loader body is NOT yet ported.
pub unsafe fn load_ips_options() {
    // Stub: C integration point.
}