//! `host_tracker/host_tracker_module.h` (69 L, md5 `dd48a12028198679701954ad44d487fa`).
//!
//! Host tracker module.
//! Ground: `/opt/data/snort3-src/src/host_tracker/host_tracker_module.h`.
//!
//! Deviations:
//! - The C `HostTrackerModule` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `HostTrackerModule` (host_tracker_module.h:25-64).
/// Host tracker module.
pub struct HostTrackerModule {
    // Stub: C integration point.
}
