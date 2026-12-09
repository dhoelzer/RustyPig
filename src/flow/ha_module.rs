//! `flow/ha_module.h` (103 L, md5 `03d853135e89e413725e746e8fd768d5`).
//!
//! The high availability module interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/ha_module.h`.
//!
//! Deviations:
//! - The C `HighAvailabilityModule`, `HAReloadTuner`, `HighAvailabilityConfig`, `HAStats` classes — the Rust landing integrates these into this module.
//! - `Module`, `ReloadSwapper` — folded as raw pointers or omitted per the KD sections.
//! - `min_session_lifetime`, `min_sync_interval` — folded as raw pointer or omitted.

use std::os::raw::c_void;

/// `HighAvailabilityConfig` (ha_module.h:48-70).
#[derive(Default)]
pub struct HighAvailabilityConfig {
    pub enabled: bool,
    pub ports: *mut c_void,  // Ports configuration
    pub min_session_lifetime: [i64; 2],  // timeval { tv_sec, tv_usec }
    pub min_sync_interval: [i64; 2],  // timeval { tv_sec, tv_usec }
}

/// `HighAvailabilityModule` (ha_module.h:72-90).
#[derive(Default)]
pub struct HighAvailabilityModule {
    pub config: HighAvailabilityConfig,
}

impl HighAvailabilityModule {
    /// `init` (ha_module.h:75-80).
    pub fn init(&mut self) -> bool {
        // Stub: C integration point.
        true
    }

    /// `shutdown` (ha_module.h:85-90).
    pub fn shutdown(&mut self) {
        // Stub: C integration point.
    }
}
