// packet_latency_config.rs — Phase 1, Step 18 (row 1044).
// Ground: latency/packet_latency_config.h 45 L / 1511 B / md5 507ad4cbffcdb5dd4498dbebd8f759be.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// hr_duration is from time/clock_defs.h — we use a stub type

/// Clock zero (ground: CLOCK_ZERO).
pub const CLOCK_ZERO: i64 = 0;

/// Packet latency config (ground: PacketLatencyConfig).
/// Note: This is a stub — the ground uses hr_duration from time/clock_defs.h.
#[derive(Debug, Clone)]
pub struct PacketLatencyConfig {
    pub max_time: i64,
    pub fastpath: bool,
    pub plugin_forced: bool,
    #[cfg(feature = "reg_test")]
    pub test_timeout: bool,
}

impl PacketLatencyConfig {
    pub fn new() -> Self {
        Self {
            max_time: CLOCK_ZERO,
            fastpath: false,
            plugin_forced: false,
            #[cfg(feature = "reg_test")]
            test_timeout: false,
        }
    }

    pub fn enabled(&self) -> bool {
        #[cfg(feature = "reg_test")]
        {
            if self.test_timeout {
                return true;
            }
        }
        self.max_time > CLOCK_ZERO
    }
}
