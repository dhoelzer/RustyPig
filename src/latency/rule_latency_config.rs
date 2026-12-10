// rule_latency_config.rs — Phase 1, Step 20 (row 1046).
// Ground: latency/rule_latency_config.h 48 L / 1616 B / md5 00c9aaebc8fa7ca46625f23801fcdcae.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// hr_duration is from time/clock_defs.h — we use a stub type

/// Clock zero (ground: 0_ticks).
pub const ZERO_TICKS: i64 = 0;

/// Rule latency config (ground: RuleLatencyConfig).
/// Note: This is a stub — the ground uses hr_duration from time/clock_defs.h.
#[derive(Debug, Clone)]
pub struct RuleLatencyConfig {
    pub max_time: i64,
    pub suspend: bool,
    pub suspend_threshold: u32,
    pub max_suspend_time: i64,
    #[cfg(feature = "reg_test")]
    pub test_timeout: bool,
}

impl RuleLatencyConfig {
    pub fn new() -> Self {
        Self {
            max_time: ZERO_TICKS,
            suspend: false,
            suspend_threshold: 0,
            max_suspend_time: ZERO_TICKS,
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
        self.max_time > ZERO_TICKS
    }

    pub fn allow_reenable(&self) -> bool {
        self.max_suspend_time > ZERO_TICKS
    }
}
