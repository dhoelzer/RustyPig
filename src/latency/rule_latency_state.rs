//! Literal port of latency/rule_latency_state.h (45 L / 1467 B / md5
//! 95a19d7d344c77fa86f0bd9c30b32e76, @ fe29cbe7403a) — the row-119
//! rule-latency state seat of the latency/ chapter (rows 115-118 landed
//! the config triple + GID/SID + stats struct + wrapper traits).
//!
//! Ground identity (@ fe29cbe7403a):
//! - rule_latency_state.h  45 L / 1467 B / md5 95a19d7d344c77fa86f0bd9c30b32e76
//!
//! VERBATIM faces: `struct RuleLatencyState` (:26-:43) — `hr_time
//! suspend_time {}`, `unsigned timeouts = 0`, `bool suspended = false`,
//! plus `enable()` (:32-:36, resets timeouts + suspended) and
//! `suspend(hr_time cur_time)` (:38-:42, stamps suspend_time + sets
//! suspended). Dependency: `hr_time` LANDED at time/clock_defs.rs :24
//! (`pub type HrTime = i64`). Users: rule_latency.cc :41/:620 +
//! detection_options.h :53/:170/:177 (both LEFT-OPEN with their own
//! rows — the seat lands the struct shape only).
//!
//! DEVIATIONS:
//! * `hr_time suspend_time {}` rides Rust value-init (the landed
//!   HrTime = i64 zero-inits to 0, matching C++ `{ }` value-init of a
//!   time_point; deviation note recorded in KD).
//! * `unsigned timeouts` rides u32 (the house unsigned mapping).

use crate::time::clock_defs::HrTime;

/// :26-:43 `struct RuleLatencyState` — per-instance latency state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleLatencyState
{
    pub suspend_time: HrTime,
    pub timeouts: u32,
    pub suspended: bool,
}

impl Default for RuleLatencyState
{
    /// C aggregate: `suspend_time {}` (zero), `timeouts = 0`,
    /// `suspended = false`.
    fn default() -> Self
    {
        RuleLatencyState { suspend_time: 0, timeouts: 0, suspended: false }
    }
}

impl RuleLatencyState
{
    /// :32-:36 `enable()` — reset the timeout count and clear suspend.
    pub fn enable(&mut self)
    {
        self.timeouts = 0;
        self.suspended = false;
    }

    /// :38-:42 `suspend(hr_time cur_time)` — stamp the suspend time.
    pub fn suspend(&mut self, cur_time: HrTime)
    {
        self.suspend_time = cur_time;
        self.suspended = true;
    }
}
