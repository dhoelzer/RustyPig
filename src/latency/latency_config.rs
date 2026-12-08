//! Literal port of latency/latency_config.h, packet_latency_config.h
//! and rule_latency_config.h — the row-115 config-data seat of the
//! NEW latency/ chapter. The three headers form ONE aggregate
//! (LatencyConfig holds PacketLatencyConfig and RuleLatencyConfig),
//! so they land together (the row-113 header-only precedent).
//!
//! Ground identity (both @ fe29cbe7403a):
//! - latency_config.h        40 L / 1385 B / md5 7ea04cecad07d319e70c05f6bbdd2aaa
//! - packet_latency_config.h 45 L / 1511 B / md5 507ad4cbffcdb5dd4498dbebd8f759be
//! - rule_latency_config.h   48 L / 1616 B / md5 00c9aaebc8fa7ca46625f23801fcdcae
//!
//! The ONLY type dependency is hr_duration (h time/clock_defs.h) — LANDED at
//! time/clock_defs.rs:21 (`pub type HrDuration = i64`) with CLOCK_ZERO at
//! time/clock_defs.rs:56. No wall blocks the data faces; they land VERBATIM.
//!
//! DEFERRED (walled, cited):
//! - `extern THREAD_LOCAL const snort::Trace* latency_trace`
//!   (latency_config.h:32, forward-decl :27-:30) — the snort::Trace type is
//!   NEVER landed (the memory_module.rs:192-:197 TraceToken posture): the
//!   store rides the bool-presence thread-local seat, the memory-module
//!   precedent.
//! - `#ifdef REG_TEST` arms (packet_latency_config.h:31-:33,:37-:40 and
//!   rule_latency_config.h:32-:34,:38-:41) — the reg-test define NEVER rides
//!   (the sfdaq.rs:642-:644 cite-never-land posture); the production arms
//!   land, the test arms stay cited.

use crate::time::clock_defs::{CLOCK_ZERO, HrDuration};

/// h packet_latency_config.h:26-:43 `struct PacketLatencyConfig`.
///
/// C NSDMI faces (:28-:30): `hr_duration max_time = CLOCK_ZERO`
/// (`CLOCK_ZERO` = `0_ticks` = 0, time/clock_defs.h:27/:41 ->
/// time/clock_defs.rs:56); `bool fastpath = false`;
/// `bool plugin_forced = false`.
#[derive(Clone, Copy, Debug)]
pub struct PacketLatencyConfig
{
    /// h:28 `hr_duration max_time = CLOCK_ZERO;`
    pub max_time: HrDuration,
    /// h:29 `bool fastpath = false;`
    pub fastpath: bool,
    /// h:30 `bool plugin_forced = false;`
    pub plugin_forced: bool,
}

impl Default for PacketLatencyConfig
{
    /// the C NSDMI block (:28-:30) — the three named defaults.
    fn default() -> PacketLatencyConfig {
        PacketLatencyConfig {
            max_time: CLOCK_ZERO,
            fastpath: false,
            plugin_forced: false,
        }
    }
}

impl PacketLatencyConfig
{
    /// h:35-:42 `bool enabled() const` — the PRODUCTION arm only:
    /// `return max_time > CLOCK_ZERO;`. The `#ifdef REG_TEST` arm
    /// (:31-:33 field, :37-:40 the early-true branch) NEVER rides
    /// (the sfdaq.rs:642-:644 cite-never-land posture; the reg-test
    /// define is absent from the harness config).
    pub fn enabled(&self) -> bool {
        self.max_time > CLOCK_ZERO
    }
}

/// h rule_latency_config.h:26-:46 `struct RuleLatencyConfig`.
///
/// C NSDMI faces (:28-:31): `hr_duration max_time = 0_ticks` (the
/// `0_ticks` user-defined literal, clock_defs.h:53-:54, value 0);
/// `bool suspend = false`; `unsigned suspend_threshold = 0`;
/// `hr_duration max_suspend_time = 0_ticks`.
#[derive(Clone, Copy, Debug)]
pub struct RuleLatencyConfig
{
    /// h:28 `hr_duration max_time = 0_ticks;`
    pub max_time: HrDuration,
    /// h:29 `bool suspend = false;`
    pub suspend: bool,
    /// h:30 `unsigned suspend_threshold = 0;` — C `unsigned` is
    /// 32-bit unsigned (the house unsigned seat, snort_types.h).
    pub suspend_threshold: u32,
    /// h:31 `hr_duration max_suspend_time = 0_ticks;`
    pub max_suspend_time: HrDuration,
}

impl Default for RuleLatencyConfig
{
    /// the C NSDMI block (:28-:31) — the four named defaults.
    fn default() -> RuleLatencyConfig {
        RuleLatencyConfig {
            max_time: 0,
            suspend: false,
            suspend_threshold: 0,
            max_suspend_time: 0,
        }
    }
}

impl RuleLatencyConfig
{
    /// h:36-:43 `bool enabled() const` — the PRODUCTION arm only:
    /// `return max_time > 0_ticks;`. The `#ifdef REG_TEST` arm
    /// (:32-:34 field, :38-:41 the early-true branch) NEVER rides.
    pub fn enabled(&self) -> bool {
        self.max_time > 0
    }

    /// h:45 `bool allow_reenable() const { return max_suspend_time >
    /// 0_ticks; }` — VERBATIM one-liner, no test arm.
    pub fn allow_reenable(&self) -> bool {
        self.max_suspend_time > 0
    }
}

/// h latency_config.h:34-:38 `struct LatencyConfig` — the aggregate of
/// the two config faces (NSDMI: both members default-construct).
#[derive(Clone, Copy, Debug, Default)]
pub struct LatencyConfig
{
    /// h:36 `PacketLatencyConfig packet_latency;`
    pub packet_latency: PacketLatencyConfig,
    /// h:37 `RuleLatencyConfig rule_latency;`
    pub rule_latency: RuleLatencyConfig,
}

// latency_config.h:32 `extern THREAD_LOCAL const snort::Trace*
// latency_trace;` — the snort::Trace type is NEVER landed (the
// memory_module.rs:192-:197 TraceToken posture); the store rides the
// bool-presence thread-local seat, the memory-module precedent.
std::thread_local! {
    static LATENCY_TRACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The bool-presence face of `latency_trace` (h:32). The Trace type is
/// walled, so only the presence store lands (the memory_module.rs:195-:198
/// precedent).
pub fn latency_trace_set() {
    LATENCY_TRACE.with(|t| t.set(true));
}

/// The bool-presence face of `latency_trace` (h:32).
pub fn latency_trace_present() -> bool {
    LATENCY_TRACE.with(|t| t.get())
}
