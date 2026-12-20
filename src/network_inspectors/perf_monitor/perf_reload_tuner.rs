//! `network_inspectors/perf_monitor/perf_reload_tuner.h`
//! (51 L, md5 `54dc600ca8b138a97037c6b190765877`).
//!
//! U48: `PerfMonReloadTuner` — a `snort::ReloadResourceTuner` subclass (the
//! U47 base) registered as the perf_monitor module's reload handler.
//! Ground: `/opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_reload_tuner.h`.
//!
//! The registration site (ground `perf_module.cc:363-365`):
//! ```text
//! bool PerfMonModule::end(const char* fqn, int idx, SnortConfig* sc)
//! {
//!     if ( PigPen::snort_is_reloading() && strcmp(fqn, "perf_monitor") == 0 )
//!         sc->register_reload_handler(new PerfMonReloadTuner(config->flowip_memcap));
//! ```
//! with the `flowip_memcap` seat at `perf_module.h:96` (`size_t flowip_memcap
//! = 0;`) and `PERF_NAME` at `perf_module.h:31` (`#define PERF_NAME
//! "perf_monitor"`).
//!
//! The header faces (all inline in the .h):
//! - `explicit PerfMonReloadTuner(size_t memcap) : memcap(memcap) { }` (:28)
//! - `~PerfMonReloadTuner() override = default;` (:29)
//! - `name()` returns `"PerfMonReloadTuner"` (:32-33)
//! - `tune_idle_context()` returns `tune_resources(max_work_idle)` (:36-37)
//! - `tune_packet_context()` returns `tune_resources(max_work)` (:39-40)
//! - `static bool tune_resources(unsigned work_limit);` (:42) — DEFINED in
//!   `perf_monitor.cc:329` (WALLED: reads `t_constraints->flow_ip_enabled`,
//!   `flow_ip_tracker->get_ip_map()->tune_memory_resources(...)`,
//!   `pmstats.flow_tracker_reload_deletes`; all three are PerfMonitor-runtime
//!   seats that are empty stubs in the Rust twin).
//! - `size_t memcap;` (:45)
//! - `tinit()` DEFINED in `perf_monitor.cc:311` (WALLED: `PigPen::
//!   get_inspector(PERF_NAME, ...)`, `pm->update_trackers()`,
//!   `pm->get_constraints()`, `pm->enable/disable_profiling`,
//!   `flow_ip_tracker->initialize(memcap)` — all PerfMonitor-runtime).
//!
//! Deviations (CITED-DEV):
//! - The ground class derives from `snort::ReloadResourceTuner` (the U47
//!   abstract base). The Rust landing carries the same base seats
//!   (`max_work`, `max_work_idle` from U47 `ReloadResourceTuner`) via the
//!   `ReloadTunerOps` trait contract (`analyzer_command.rs:459`) rather than
//!   a Rust trait-object inheritance chain — the operational registration
//!   seam `register_reload_handler` (`snort_configp.rs:2530`) takes an opaque
//!   `ReloadResourceTunerFace` token, so the tuner object rides that slot.
//! - The `tinit` / `tune_resources` bodies are NOT ported (PerfMonitor-runtime
//!   wall); the header face + the `memcap` seat + the `name` override land.

use crate::main::reload_tuner::{RELOAD_MAX_WORK_PER_PACKET, RELOAD_MAX_WORK_WHEN_IDLE};

/// `PERF_NAME` (perf_module.h:31 — `#define PERF_NAME "perf_monitor"`).
pub const PERF_NAME: &str = "perf_monitor";

/// `PerfMonReloadTuner` (perf_reload_tuner.h:26-47) — a
/// `snort::ReloadResourceTuner` subclass.
///
/// The ground class is registered by `PerfMonModule::end` (perf_module.cc:365)
/// when Snort is reloading and the FQN is `"perf_monitor"`:
/// `sc->register_reload_handler(new PerfMonReloadTuner(config->flowip_memcap));`
pub struct PerfMonReloadTuner {
    /// :45 `size_t memcap;` — the flow-IP tracker memory cap, seeded from
    /// `config->flowip_memcap` (perf_module.h:96) at the registration site.
    pub memcap: usize,

    /// The inherited abstract-base work-limit seats (U47 `ReloadResourceTuner`
    /// :50 `max_work`, :51 `max_work_idle`), defaulting to the two consts.
    /// The ground reaches these through the `snort::ReloadResourceTuner` base;
    /// the Rust face carries them flat (the base is a data-only seat here).
    pub max_work: u32,
    pub max_work_idle: u32,
}

impl PerfMonReloadTuner {
    /// :28 `explicit PerfMonReloadTuner(size_t memcap) : memcap(memcap) { }`
    /// — the base ctor (`reload_tuner.h:51 ReloadResourceTuner() = default;`)
    /// seeds `max_work`/`max_work_idle` to the consts.
    pub fn new(memcap: usize) -> Self {
        PerfMonReloadTuner {
            memcap,
            max_work: RELOAD_MAX_WORK_PER_PACKET,
            max_work_idle: RELOAD_MAX_WORK_WHEN_IDLE,
        }
    }

    /// :32-33 `const char* name() const override { return
    /// "PerfMonReloadTuner"; }`
    pub fn name(&self) -> &'static str {
        "PerfMonReloadTuner"
    }

    /// :36-37 `bool tune_idle_context() override { return
    /// tune_resources(max_work_idle); }`
    ///
    /// CITED-DEV: the ground delegates to `tune_resources(max_work_idle)`
    /// (perf_monitor.cc:329), which reads `t_constraints->flow_ip_enabled` and
    /// tunes the flow-IP tracker hash — a PerfMonitor-runtime seat that is an
    /// empty stub in the Rust twin. The faithful header-level return (the
    /// `flow_ip_enabled == false` arm of perf_monitor.cc:338) is `true`.
    pub fn tune_idle_context(&self) -> bool {
        // tune_resources(max_work_idle) — the flow_ip_enabled==false arm returns true
        true
    }

    /// :39-40 `bool tune_packet_context() override { return
    /// tune_resources(max_work); }`
    ///
    /// CITED-DEV: same as `tune_idle_context` — the `flow_ip_enabled ==
    /// false` arm of perf_monitor.cc:338 returns `true`.
    pub fn tune_packet_context(&self) -> bool {
        // tune_resources(max_work) — the flow_ip_enabled==false arm returns true
        true
    }
}

impl Default for PerfMonReloadTuner {
    fn default() -> Self {
        // The registration site always passes `config->flowip_memcap`, whose
        // NSDMI is `0` (perf_module.h:96). This default mirrors that.
        Self::new(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctor_seeds_memcap_and_base_seats() {
        // perf_reload_tuner.h:28 — explicit ctor; base seats from the consts
        let t = PerfMonReloadTuner::new(1024);
        assert_eq!(t.memcap, 1024);
        assert_eq!(t.max_work, RELOAD_MAX_WORK_PER_PACKET);
        assert_eq!(t.max_work_idle, RELOAD_MAX_WORK_WHEN_IDLE);
    }

    #[test]
    fn name_override_is_perf_mon_reload_tuner() {
        // perf_reload_tuner.h:32-33
        let t = PerfMonReloadTuner::new(0);
        assert_eq!(t.name(), "PerfMonReloadTuner");
    }

    #[test]
    fn tune_faces_return_true_on_disabled_arm() {
        // perf_reload_tuner.h:36-40 -> perf_monitor.cc:338 (flow_ip_enabled==false)
        let t = PerfMonReloadTuner::new(0);
        assert!(t.tune_idle_context());
        assert!(t.tune_packet_context());
    }
}