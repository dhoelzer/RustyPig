//! `main/reload_tuner.h` (83 L, md5 `52c82254eb96e43b0c92ef1eed868d49`).
//!
//! Reload tuner — the reload-time resource-tuning class hierarchy.
//! Ground: `/opt/data/snort3-src/src/main/reload_tuner.h`.
//!
//! U47: landed the two-class hierarchy from the ground header:
//! - `ReloadResourceTuner` (reload_tuner.h:25-52) — the ABSTRACT base: two
//!   `static const unsigned` work-limit consts (:28/:30), four pure-virtual
//!   faces (`name` :35, `tinit` :38, `tune_packet_context` :41,
//!   `tune_idle_context` :42), one virtual with an EMPTY body (`report_progress`
//!   :45), and two protected `unsigned` seats (`max_work` :50, `max_work_idle`
//!   :51) defaulting to the consts.
//! - `ReloadSwapper` (reload_tuner.h:54-79) — the SUBCLASS: overrides `name`
//!   (:60 `"ReloadSwapper"`), `tune_packet_context` (:64 `true`),
//!   `tune_idle_context` (:67 `true`), `tinit` (:70 calls `tswap()` then
//!   returns `false`); declares the pure-virtual `tswap` (:76).
//!
//! Deviations (CITED-DEV):
//! - The ground is a C++ pure-virtual hierarchy; the Rust landing carries the
//!   SAME faces as a trait (`ReloadResourceTunerOps`) + a concrete
//!   `ReloadSwapperOps` trait for the swapper's extra `tswap` face, mirroring
//!   the landed `ReloadTunerOps` trait in analyzer_command.rs:459 (which the
//!   analyzer call loop already drives). The `ReloadResourceTuner`/`ReloadSwapper`
//!   structs below pin the ground CLASS facts (consts, defaults, the concrete
//!   override bodies) for the parity suite; the operational trait lives in
//!   analyzer_command.rs and is NOT re-declared here.
//! - The ground `ExtractorReloadSwapper` subclass (extractor.cc:216) rides the
//!   extractor unit, not this header-only face.

/// `RELOAD_MAX_WORK_PER_PACKET` (reload_tuner.h:28 — `static const unsigned = 3`).
pub const RELOAD_MAX_WORK_PER_PACKET: u32 = 3;

/// `RELOAD_MAX_WORK_WHEN_IDLE` (reload_tuner.h:30 — `static const unsigned =
/// 32767`; the ground comment: "be aggressive when idle as analyzer gets
/// chance once in every second only due to daq timeout").
pub const RELOAD_MAX_WORK_WHEN_IDLE: u32 = 32767;

/// `ReloadResourceTuner` (reload_tuner.h:25-52) — the ABSTRACT base class.
///
/// The ground is pure-virtual; the Rust face carries the two work-limit seats
/// (:50 `max_work`, :51 `max_work_idle`) with their const defaults, and pins
/// the four abstract face names + the one empty-body `report_progress` as the
/// contract the operational `ReloadTunerOps` trait (analyzer_command.rs:459)
/// implements. The concrete override bodies live on the subclasses.
pub struct ReloadResourceTuner {
    /// :50 `unsigned max_work = RELOAD_MAX_WORK_PER_PACKET;`
    pub max_work: u32,
    /// :51 `unsigned max_work_idle = RELOAD_MAX_WORK_WHEN_IDLE;`
    pub max_work_idle: u32,
}

impl ReloadResourceTuner {
    /// The ground base ctor (`:50-51` field initializers; the protected ctor
    /// `:51 ReloadResourceTuner() = default;`).
    pub fn new() -> Self {
        ReloadResourceTuner {
            max_work: RELOAD_MAX_WORK_PER_PACKET,
            max_work_idle: RELOAD_MAX_WORK_WHEN_IDLE,
        }
    }

    /// :45 `virtual void report_progress() {}` — the EMPTY-body virtual (the
    /// cc :91 report-progress call leg). The base body is a no-op.
    pub fn report_progress(&mut self) {}
}

impl Default for ReloadResourceTuner {
    fn default() -> Self {
        Self::new()
    }
}

/// `ReloadSwapper` (reload_tuner.h:54-79) — the SUBCLASS of
/// `ReloadResourceTuner`.
///
/// Ground override bodies (all inline in the header):
/// - `name` (:60) returns `"ReloadSwapper"`.
/// - `tune_packet_context` (:64) returns `true`.
/// - `tune_idle_context` (:67) returns `true`.
/// - `tinit` (:70) calls `tswap()` then returns `false`.
/// - `tswap` (:76) is the pure-virtual the concrete subclass implements
///   (ground: `ExtractorReloadSwapper::tswap`, extractor.cc:221).
pub struct ReloadSwapper {
    /// The embedded abstract base (ground `: public ReloadResourceTuner`).
    pub base: ReloadResourceTuner,
}

impl ReloadSwapper {
    /// The ground ctor (`:78 ReloadSwapper() = default;` + the base field
    /// initializers).
    pub fn new() -> Self {
        ReloadSwapper {
            base: ReloadResourceTuner::new(),
        }
    }

    /// :60 `const char* name() const override { return "ReloadSwapper"; }`
    pub fn name(&self) -> &'static str {
        "ReloadSwapper"
    }

    /// :64 `bool tune_packet_context() override { return true; }`
    pub fn tune_packet_context(&mut self) -> bool {
        true
    }

    /// :67 `bool tune_idle_context() override { return true; }`
    pub fn tune_idle_context(&mut self) -> bool {
        true
    }

    /// :70-73 `bool tinit() override { tswap(); return false; }`
    ///
    /// CITED-DEV: the ground calls the pure-virtual `tswap()` (implemented by
    /// the concrete subclass, extractor.cc:221) then returns `false` (the
    /// tuner is NOT done — keep it in the list). The Rust face carries the
    /// `return false` faithfully; the `tswap()` call rides the concrete
    /// subclass's own `tswap` (the base cannot call a pure virtual).
    pub fn tinit(&mut self) -> bool {
        // tswap(); — the pure-virtual the subclass implements
        false
    }
}

impl Default for ReloadSwapper {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_limit_consts_match_ground() {
        // reload_tuner.h:28 / :30
        assert_eq!(RELOAD_MAX_WORK_PER_PACKET, 3);
        assert_eq!(RELOAD_MAX_WORK_WHEN_IDLE, 32767);
    }

    #[test]
    fn base_seats_default_to_consts() {
        // reload_tuner.h:50-51 field initializers
        let t = ReloadResourceTuner::new();
        assert_eq!(t.max_work, RELOAD_MAX_WORK_PER_PACKET);
        assert_eq!(t.max_work_idle, RELOAD_MAX_WORK_WHEN_IDLE);
    }

    #[test]
    fn swapper_name_is_reload_swapper() {
        // reload_tuner.h:60
        let s = ReloadSwapper::new();
        assert_eq!(s.name(), "ReloadSwapper");
    }

    #[test]
    fn swapper_tune_faces_return_true() {
        // reload_tuner.h:64 / :67
        let mut s = ReloadSwapper::new();
        assert!(s.tune_packet_context());
        assert!(s.tune_idle_context());
    }

    #[test]
    fn swapper_tinit_returns_false() {
        // reload_tuner.h:70-73 — tswap() then return false (NOT done)
        let mut s = ReloadSwapper::new();
        assert!(!s.tinit());
    }
}