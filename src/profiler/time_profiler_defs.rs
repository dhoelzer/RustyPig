//! `profiler/time_profiler_defs.h` (168 L, md5 `689345258eb372e4bc90991513cfcc8d` @ `fe29cbe7403a`)
//! rides the time profiler definitions: the C `TimeProfilerConfig` struct, the C
//! `snort::TimeProfilerStats` struct with inline operators, and the C `snort::TimeContext`
//! and `snort::TimeExclude` classes.
//!
//! The C `TimeProfilerConfig` struct (h:26-38) carries an `enum Sort` (SORT_NONE, SORT_CHECKS,
//! SORT_AVG_CHECK, SORT_TOTAL_TIME) with a `sort` field defaulting to SORT_TOTAL_TIME, plus
//! `show`, `count`, and `max_depth` fields. The C `snort::TimeProfilerStats` struct (h:42-80)
//! carries `elapsed`, `checks`, and `ref_count` fields with `update`/`reset`/`is_active`/
//! `enter`/`exit` methods, three `constexpr` ctors, and free operators `==`/`!=`/`+=`. The
//! C `snort::TimeContext` class (h:93-137) measures elapsed time via a `Stopwatch<SnortClock>`
//! and updates stats on destruction. The C `snort::TimeExclude` class (h:139-158) excludes
//! a sub-time from stats on destruction. The C `Stopwatch<SnortClock>` and `hr_duration` are
//! unlanded (the Rust face folds them as raw pointers).

/// The C `TimeProfilerConfig::Sort` enum (h:28-33).
///
/// The C enum defaults to SORT_TOTAL_TIME (h:34).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    SORT_NONE = 0,
    SORT_CHECKS,
    SORT_AVG_CHECK,
    SORT_TOTAL_TIME,
}

/// The C `TimeProfilerConfig` struct (h:26-38).
///
/// The `sort` field (h:34) defaults to `Sort::SORT_TOTAL_TIME`. The `show` (h:36), `count`
/// (h:37), and `max_depth` (h:38) fields ride their C defaults.
#[derive(Debug, Clone)]
pub struct TimeProfilerConfig {
    /// The C `sort` field (h:34) — defaults to SORT_TOTAL_TIME.
    pub sort: Sort,
    /// The C `show` field (h:36).
    pub show: bool,
    /// The C `count` field (h:37).
    pub count: u32,
    /// The C `max_depth` field (h:38).
    pub max_depth: i32,
}

impl Default for TimeProfilerConfig {
    fn default() -> Self {
        Self {
            sort: Sort::SORT_TOTAL_TIME,
            show: false,
            count: 0,
            max_depth: -1,
        }
    }
}

/// The C `snort::TimeProfilerStats` struct (h:42-80).
///
/// The C struct carries `elapsed` (h:44), `checks` (h:45), and `ref_count` (h:46) fields
/// with `update`/`reset`/`is_active`/`enter`/`exit` methods (h:60-71) and three `constexpr`
/// ctors (h:73-80). The C `hr_duration` is unlanded (the Rust face folds it as a raw
/// pointer). The C `mutable unsigned int ref_count` (h:46) rides `pub ref_count: u32`.
#[derive(Debug, Clone)]
pub struct TimeProfilerStats {
    /// The C `elapsed` field (h:44) — `hr_duration` folded as raw pointer.
    pub elapsed: *mut std::ffi::c_void,
    /// The C `checks` field (h:45).
    pub checks: u64,
    /// The C `ref_count` field (h:46) — `mutable unsigned int`.
    pub ref_count: u32,
}

impl TimeProfilerStats {
    /// The C `TimeProfilerStats(hr_duration, uint64_t, unsigned int)` ctor (h:79-80).
    pub fn new(elapsed: *mut std::ffi::c_void, checks: u64, ref_count: u32) -> Self {
        Self { elapsed, checks, ref_count }
    }

    /// The C `TimeProfilerStats::update` method (h:60-61).
    pub fn update(&mut self, _delta: *mut std::ffi::c_void) {
        // The C `elapsed += delta; ++checks;` — the C `hr_duration` is unlanded.
        self.checks += 1;
    }

    /// The C `TimeProfilerStats::reset` method (h:63-64).
    pub fn reset(&mut self) {
        // The C `elapsed = 0_ticks; checks = 0;` — the C `hr_duration` is unlanded.
        self.checks = 0;
    }

    /// The C `TimeProfilerStats::is_active` method (h:66-67).
    pub fn is_active(&self) -> bool {
        // The C `(elapsed > CLOCK_ZERO) || checks` — the C `hr_duration` is unlanded.
        self.checks != 0
    }

    /// The C `TimeProfilerStats::enter` method (h:69-70).
    pub fn enter(&mut self) -> bool {
        let old = self.ref_count;
        self.ref_count += 1;
        old == 0
    }

    /// The C `TimeProfilerStats::exit` method (h:71).
    pub fn exit(&mut self) -> bool {
        self.ref_count -= 1;
        self.ref_count == 0
    }
}

impl Default for TimeProfilerStats {
    fn default() -> Self {
        Self {
            elapsed: std::ptr::null_mut(),
            checks: 0,
            ref_count: 0,
        }
    }
}

impl PartialEq for TimeProfilerStats {
    fn eq(&self, other: &Self) -> bool {
        // The C `operator==` (h:82-83): `(lhs.elapsed == rhs.elapsed) && (lhs.checks == rhs.checks)`.
        self.elapsed == other.elapsed && self.checks == other.checks
    }
}

impl std::ops::AddAssign for TimeProfilerStats {
    fn add_assign(&mut self, rhs: Self) {
        // The C `operator+=` (h:88-92): `lhs.elapsed += rhs.elapsed; lhs.checks += rhs.checks;`.
        // The C `hr_duration` addition is unlanded.
        self.checks += rhs.checks;
    }
}

/// The C `snort::TimeContext` class (h:93-137).
///
/// Measures elapsed time via a `Stopwatch<SnortClock>` and updates stats on destruction.
/// The C `Stopwatch<SnortClock>` is unlanded (the Rust face folds it as a raw pointer).
/// The C copy ctor is not declared (the Rust face rides a Drop-only face).
pub struct TimeContext<'a> {
    /// The C `stats` field (h:127) — reference to `TimeProfilerStats`.
    stats: &'a mut TimeProfilerStats,
    /// The C `sw` field (h:128) — `Stopwatch<SnortClock>` folded as raw pointer.
    _sw: *mut std::ffi::c_void,
    /// The C `stopped_once` field (h:129).
    stopped_once: bool,
}

impl<'a> TimeContext<'a> {
    /// The C `TimeContext(TimeProfilerStats&)` ctor (h:95-100).
    pub fn new(stats: &'a mut TimeProfilerStats) -> Self {
        // The C `if (stats.is_enabled() and stats.enter()) sw.start();` — the C
        // `is_enabled` is unlanded (the Rust face rides a no-op).
        stats.enter();
        Self { stats, _sw: std::ptr::null_mut(), stopped_once: false }
    }

    /// The C `TimeContext::stop` method (h:109-120).
    pub fn stop(&mut self) {
        // The C `if (!stats.is_enabled() or stopped_once) return;` — the C
        // `is_enabled` is unlanded (the Rust face rides a no-op).
        if self.stopped_once {
            return;
        }
        self.stopped_once = true;
        // The C `if (stats.exit()) stats.update(sw.get());` — the C `sw.get()` is unlanded.
        if self.stats.exit() {
            self.stats.update(std::ptr::null_mut());
        }
    }

    /// The C `TimeContext::active` method (h:124-125).
    pub fn active(&self) -> bool {
        !self.stopped_once
    }
}

impl<'a> Drop for TimeContext<'a> {
    fn drop(&mut self) {
        // The C destructor (h:102-106): `if (stats.is_enabled()) stop();`.
        self.stop();
    }
}

/// The C `snort::TimeExclude` class (h:139-158).
///
/// Excludes a sub-time from stats on destruction. The C copy ctor and assignment are
/// deleted (h:144-145) — the Rust face rides a Drop-only face. The C `TimeContext` is
/// unlanded (the Rust face folds it as a raw pointer).
#[allow(dead_code)]
pub struct TimeExclude<'a> {
    /// The C `stats` field (h:150) — reference to `TimeProfilerStats`.
    stats: &'a mut TimeProfilerStats,
    /// The C `tmp` field (h:151) — `TimeProfilerStats` folded as raw pointer.
    _tmp: *mut std::ffi::c_void,
    /// The C `ctx` field (h:152) — `TimeContext` folded as raw pointer.
    _ctx: *mut std::ffi::c_void,
}

impl<'a> TimeExclude<'a> {
    /// The C `TimeExclude(TimeProfilerStats&)` ctor (h:141-143).
    pub fn new(stats: &'a mut TimeProfilerStats) -> Self {
        // The C `stats(stats), ctx(tmp)` — the C `tmp` and `ctx` are unlanded.
        Self { stats, _tmp: std::ptr::null_mut(), _ctx: std::ptr::null_mut() }
    }
}

impl<'a> Drop for TimeExclude<'a> {
    fn drop(&mut self) {
        // The C destructor (h:147-154): `if (!TimeProfilerStats::is_enabled()) return; ctx.stop(); stats.elapsed -= tmp.elapsed;`.
        // The C `is_enabled`, `ctx.stop()`, and `stats.elapsed -= tmp.elapsed` are unlanded.
    }
}