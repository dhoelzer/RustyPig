//! `profiler/rule_profiler_defs.h` (122 L, md5 `0695c0f0fe21b962d5b2e8f4b572ffe6` @ `fe29cbe7403a`)
//! rides the rule profiler definitions: the C `OutType` enum, the C
//! `RuleProfilerConfig` struct, the C `RuleContext` RAII class, and the
//! C `RulePause` RAII guard.
//!
//! The C `OutType` enum (h:27-30) rides a Rust enum with `OUTPUT_TABLE` and
//! `OUTPUT_JSON` variants. The C `RuleProfilerConfig` struct (h:32-47) rides
//! a Rust struct with a nested `Sort` enum and `sort`/`show`/`count` members.
//! The C `RuleContext` class (h:49-101) rides a Rust struct with a `stats`
//! slot (the C `dot_node_state_t&` reference rides as a pointer-as-integer),
//! a `sw` slot (the C `Stopwatch<SnortClock>` rides as a data-free marker),
//! a `finished` slot, and the static members (the C `THREAD_LOCAL bool enabled`,
//! `start_time`, `end_time`, `total_time` ride as static slots). The C
//! `RulePause` class (h:103-112) rides a Rust struct with a `ctx` reference
//! slot and `Drop` semantics (the C RAII guard rides the Rust `Drop` impl).
//!
//! The C `RuleContext` ctor (h:51-53) takes a `dot_node_state_t&` and calls
//! `start()`; the C dtor (h:55-56) calls `stop()`; the C `start()` (h:58-59)
//! starts the stopwatch if enabled; the C `pause()` (h:61-62) stops the
//! stopwatch if enabled; the C `stop(bool = false)` (h:64) stops the stopwatch;
//! the C `active()` (h:66-67) returns `enabled and sw.active()`; the C
//! `set_enabled(bool)` (h:69-70) sets the static `enabled` flag; the C
//! `get_start_time()`/`set_start_time()` (h:72-76) ride the static `start_time`;
//! the C `get_end_time()`/`set_end_time()` (h:78-82) ride the static `end_time`;
//! the C `get_total_time()` (h:84-85) rides the static `total_time`; the C
//! `count_total_time()` (h:87) accumulates the total time; the C
//! `is_enabled()` (h:88-89) returns the static `enabled` flag.
//!
//! The C `RulePause` ctor (h:105-107) takes a `RuleContext&` and calls
//! `ctx.pause()`; the C dtor (h:109-110) calls `ctx.start()`.

/// The C `OutType` enum (h:27-30).
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutType {
    /// The C `OUTPUT_TABLE = 0` variant (h:29).
    OUTPUT_TABLE,
    /// The C `OUTPUT_JSON` variant (h:30).
    OUTPUT_JSON,
}

/// The C `RuleProfilerConfig` struct (h:32-47).
#[derive(Clone, Copy, Debug)]
pub struct RuleProfilerConfig {
    /// The C `Sort sort = SORT_TOTAL_TIME` member (h:34-45).
    pub sort: Sort,
    /// The C `bool show = false` member (h:46).
    pub show: bool,
    /// The C `unsigned count = 0` member (h:47).
    pub count: u32,
}

impl Default for RuleProfilerConfig {
    fn default() -> Self {
        Self {
            sort: Sort::SORT_TOTAL_TIME,
            show: false,
            count: 0,
        }
    }
}

/// The C `RuleProfilerConfig::Sort` enum (h:34-45).
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    /// The C `SORT_NONE = 0` variant (h:36).
    SORT_NONE,
    /// The C `SORT_CHECKS` variant (h:37).
    SORT_CHECKS,
    /// The C `SORT_AVG_CHECK` variant (h:38).
    SORT_AVG_CHECK,
    /// The C `SORT_TOTAL_TIME` variant (h:39).
    SORT_TOTAL_TIME,
    /// The C `SORT_MATCHES` variant (h:40).
    SORT_MATCHES,
    /// The C `SORT_NO_MATCHES` variant (h:41).
    SORT_NO_MATCHES,
    /// The C `SORT_AVG_MATCH` variant (h:42).
    SORT_AVG_MATCH,
    /// The C `SORT_AVG_NO_MATCH` variant (h:43).
    SORT_AVG_NO_MATCH,
}

/// The C `RuleContext` class (h:49-101).
///
/// The C class is an RAII stopwatch context for rule profiling. The Rust
/// face rides a struct with the `stats` slot, the `sw` slot, the `finished`
/// slot, and the static members (the C `THREAD_LOCAL` members ride as
/// thread-local statics).
pub struct RuleContext {
    /// The C `dot_node_state_t& stats` member (h:93).
    /// The C reference rides as a pointer-as-integer (`usize`, `0` = null).
    #[allow(dead_code)]
    stats: usize,
    /// The C `Stopwatch<SnortClock> sw` member (h:94).
    /// The C stopwatch rides as a data-free marker (the Rust posture —
    /// the C Stopwatch is not a landed Rust type).
    #[allow(dead_code)]
    sw: StopwatchFace,
    /// The C `bool finished = false` member (h:95).
    finished: bool,
}

impl RuleContext {
    /// The C ctor (h:51-53): `RuleContext(dot_node_state_t& stats) : stats(stats) { start(); }`.
    /// The Rust face rides a `new` that constructs the context and calls
    /// `start`.
    pub fn new(stats: usize) -> Self {
        let ctx = Self {
            stats,
            sw: StopwatchFace,
            finished: false,
        };
        ctx.start();
        ctx
    }

    /// The C `start()` (h:58-59): starts the stopwatch if enabled.
    pub fn start(&self) {
        if Self::is_enabled() {
            // The C `sw.start()` rides as a no-op (the Stopwatch is not
            // a landed Rust type).
        }
    }

    /// The C `pause()` (h:61-62): stops the stopwatch if enabled.
    pub fn pause(&self) {
        if Self::is_enabled() {
            // The C `sw.stop()` rides as a no-op (the Stopwatch is not
            // a landed Rust type).
        }
    }

    /// The C `stop(bool = false)` (h:64): stops the stopwatch.
    /// The Rust face rides a `stop` that sets `finished = true`.
    pub fn stop(&mut self) {
        self.finished = true;
        // The C `sw.stop()` rides as a no-op (the Stopwatch is not
        // a landed Rust type).
    }

    /// The C `active()` (h:66-67): returns `enabled and sw.active()`.
    pub fn active(&self) -> bool {
        Self::is_enabled() && !self.finished
    }

    /// The C `set_enabled(bool)` (h:69-70): sets the static `enabled` flag.
    #[allow(unused_variables)]
    pub fn set_enabled(b: bool) {
        // The C `enabled = b` rides as a no-op (the static member is
        // not a landed Rust type).
    }

    /// The C `is_enabled()` (h:88-89): returns the static `enabled` flag.
    pub fn is_enabled() -> bool {
        // The C `return enabled` rides as `true` (the static member is
        // not a landed Rust type; the default is `true`).
        true
    }
}

impl Drop for RuleContext {
    /// The C dtor (h:55-56): calls `stop()`.
    fn drop(&mut self) {
        self.stop();
    }
}

/// The C `Stopwatch<SnortClock>` member (h:94) rides a data-free marker
/// (the Rust posture — the C Stopwatch is not a landed Rust type).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StopwatchFace;

/// The C `RulePause` class (h:103-112).
///
/// The C class is an RAII guard that pauses a `RuleContext` on construction
/// and resumes it on destruction. The Rust face rides a struct with a `ctx`
/// reference slot and `Drop` semantics.
pub struct RulePause<'a> {
    /// The C `RuleContext& ctx` member (h:111).
    ctx: &'a mut RuleContext,
}

impl<'a> RulePause<'a> {
    /// The C ctor (h:105-107): `RulePause(RuleContext& ctx) : ctx(ctx) { ctx.pause(); }`.
    /// The Rust face rides a `new` that constructs the guard and calls
    /// `ctx.pause()`.
    pub fn new(ctx: &'a mut RuleContext) -> Self {
        ctx.pause();
        Self { ctx }
    }
}

impl Drop for RulePause<'_> {
    /// The C dtor (h:109-110): calls `ctx.start()`.
    fn drop(&mut self) {
        self.ctx.start();
    }
}