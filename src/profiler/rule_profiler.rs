//! `profiler/rule_profiler.h` (116 L, md5 `bc60819c3a471842533dc1ae9a72f837` @ `fe29cbe7403a`)
//! rides the rule profiler: the C free functions and the C `rule_stats` namespace
//! with its `View` struct.
//!
//! The C free functions (h:40-45) ride Rust free functions: `prepare_rule_profiler_stats`
//! (h:40), `print_rule_profiler_stats` (h:41-42), `show_rule_profiler_stats` (h:43),
//! `reset_rule_profiler_stats` (h:44), and `reset_thread_rule_profiler_stats` (h:45).
//! The C `namespace rule_stats` (h:47-115) rides a Rust module with a `View`
//! struct (h:50-113) that has `state` and `sig_info` members (h:52-53),
//! accessor methods for elapsed time (h:55-61), checks/matches (h:64-70),
//! alerts/timeouts/suspends (h:73-79), averages (h:90-96), `rule_time_per`
//! (h:99), and a constructor from `OtnState` + optional `SigInfo*` (h:106-113).
//!
//! The C `View` ctor (h:106-113) takes an `OtnState&` and optional `SigInfo*`;
//! the Rust face rides a `new` that constructs the View from an `OtnState`
//! (the C reference rides as a pointer-as-integer, `0` = null) and an optional
//! `SigInfo` (the C pointer rides as a pointer-as-integer, `None` = null).
//! The C accessor methods ride Rust methods that return the underlying data
//! (the C `OtnState` is not a landed Rust type, so the Rust face rides the
//! accessors as stubs).
//!
//! The C free functions ride Rust free functions that are stubs (the C
//! implementations are not landed; the Rust face rides the function signatures).

use super::rule_profiler_defs::{OutType, RuleProfilerConfig};

/// The C `prepare_rule_profiler_stats` free function (h:40).
/// The Rust face rides a stub (the C implementation is not landed).
pub fn prepare_rule_profiler_stats(_nodes: &mut Vec<usize>, _stats: &mut Vec<(usize, usize)>, _count: u32) {
}

/// The C `print_rule_profiler_stats` free function (h:41-42).
/// The Rust face rides a stub (the C implementation is not landed).
pub fn print_rule_profiler_stats(
    _config: &RuleProfilerConfig,
    _stats: &[(usize, usize)],
    _conn: Option<usize>,
    _out_type: OutType,
) {
}

/// The C `show_rule_profiler_stats` free function (h:43).
/// The Rust face rides a stub (the C implementation is not landed).
pub fn show_rule_profiler_stats(_config: &RuleProfilerConfig) {
}

/// The C `reset_rule_profiler_stats` free function (h:44).
/// The Rust face rides a stub (the C implementation is not landed).
pub fn reset_rule_profiler_stats() {
}

/// The C `reset_thread_rule_profiler_stats` free function (h:45).
/// The Rust face rides a stub (the C implementation is not landed).
pub fn reset_thread_rule_profiler_stats(_nodes: &mut Vec<usize>, _count: u32) {
}

/// The C `namespace rule_stats` (h:47-115).
/// The Rust face rides a module with a `View` struct.
pub mod rule_stats {
    /// The C `View` struct (h:50-113).
    ///
    /// The C struct has `state` and `sig_info` members (h:52-53), accessor
    /// methods for elapsed time, checks, matches, alerts, timeouts, suspends,
    /// and a constructor from `OtnState` + optional `SigInfo*` (h:106-113).
    /// The Rust face rides a struct with the `state` and `sig_info` slots
    /// (the C `OtnState` and `SigInfo` are not landed Rust types, so the Rust
    /// face rides them as pointer-as-integer slots).
    pub struct View {
        /// The C `OtnState state` member (h:52).
        /// The C reference rides as a pointer-as-integer (`usize`, `0` = null).
        pub state: usize,
        /// The C `SigInfo sig_info` member (h:53).
        /// The C struct rides as a pointer-as-integer (`usize`, `0` = null).
        pub sig_info: usize,
    }

    impl View {
        /// The C ctor (h:106-113): `View(const OtnState& otn_state, const SigInfo* si = nullptr) :
        /// state(otn_state) { if ( si ) sig_info = *si; }`.
        /// The Rust face rides a `new` that constructs the View from an
        /// `OtnState` (the C reference rides as a pointer-as-integer, `0` =
        /// null) and an optional `SigInfo` (the C pointer rides as a
        /// pointer-as-integer, `None` = null).
        pub fn new(otn_state: usize, si: Option<usize>) -> Self {
            Self {
                state: otn_state,
                sig_info: si.unwrap_or(0),
            }
        }

        /// The C `elapsed()` (h:55-56): returns `state.elapsed`.
        pub fn elapsed(&self) -> usize {
            // The C `state.elapsed` rides as a stub (the OtnState is not
            // a landed Rust type).
            0
        }

        /// The C `elapsed_match()` (h:58-59): returns `state.elapsed_match`.
        pub fn elapsed_match(&self) -> usize {
            // The C `state.elapsed_match` rides as a stub (the OtnState is
            // not a landed Rust type).
            0
        }

        /// The C `elapsed_no_match()` (h:61-62): returns `elapsed() - elapsed_match()`.
        pub fn elapsed_no_match(&self) -> usize {
            self.elapsed().wrapping_sub(self.elapsed_match())
        }

        /// The C `checks()` (h:64-65): returns `state.checks`.
        pub fn checks(&self) -> u64 {
            // The C `state.checks` rides as a stub (the OtnState is not
            // a landed Rust type).
            0
        }

        /// The C `matches()` (h:67-68): returns `state.matches`.
        pub fn matches(&self) -> u64 {
            // The C `state.matches` rides as a stub (the OtnState is not
            // a landed Rust type).
            0
        }

        /// The C `no_matches()` (h:70-71): returns `checks() - matches()`.
        pub fn no_matches(&self) -> u64 {
            self.checks().wrapping_sub(self.matches())
        }

        /// The C `alerts()` (h:73-74): returns `state.alerts`.
        pub fn alerts(&self) -> u64 {
            // The C `state.alerts` rides as a stub (the OtnState is not
            // a landed Rust type).
            0
        }

        /// The C `timeouts()` (h:76-77): returns `state.latency_timeouts`.
        pub fn timeouts(&self) -> u64 {
            // The C `state.latency_timeouts` rides as a stub (the OtnState
            // is not a landed Rust type).
            0
        }

        /// The C `suspends()` (h:79-80): returns `state.latency_suspends`.
        pub fn suspends(&self) -> u64 {
            // The C `state.latency_suspends` rides as a stub (the OtnState
            // is not a landed Rust type).
            0
        }

        /// The C `time_per(hr_duration d, uint64_t v)` (h:82-88): returns
        /// `CLOCK_ZERO` if `v == 0`, else `hr_duration(d / v)`.
        pub fn time_per(d: usize, v: u64) -> usize {
            if v == 0 {
                0 // CLOCK_ZERO
            } else {
                d / (v as usize)
            }
        }

        /// The C `avg_match()` (h:90-91): returns `time_per(elapsed_match(), matches())`.
        pub fn avg_match(&self) -> usize {
            Self::time_per(self.elapsed_match(), self.matches())
        }

        /// The C `avg_no_match()` (h:93-94): returns `time_per(elapsed_no_match(), no_matches())`.
        pub fn avg_no_match(&self) -> usize {
            Self::time_per(self.elapsed_no_match(), self.no_matches())
        }

        /// The C `avg_check()` (h:96-97): returns `time_per(elapsed(), checks())`.
        pub fn avg_check(&self) -> usize {
            Self::time_per(self.elapsed(), self.checks())
        }

        /// The C `rule_time_per(double total_time_usec)` (h:99-103): returns
        /// `100.0` if `total_time_usec < 1.`, else `clock_usecs(TO_USECS(elapsed())) / total_time_usec * 100`.
        pub fn rule_time_per(&self, _total_time_usec: f64) -> f64 {
            // The C `clock_usecs(TO_USECS(elapsed()))` rides as a stub
            // (the OtnState is not a landed Rust type).
            100.0
        }
    }
}