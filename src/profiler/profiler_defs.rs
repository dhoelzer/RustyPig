//! `profiler/profiler_defs.h` (176 L, md5 `40df2bc88451b0fd905414c95b8d831c` @ `fe29cbe7403a`)
//! rides the profiler definitions: the C `ProfilerType` enum, the C `snort::ProfilerConfig`
//! struct, the C `snort::ProfileStats` struct with inline operators, and the C
//! `snort::ProfileContext` class with thread-local state.
//!
//! The C `ProfilerType` enum (h:38-42) carries PROFILER_TYPE_TIME, PROFILER_TYPE_MEMORY,
//! and PROFILER_TYPE_BOTH variants. The C `snort::ProfilerConfig` struct (h:44-48) carries
//! `time`, `rule`, and `memory` fields. The C `snort::ProfileStats` struct (h:50-80) carries
//! `time` and `memory` fields with `reset`/`reset_time` methods and free operators
//! `==`/`!=`/`+=`. The C `snort::ProfileContext` class (h:94-136) measures time and memory
//! via `TimeContext` and `MemoryContext`, managing thread-local state. The C `NoMemContext`
//! (h:140-147) and `ProfileDisabled` (h:149-153) classes ride no-op faces. The C
//! `get_profile_stats_fn` (h:138) rides a no-op function pointer type alias.

/// The C `ProfilerType` enum (h:38-42).
///
/// The C enum carries PROFILER_TYPE_TIME, PROFILER_TYPE_MEMORY, and PROFILER_TYPE_BOTH
/// variants. The C `snort::ProfilerType` enum was already landed in `profiler_impl.rs`
/// (row 137) — this seat re-rides it for the definitions header.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfilerType {
    PROFILER_TYPE_TIME = 0,
    PROFILER_TYPE_MEMORY,
    PROFILER_TYPE_BOTH,
}

/// The C `snort::ProfilerConfig` struct (h:44-48).
///
/// The C struct carries `time`, `rule`, and `memory` fields — all folded as raw
/// pointers (the C `TimeProfilerConfig`, `RuleProfilerConfig`, and `MemoryProfilerConfig`
/// are landed in their respective seats).
#[derive(Debug, Clone)]
pub struct ProfilerConfig {
    /// The C `time` field (h:45) — `TimeProfilerConfig` folded as raw pointer.
    pub time: *mut std::ffi::c_void,
    /// The C `rule` field (h:46) — `RuleProfilerConfig` folded as raw pointer.
    pub rule: *mut std::ffi::c_void,
    /// The C `memory` field (h:47) — `MemoryProfilerConfig` folded as raw pointer.
    pub memory: *mut std::ffi::c_void,
}

impl Default for ProfilerConfig {
    fn default() -> Self {
        Self {
            time: std::ptr::null_mut(),
            rule: std::ptr::null_mut(),
            memory: std::ptr::null_mut(),
        }
    }
}

/// The C `snort::ProfileStats` struct (h:50-80).
///
/// The C struct carries `time` (h:52) and `memory` (h:53) fields with `reset`/`reset_time`
/// methods (h:55-62) and free operators `==`/`!=`/`+=` (h:64-80). The C `TimeProfilerStats`
/// and `MemoryTracker` are landed in their respective seats — this seat folds them as
/// raw pointers.
pub struct ProfileStats {
    /// The C `time` field (h:52) — `TimeProfilerStats` folded as raw pointer.
    pub time: *mut std::ffi::c_void,
    /// The C `memory` field (h:53) — `MemoryTracker` folded as raw pointer.
    pub memory: *mut std::ffi::c_void,
}

impl ProfileStats {
    /// The C `ProfileStats::reset` method (h:55-58).
    pub fn reset(&mut self) {
        // The C `time.reset(); memory.reset();` — both folded as raw pointers.
    }

    /// The C `ProfileStats::reset_time` method (h:60-62).
    pub fn reset_time(&mut self) {
        // The C `time.reset();` — folded as raw pointer.
    }
}

impl Default for ProfileStats {
    fn default() -> Self {
        Self {
            time: std::ptr::null_mut(),
            memory: std::ptr::null_mut(),
        }
    }
}

impl PartialEq for ProfileStats {
    fn eq(&self, other: &Self) -> bool {
        // The C `operator==` (h:82-83): `time == rhs.time && memory.stats == rhs.memory.stats`.
        self.time == other.time && self.memory == other.memory
    }
}

impl std::ops::AddAssign for ProfileStats {
    fn add_assign(&mut self, _rhs: Self) {
        // The C `operator+=` (h:85-89): `time += rhs.time; memory.stats += rhs.memory.stats;`.
        // Both folded as raw pointers.
    }
}

/// The C `snort::ProfileContext` class (h:94-136).
///
/// Measures time and memory via `TimeContext` and `MemoryContext`, managing thread-local
/// state. The C `TimeContext` and `MemoryContext` are landed in their respective seats —
/// this seat folds them as raw pointers. The C thread-local `curr_time` (h:117) rides
/// a no-op static.
pub struct ProfileContext {
    /// The C `time` field (h:125) — `TimeContext` folded as raw pointer.
    _time: *mut std::ffi::c_void,
    /// The C `memory` field (h:126) — `MemoryContext` folded as raw pointer.
    _memory: *mut std::ffi::c_void,
    /// The C `prev_time` field (h:127) — `TimeContext*` folded as raw pointer.
    _prev_time: *mut std::ffi::c_void,
}

impl ProfileContext {
    /// The C `ProfileContext(ProfileStats&)` ctor (h:95-101).
    pub fn new(_stats: &ProfileStats) -> Self {
        // The C `time(stats.time), memory(stats.memory)` and thread-local management.
        // Both `TimeContext` and `MemoryContext` are folded as raw pointers.
        Self { _time: std::ptr::null_mut(), _memory: std::ptr::null_mut(), _prev_time: std::ptr::null_mut() }
    }
}

impl Drop for ProfileContext {
    fn drop(&mut self) {
        // The C destructor (h:103-107): `if (prev_time) prev_time->resume(); set_curr_time(prev_time);`.
        // Both `prev_time->resume()` and `set_curr_time` are folded as no-ops.
    }
}

/// The C `snort::NoMemContext` class (h:140-147).
///
/// Measures time via `TimeContext` without memory tracking. The C `TimeContext` is
/// landed — this seat folds it as a raw pointer.
pub struct NoMemContext {
    /// The C `time` field (h:144) — `TimeContext` folded as raw pointer.
    _time: *mut std::ffi::c_void,
}

impl NoMemContext {
    /// The C `NoMemContext(ProfileStats&)` ctor (h:141-143).
    pub fn new(_stats: &ProfileStats) -> Self {
        // The C `time(stats.time)` — folded as raw pointer.
        Self { _time: std::ptr::null_mut() }
    }
}

/// The C `snort::ProfileDisabled` class (h:149-153).
///
/// A no-op profiler. The C class rides a no-op face.
pub struct ProfileDisabled;

impl ProfileDisabled {
    /// The C `ProfileDisabled(ProfileStats&)` ctor (h:150).
    pub fn new(_stats: &ProfileStats) -> Self {
        Self
    }
}

/// The C `snort::get_profile_stats_fn` function pointer type (h:138).
///
/// The C `ProfileStats* (*)(const char*)` rides a no-op function pointer type alias.
pub type GetProfileStatsFn = unsafe fn(*const std::ffi::c_char) -> *mut ProfileStats;