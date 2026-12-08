//! `profiler/memory_profiler_defs.h` (72 L, md5 `0b66567d2118f7e39bf03fbd27c57fa3` @ `fe29cbe7403a`)
//! rides the memory profiler definitions: the C `MemoryProfilerConfig` struct and the C
//! `snort::MemoryContext` and `snort::MemoryExclude` classes.
//!
//! The C `MemoryProfilerConfig` struct (h:26-37) carries an `enum Sort` (SORT_NONE,
//! SORT_ALLOCATIONS, SORT_TOTAL_USED, SORT_AVG_ALLOCATION) with a `sort` field defaulting to
//! SORT_TOTAL_USED, plus `show`, `count`, `max_depth`, and `dump_file_size` fields. The C
//! `snort::MemoryContext` class (h:42-52) saves a `MemoryTracker*` and restores it on
//! destruction. The C `snort::MemoryExclude` class (h:54-64) does the same for exclusion.
//! The C `MemoryTracker` is forward-declared (h:24) and not landed (the Rust face folds it
//! as a raw pointer).

/// The C `MemoryProfilerConfig::Sort` enum (h:28-33).
///
/// The C enum defaults to SORT_TOTAL_USED (h:34).
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    SORT_NONE,
    SORT_ALLOCATIONS,
    SORT_TOTAL_USED,
    SORT_AVG_ALLOCATION,
}

/// The C `MemoryProfilerConfig` struct (h:26-37).
///
/// The `sort` field (h:34) defaults to `Sort::SORT_TOTAL_USED`. The `show` (h:36), `count`
/// (h:37), `max_depth` (h:38), and `dump_file_size` (h:39) fields ride their C defaults.
#[derive(Debug, Clone)]
pub struct MemoryProfilerConfig {
    /// The C `sort` field (h:34) — defaults to SORT_TOTAL_USED.
    pub sort: Sort,
    /// The C `show` field (h:36).
    pub show: bool,
    /// The C `count` field (h:37).
    pub count: u32,
    /// The C `max_depth` field (h:38).
    pub max_depth: i32,
    /// The C `dump_file_size` field (h:39).
    pub dump_file_size: u64,
}

impl Default for MemoryProfilerConfig {
    fn default() -> Self {
        Self {
            sort: Sort::SORT_TOTAL_USED,
            show: false,
            count: 0,
            max_depth: -1,
            dump_file_size: 0,
        }
    }
}

/// The C `snort::MemoryContext` class (h:42-52).
///
/// Saves a `MemoryTracker*` on construction and restores it on destruction. The C
/// `MemoryTracker` is forward-declared (h:24) and not landed (the Rust face folds it as a
/// raw pointer). The C copy ctor and assignment are deleted (h:47-48) — the Rust face rides
/// a Drop-only face.
#[allow(dead_code)]
pub struct MemoryContext {
    /// The C `saved` field (h:51) — the saved `MemoryTracker*`.
    tracker: *mut std::ffi::c_void,
}

impl MemoryContext {
    /// The C `MemoryContext(MemoryTracker&)` ctor (h:45).
    pub fn new(tracker: *mut std::ffi::c_void) -> Self {
        Self { tracker }
    }
}

impl Drop for MemoryContext {
    fn drop(&mut self) {
        // The C destructor (h:46) restores the saved tracker.
        // The Rust face rides a no-op (the C implementation is not landed).
    }
}

/// The C `snort::MemoryExclude` class (h:54-64).
///
/// Saves a `MemoryTracker*` on construction and restores it on destruction. The C
/// `MemoryTracker` is forward-declared (h:24) and not landed (the Rust face folds it as a
/// raw pointer). The C copy ctor and assignment are deleted (h:59-60) — the Rust face rides
/// a Drop-only face.
#[allow(dead_code)]
pub struct MemoryExclude {
    /// The C `saved` field (h:63) — the saved `MemoryTracker*`.
    tracker: *mut std::ffi::c_void,
}

impl MemoryExclude {
    /// The C `MemoryExclude()` ctor (h:57).
    pub fn new(tracker: *mut std::ffi::c_void) -> Self {
        Self { tracker }
    }
}

impl Drop for MemoryExclude {
    fn drop(&mut self) {
        // The C destructor (h:58) restores the saved tracker.
        // The Rust face rides a no-op (the C implementation is not landed).
    }
}