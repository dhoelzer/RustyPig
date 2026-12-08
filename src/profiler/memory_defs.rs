//! `profiler/memory_defs.h` (111 L, md5 `4ee6bf7baedad60a686048bb94efd983` @ `fe29cbe7403a`)
//! rides the memory definitions: the C `MemoryStats` and `MemoryTracker` structs.
//!
//! The C `MemoryStats` struct (h:25-54) carries four `uint64_t` counters (allocs,
//! deallocs, allocated, deallocated) with update/reset/equality/inequality/add/add-assign
//! operators and a `constexpr` two-arg ctor. The C `MemoryTracker` struct (h:88-100) wraps a
//! `MemoryStats stats` member with reset/update_allocs/update_deallocs methods and a
//! `constexpr` one-arg ctor. The C operators ride Rust `PartialEq`/`Ne`/`Add`/`AddAssign`
//! impls and the `operator bool()` rides an `is_set()` method (the C `reset()` at h:56-62,
//! `operator==` at h:64-70, `operator+` at h:72-81, and `operator+=` at h:83-89 are all
//! inline in the header and ride live).

/// The C `MemoryStats` struct (h:25-54).
///
/// Four `uint64_t` counters ride as Rust `u64` fields. The `operator bool()`
/// (h:42-43) rides `is_set()`. The arithmetic operators ride `Add`/`AddAssign`.
#[derive(Debug, Clone, Copy)]
pub struct MemoryStats {
    /// The C `allocs` counter (h:27).
    pub allocs: u64,
    /// The C `deallocs` counter (h:28).
    pub deallocs: u64,
    /// The C `allocated` counter (h:29).
    pub allocated: u64,
    /// The C `deallocated` counter (h:30).
    pub deallocated: u64,
}

impl MemoryStats {
    /// The C `constexpr MemoryStats()` ctor (h:45-46) — all zeros.
    pub fn zero() -> Self {
        Self { allocs: 0, deallocs: 0, allocated: 0, deallocated: 0 }
    }

    /// The C `constexpr MemoryStats(uint64_t a, uint64_t d, uint64_t ab, uint64_t db)` ctor (h:48-49).
    pub const fn new(allocs: u64, deallocs: u64, allocated: u64, deallocated: u64) -> Self {
        Self { allocs, deallocs, allocated, deallocated }
    }

    /// The C `update_allocs(size_t n)` method (h:32-33).
    pub fn update_allocs(&mut self, n: usize) {
        self.allocs += 1;
        self.allocated += n as u64;
    }

    /// The C `update_deallocs(size_t n)` method (h:35-36).
    pub fn update_deallocs(&mut self, n: usize) {
        self.deallocs += 1;
        self.deallocated += n as u64;
    }

    /// The C `reset()` method (inline at h:56-62).
    pub fn reset(&mut self) {
        self.allocs = 0;
        self.deallocs = 0;
        self.allocated = 0;
        self.deallocated = 0;
    }

    /// The C `operator bool()` (h:42-43): `return allocs || allocated`.
    pub fn is_set(&self) -> bool {
        self.allocs != 0 || self.allocated != 0
    }
}

impl Default for MemoryStats {
    fn default() -> Self {
        Self::zero()
    }
}

/// The C `MemoryStats::operator+` (inline at h:72-81).
impl std::ops::Add for MemoryStats {
    type Output = MemoryStats;
    fn add(self, rhs: MemoryStats) -> MemoryStats {
        MemoryStats {
            allocs: self.allocs + rhs.allocs,
            deallocs: self.deallocs + rhs.deallocs,
            allocated: self.allocated + rhs.allocated,
            deallocated: self.deallocated + rhs.deallocated,
        }
    }
}

/// The C `MemoryStats::operator+=` (inline at h:83-89).
impl std::ops::AddAssign for MemoryStats {
    fn add_assign(&mut self, rhs: MemoryStats) {
        self.allocs += rhs.allocs;
        self.deallocs += rhs.deallocs;
        self.allocated += rhs.allocated;
        self.deallocated += rhs.deallocated;
    }
}

/// The C `MemoryStats::operator!=` (inline at h:41).
impl PartialEq<MemoryStats> for MemoryStats {
    fn eq(&self, rhs: &MemoryStats) -> bool {
        self.allocs == rhs.allocs
            && self.deallocs == rhs.deallocs
            && self.allocated == rhs.allocated
            && self.deallocated == rhs.deallocated
    }
}

/// The C `MemoryTracker` struct (h:88-100).
///
/// Wraps a `MemoryStats stats` member with reset/update_allocs/update_deallocs
/// methods and a `constexpr` one-arg ctor (h:98-99).
#[derive(Debug, Clone, Copy)]
pub struct MemoryTracker {
    /// The C `stats` member (h:90).
    pub stats: MemoryStats,
}

impl MemoryTracker {
    /// The C `constexpr MemoryTracker() = default` ctor (h:98).
    pub fn new() -> Self {
        Self { stats: MemoryStats::zero() }
    }

    /// The C `constexpr MemoryTracker(const MemoryStats &stats)` ctor (h:99).
    pub const fn with_stats(stats: MemoryStats) -> Self {
        Self { stats }
    }

    /// The C `reset()` method (h:92-93).
    pub fn reset(&mut self) {
        self.stats.reset();
    }

    /// The C `update_allocs(size_t n)` method (h:95-96).
    pub fn update_allocs(&mut self, n: usize) {
        self.stats.update_allocs(n);
    }

    /// The C `update_deallocs(size_t n)` method (h:98-99).
    pub fn update_deallocs(&mut self, n: usize) {
        self.stats.update_deallocs(n);
    }
}

impl Default for MemoryTracker {
    fn default() -> Self {
        Self::new()
    }
}