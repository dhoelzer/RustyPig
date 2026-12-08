//! `profiler/memory_context.h` (33 L, md5 `c2a63cec0262ff36382d92dc73bc8096` @ `fe29cbe7403a`)
//! rides the memory context: the C `MemoryProfiler` class.
//!
//! The C `MemoryProfiler` class (h:27-30) has a single static method
//! `consolidate_fallthrough_stats` (h:29). The C class is not landed (the Rust
//! face rides a no-op stub).

/// The C `MemoryProfiler` class (h:27-30).
///
/// The C class has a single static method `consolidate_fallthrough_stats`
/// (h:29). The Rust face rides a struct with a `new` ctor and a
/// `consolidate_fallthrough_stats` method that is a no-op (the C implementation
/// is not landed).
pub struct MemoryProfiler;

impl MemoryProfiler {
    /// The C ctor (implicit, h:27-30).
    /// The Rust face rides a `new` that constructs the MemoryProfiler.
    pub fn new() -> Self {
        Self
    }
}

impl Default for MemoryProfiler {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryProfiler {

    /// The C `consolidate_fallthrough_stats` method (h:29): `static void consolidate_fallthrough_stats()`.
    /// The Rust face rides a `consolidate_fallthrough_stats` that is a no-op (the C implementation is not landed).
    pub fn consolidate_fallthrough_stats(&self) {
        // The C `consolidate_fallthrough_stats()` rides as a no-op
        // (the Rust posture — the C implementation is not landed).
    }
}