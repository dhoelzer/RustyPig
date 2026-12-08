//! `profiler/memory_profiler_active_context.h` (39 L, md5 `2f02b3c5d2b5df5007f0fd458bcb8987` @ `fe29cbe7403a`)
//! rides the memory profiler active context: the C `MemoryActiveContext` class.
//!
//! The C `MemoryActiveContext` class (h:25-34) inherits from `ActiveContext<MemoryTracker>` and
//! has two methods: `update_allocs` (h:27) and `update_deallocs` (h:30). The C class is not
//! landed (the Rust face rides a no-op stub). The C `THREAD_LOCAL MemoryActiveContext
//! mp_active_context` (h:36) is not landed (the Rust face folds it as a raw pointer).

/// The C `MemoryActiveContext` class (h:25-34).
///
/// The C class inherits from `ActiveContext<MemoryTracker>` and has two methods
/// that delegate to `get_default()`. The Rust face rides a struct with a `new`
/// ctor and no-op `update_allocs` / `update_deallocs` methods (the C implementation
/// is not landed).
#[allow(dead_code)]
pub struct MemoryActiveContext {
    /// The C `mp_active_context` THREAD_LOCAL (h:36) rides as a raw pointer.
    tracker: *mut std::ffi::c_void,
}

impl MemoryActiveContext {
    /// The C ctor (implicit, h:25-34).
    /// The Rust face rides a `new` that constructs the MemoryActiveContext with a null tracker.
    pub fn new() -> Self {
        Self {
            tracker: std::ptr::null_mut(),
        }
    }
}

impl Default for MemoryActiveContext {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryActiveContext {

    /// The C `update_allocs` method (h:27): `void update_allocs(size_t n)`.
    /// The Rust face rides an `update_allocs` that is a no-op (the C implementation is not landed).
    pub fn update_allocs(&self, _n: usize) {
        // The C `update_allocs(n)` rides as a no-op
        // (the Rust posture — the C implementation is not landed).
    }

    /// The C `update_deallocs` method (h:30): `void update_deallocs(size_t n)`.
    /// The Rust face rides an `update_deallocs` that is a no-op (the C implementation is not landed).
    pub fn update_deallocs(&self, _n: usize) {
        // The C `update_deallocs(n)` rides as a no-op
        // (the Rust posture — the C implementation is not landed).
    }
}