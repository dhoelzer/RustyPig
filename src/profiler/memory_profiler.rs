//! `profiler/memory_profiler.h` (29 L, md5 `5c4987a57b7b4086890a858906961258` @ `fe29cbe7403a`)
//! rides the memory profiler free function: the C `show_memory_profiler_stats` declaration.
//!
//! The C header (h:27) declares the free function
//! `void show_memory_profiler_stats(ProfilerNodeMap&, const MemoryProfilerConfig&)`. The C
//! `ProfilerNodeMap` is forward-declared (h:23) and `MemoryProfilerConfig` is
//! forward-declared (h:24); the C implementation is not landed. The Rust face rides a
//! no-op free function with raw-pointer presence slots.

/// The C `show_memory_profiler_stats` free function (h:27).
///
/// Takes a `ProfilerNodeMap&` (forward-declared at h:23) and a
/// `const MemoryProfilerConfig&` (forward-declared at h:24). The C `ProfilerNodeMap` and
/// `MemoryProfilerConfig` are unlanded (the Rust face folds both as raw pointers). The C
/// implementation is not landed — the Rust face rides a no-op.
///
/// The C `MemoryProfiler` class rides `src/profiler/memory_context.rs` (row 140) — the
/// C `memory_profiler.h` header declares only this free function.
pub fn show_memory_profiler_stats(
    _nodes: *mut std::ffi::c_void,
    _config: *mut std::ffi::c_void,
) {
    // The C implementation is not landed.
}