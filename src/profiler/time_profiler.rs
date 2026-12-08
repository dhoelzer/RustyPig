//! `profiler/time_profiler.h` (31 L, md5 `3a652c8a3619efd6142301cf4e41aa0f` @ `fe29cbe7403a`)
//! rides the time profiler: the C `show_time_profiler_stats` and `print_time_profiler_stats` free functions.
//!
//! The C header (h:25-27) declares two free functions: `show_time_profiler_stats` (h:27) and
//! `print_time_profiler_stats` (h:28). The C implementations are not landed (the Rust face
//! rides no-op stubs). The C `ProfilerNodeMap` is landed (the Rust face rides a raw pointer
//! for simplicity), the C `TimeProfilerConfig` is not landed (the Rust face folds it as a raw
//! pointer), and the C `ControlConn` is not landed (the Rust face folds it as a raw pointer).

/// The C `show_time_profiler_stats` free function (h:27).
///
/// The C function takes a `ProfilerNodeMap&`, a `TimeProfilerConfig&`, and an optional
/// `ControlConn*`. The Rust face rides a no-op stub with the node map as a raw pointer,
/// the config as a raw pointer, and the control connection as a raw pointer (the C implementation
/// is not landed).
pub fn show_time_profiler_stats(
    _nodes: *mut std::ffi::c_void,
    _config: *mut std::ffi::c_void,
) {
    // The C `show_time_profiler_stats(nodes, config)` rides as a no-op
    // (the Rust posture — the C implementation is not landed).
}

/// The C `print_time_profiler_stats` free function (h:28).
///
/// The C function takes a `ProfilerNodeMap&`, a `TimeProfilerConfig&`, and an optional
/// `ControlConn*`. The Rust face rides a no-op stub with the node map as a raw pointer,
/// the config as a raw pointer, and the control connection as a raw pointer (the C implementation
/// is not landed).
pub fn print_time_profiler_stats(
    _nodes: *mut std::ffi::c_void,
    _config: *mut std::ffi::c_void,
    _conn: *mut std::ffi::c_void,
) {
    // The C `print_time_profiler_stats(nodes, config, conn)` rides as a no-op
    // (the Rust posture — the C implementation is not landed).
}