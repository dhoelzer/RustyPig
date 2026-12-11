// stream_module - ported from stream/base/stream_module.h (241 L)
// Original: 241 lines, md5: 921778a2802d7a00563c3d150abebbcf @ fe29cbe7403a
//
// StreamModule - module for stream processing.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.

/// StreamModule - ground: stream/base/stream_module.h:30-45 (class StreamModule)
///
/// DEV: ground holds many static config members (hold_time, hs_timeout,
/// drop_stale_packets, etc.). Only hold_time is ported here (needed by
/// Stream::get_hold_time). The rest are deferred.
pub struct StreamModule {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

/// ground: static uint32_t hold_time = 1000 (stream_module.h:156)
/// Rust: thread-local static (ground uses a static member; Rust mirrors with
/// a thread_local! for parity with ground's per-thread semantics).
thread_local! {
    static HOLD_TIME: std::cell::Cell<u32> = std::cell::Cell::new(1000);
}

impl StreamModule {
    /// ground: StreamModule() { } (stream_module.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }

    /// ground: static uint32_t get_hold_time() { return hold_time; }
    /// (stream_module.cc:501-502)
    pub fn get_hold_time() -> u32 {
        HOLD_TIME.with(|v| v.get())
    }

    /// ground: set_hold_time setter (stream_module.cc - config parse leg)
    pub fn set_hold_time(ms: u32) {
        HOLD_TIME.with(|v| v.set(ms));
    }
}

impl Default for StreamModule {
    fn default() -> Self {
        Self::new()
    }
}
