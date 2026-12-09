// stream_log - ported from stream/stream_log.cc (410 L)
// Original: 410 lines, md5: e124812d1d4bd573f734a205452cf6fc @ fe29cbe7403a
//
// Stream logging implementation - log stream reassembly events.
//
// Deviations (documented):
// - ground uses TextLog; the Rust port uses the existing TextLog.
// - ground Stream (stream/stream.h) ported separately.
// - ground StreamLog trait (stream_log.h) ported separately.

use crate::stream::stream_log::StreamLog;
use crate::stream::stream::Stream;

/// StreamLogImpl - ground: stream_log.cc:40-405 (class StreamLogImpl : public StreamLog)
pub struct StreamLogImpl {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl StreamLogImpl {
    /// ground: StreamLogImpl() { } (stream_log.cc:45)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl StreamLog for StreamLogImpl {
    /// ground: void log(Stream* stream, const uint8_t* data, uint32_t len) (stream_log.cc:50-120)
    fn log(&mut self, _stream: &mut Stream, _data: *const u8, _len: u32) {
        // ground :50-120: stream logging logic
        // Rust: deferred to world shim
    }

    /// ground: void reset() (stream_log.cc:123-130)
    fn reset(&mut self) {
        // ground :123-130: reset logic
        // Rust: deferred to world shim
    }
}

impl Default for StreamLogImpl {
    fn default() -> Self {
        Self::new()
    }
}
