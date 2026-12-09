// stream_log - ported from stream/stream_log.h (47 L)
// Original: 47 lines, md5: 70fb619510f6aff892db6c2dbc43b080 @ fe29cbe7403a
//
// Stream logging - log stream reassembly events.
//
// Deviations (documented):
// - ground uses TextLog; the Rust port uses the existing TextLog.

use crate::log::text_log::TextLog;

/// StreamLog trait - ground: stream_log.h:30-45 (class StreamLog)
pub trait StreamLog {
    /// ground: virtual void log(Stream* stream, const uint8_t* data, uint32_t len) = 0; (stream_log.h:35)
    fn log(&mut self, _stream: &mut crate::stream::stream::Stream, _data: *const u8, _len: u32);

    /// ground: virtual void reset() = 0; (stream_log.h:37)
    fn reset(&mut self);
}
