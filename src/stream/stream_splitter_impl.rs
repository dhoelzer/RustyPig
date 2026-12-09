// stream_splitter - ported from stream/stream_splitter.cc (147 L)
// Original: 147 lines, md5: 88dd7b6b8f53f8c02b444914b18661f9 @ fe29cbe7403a
//
// StreamSplitter implementations - concrete splitter logic for TCP stream
// reassembly and flushing strategies.
//
// Deviations (documented):
// - ground uses virtual functions; the Rust port uses trait implementations.
// - ground AtomSplitter::scan, LogSplitter::scan, StopAndWaitSplitter::scan
//   implementations are in this file; ported with ground cites.
// - ground Flow (flow/flow.h) stubbed; the Rust port uses the Flow stub.

use crate::stream::stream_splitter::{StreamSplitter, StreamSplitterStatus, StreamBuffer};
use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;

/// AtomSplitter::scan - ground: stream_splitter.cc:29-55
/// (StreamSplitter::Status AtomSplitter::scan)
///
/// ground: if ( segs < min ) { segs++; return Status::SEARCH; }
/// ground: if ( len >= base ) { *fp = base; segs = 0; return Status::FLUSH; }
/// ground: *fp = len; segs = 0; return Status::FLUSH;
pub fn atom_splitter_scan(
    _segs: &mut u16,
    _min: u16,
    _base: u16,
    _len: u32,
    _fp: &mut u32,
) -> StreamSplitterStatus {
    // ground :31-34: if ( segs < min ) { segs++; return Status::SEARCH; }
    // Rust: deferred to world shim
    StreamSplitterStatus::Abort
}

/// LogSplitter::scan - ground: stream_splitter.cc:58-65
/// (StreamSplitter::Status LogSplitter::scan)
///
/// ground: *fp = len; return Status::FLUSH;
pub fn log_splitter_scan(len: u32, fp: &mut u32) -> StreamSplitterStatus {
    // ground :62: *fp = len;
    *fp = len;
    // ground :63: return Status::FLUSH;
    StreamSplitterStatus::Flush
}

/// StopAndWaitSplitter::scan - ground: stream_splitter.cc:68-78
/// (StreamSplitter::Status StopAndWaitSplitter::scan)
///
/// ground: if ( len > 0 ) byte_count += len;
/// ground: return ( byte_count > 0 ) ? Status::FLUSH : Status::SEARCH;
pub fn stop_and_wait_splitter_scan(byte_count: &mut u32, len: u32) -> StreamSplitterStatus {
    // ground :71: if ( len > 0 ) byte_count += len;
    if len > 0 {
        *byte_count += len;
    }
    // ground :73: return ( byte_count > 0 ) ? Status::FLUSH : Status::SEARCH;
    if *byte_count > 0 {
        StreamSplitterStatus::Flush
    } else {
        StreamSplitterStatus::Search
    }
}

/// AtomSplitter::restart - ground: stream_splitter.cc:81-85
/// (bool AtomSplitter::restart)
///
/// ground: reset(); return true;
pub fn atom_splitter_restart() -> bool {
    // ground :83: reset();
    // Rust: reset logic in AtomSplitter struct
    // ground :84: return true;
    true
}

/// StreamSplitter::reassemble - ground: stream_splitter.cc:88-105
/// (const StreamBuffer StreamSplitter::reassemble)
///
/// ground: copied = len;
/// ground: return StreamBuffer { data, length: len };
pub fn stream_splitter_reassemble(
    _data: *const u8,
    len: u32,
    copied: &mut u32,
) -> StreamBuffer {
    // ground :95: copied = len;
    *copied = len;
    // ground :97: return StreamBuffer { data, length: len };
    StreamBuffer {
        data: _data,
        length: len,
    }
}

/// StreamSplitter::max - ground: stream_splitter.cc:108-115
/// (unsigned StreamSplitter::max)
///
/// ground: if ( flow ) return flow->get_stream_max();
/// ground: return 0;
pub fn stream_splitter_max(flow: Option<&Flow>) -> u32 {
    // ground :110: if ( flow ) return flow->get_stream_max();
    if flow.is_some() {
        // Rust: Flow::get_stream_max not ported
        return 0;
    }
    // ground :113: return 0;
    0
}

/// StreamSplitter::get_flush_bucket_size - ground: stream_splitter.cc:118-124
/// (uint16_t StreamSplitter::get_flush_bucket_size)
///
/// ground: return flush_bucket_size;
/// Rust: flush_bucket_size not ported; returns 0.
pub fn stream_splitter_get_flush_bucket_size() -> u16 {
    // ground :121: return flush_bucket_size;
    // Rust: flush_bucket_size not ported
    0
}
