// stream - ported from stream/stream.h (288 L)
// Original: 288 lines, md5: c6bf6b8deca24e2eea9273021b6338d3 @ fe29cbe7403a
//
// Stream provides TCP stream reassembly, reordering, and flush point
// determination. This is the core stream engine that manages stream state
// for TCP connections.
//
// Deviations (documented):
// - ground uses virtual inheritance; the Rust port uses a struct with methods.
// - ground StreamSplitter (stream/stream_splitter.h) ported separately.
// - ground Flow (flow/flow.h) stubbed; the Rust port uses the Flow stub.
// - ground Packet (protocols/packet.h) ported separately.
// - ground ThreadLocalPerfStats not ported; stats are stubs.

use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;
use crate::stream::stream_splitter::{StreamSplitter, StreamSplitterStatus, StreamBuffer};

/// Stream::Status - ground: stream.h:45-52 (enum Status)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum StreamStatus {
    /// ground: ABORT (stream.h:47) - non-paf operation
    Abort = 0,

    /// ground: START (stream.h:48) - internal use only
    Start = 1,

    /// ground: SEARCH (stream.h:49) - searching for next flush point
    Search = 2,

    /// ground: FLUSH (stream.h:50) - flush at given offset
    Flush = 3,

    /// ground: LIMIT (stream.h:51) - flush to given offset upon reaching paf_max
    Limit = 4,

    /// ground: SKIP (stream.h:52) - skip ahead to given offset
    Skip = 5,

    /// ground: LIMITED (stream.h:53) - previously did limit flush
    Limited = 6,

    /// ground: STOP (stream.h:54) - stop paf scan loop
    Stop = 7,
}

/// Stream::Direction - ground: stream.h:56-59 (enum Direction)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum StreamDirection {
    /// ground: FROM_CLIENT (stream.h:58)
    FromClient = 0,

    /// ground: FROM_SERVER (stream.h:59)
    FromServer = 1,
}

/// Stream - ground: stream.h:42-285 (class Stream)
///
/// ground: Flow* flow;
/// ground: StreamSplitter* splitter;
/// ground: uint32_t stream_flags;
pub struct Stream {
    /// ground: flow (stream.h:280: Flow* flow)
    pub flow: *mut Flow,

    /// ground: splitter (stream.h:281: StreamSplitter* splitter)
    /// Rust: deferred - trait objects cause lifetime issues
    /// pub splitter: Option<Box<dyn StreamSplitter>>,

    /// ground: stream_flags (stream.h:282: uint32_t stream_flags)
    pub stream_flags: u32,
}

impl Stream {
    /// ground: Stream(Flow* f, StreamSplitter* s) : flow(f), splitter(s) { }
    pub fn new(flow: *mut Flow) -> Self {
        Self {
            flow,
            stream_flags: 0,
        }
    }

    /// ground: Flow* get_flow() (stream.h:69)
    pub fn get_flow(&self) -> *mut Flow {
        // ground :70: return flow;
        self.flow
    }

    /// ground: bool is_paf() (stream.h:71)
    /// Rust: splitter deferred; returns false.
    pub fn is_paf(&self) -> bool {
        // ground :72: return splitter->is_paf();
        // Rust: splitter deferred
        false
    }

    /// ground: void set_flags(uint32_t f) (stream.h:73)
    pub fn set_flags(&mut self, flags: u32) {
        // ground :74: stream_flags = f;
        self.stream_flags = flags;
    }

    /// ground: uint32_t get_flags() (stream.h:75)
    pub fn get_flags(&self) -> u32 {
        // ground :76: return stream_flags;
        self.stream_flags
    }
}

impl Default for Stream {
    fn default() -> Self {
        Self {
            flow: std::ptr::null_mut(),
            stream_flags: 0,
        }
    }
}
