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

/// snort::AlertInfo - ground: stream/stream.h:72-82 (struct AlertInfo)
///
/// Ground base alert record: gid/sid/event_id/event_second.
/// Ported as a plain struct; StreamAlertInfo extends it with seq.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertInfo {
    /// ground: uint32_t gid = 0 (stream.h:78)
    pub gid: u32,
    /// ground: uint32_t sid = 0 (stream.h:79)
    pub sid: u32,
    /// ground: uint32_t event_id = 0 (stream.h:81)
    pub event_id: u32,
    /// ground: uint32_t event_second = 0 (stream.h:82)
    pub event_second: u32,
}

impl AlertInfo {
    /// ground: AlertInfo(uint32_t gid, uint32_t sid, uint32_t id, uint32_t ts = 0)
    ///         : gid(gid), sid(sid), event_id(id), event_second(ts) {} (stream.h:75-76)
    pub fn new(gid: u32, sid: u32, event_id: u32, event_second: u32) -> Self {
        Self { gid, sid, event_id, event_second }
    }
}

impl Default for AlertInfo {
    fn default() -> Self {
        Self { gid: 0, sid: 0, event_id: 0, event_second: 0 }
    }
}

/// StreamAlertInfo - ground: stream/tcp/tcp_alerts.h:29-36 (struct StreamAlertInfo)
///
/// Ground: struct StreamAlertInfo : snort::AlertInfo — adds seq.
/// Rust: composition (no inheritance); holds the base AlertInfo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamAlertInfo {
    /// ground: snort::AlertInfo (tcp_alerts.h:34)
    pub info: AlertInfo,
    /// ground: uint32_t seq (tcp_alerts.h:35)
    pub seq: u32,
}

impl StreamAlertInfo {
    /// ground: StreamAlertInfo(uint32_t gid_, uint32_t sid_, uint32_t seq_num_ = 0,
    ///         uint32_t id_ = 0, uint32_t ts_ = 0)
    ///         : snort::AlertInfo(gid_, sid_, id_, ts_), seq(seq_num_) { } (tcp_alerts.h:32-33)
    pub fn new(gid: u32, sid: u32, seq: u32, event_id: u32, event_second: u32) -> Self {
        Self {
            info: AlertInfo::new(gid, sid, event_id, event_second),
            seq,
        }
    }
}

/// SEQ_EQ - ground: protocols/tcp.h:73
/// #define SEQ_EQ(a,b)  ((int)((a) - (b)) == 0)
/// Ported as wrapping-subtract == 0 (identical semantics for all u32 pairs).
#[inline]
pub fn seq_eq(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) == 0
}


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
