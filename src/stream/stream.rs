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

    // -----------------------------------------------------------------------
    // want_flow support faces (ground stream.h:232-235 + stream.cc:183-205)
    // -----------------------------------------------------------------------

    /// ground: `static bool require_3whs() { return get_network_policy()->hs_timeout >= 0; }`
    /// (stream.h:232-234).
    ///
    /// The ground reads the RECORD face of `s_network_policy` (policy.cc:325).
    /// The Rust slot-lease `get_network_policy()` (policy.rs:1020) returns a
    /// slot index with no global `PolicyMap` to resolve it, so this rides the
    /// RECORD seat `active_network_policy_hs_timeout()` (policy.rs, the twin
    /// of `s_network_policy`). Cold (None) resolves to the ground NSDMI
    /// `hs_timeout = -1` (policy.h:237) → `-1 >= 0` → `false`.
    pub fn require_3whs() -> bool {
        // ground stream.h:233: return get_network_policy()->hs_timeout >= 0;
        crate::main::policy::active_network_policy_hs_timeout() >= 0
    }

    /// ground: `static bool midstream_allowed(const Packet* p, bool alert = false)`
    /// (stream.h:235; body stream.cc:183-205).
    ///
    /// The `want_flow` call site (flow_control.cc:428) passes the DEFAULT
    /// `alert=false`, so the `if (alert)` leg (stream.cc:189-200:
    /// `DetectionEngine::queue_event(GID_STREAM_TCP, STREAM_TCP_NO_3WHS)` +
    /// `stream_log`) is NOT reached by `want_flow`. The `alert=true` leg is
    /// cited below but its `queue_event` face is the deferred DetectionEngine
    /// monolith (detection_engine.h:96 `static int queue_event(unsigned,
    /// unsigned)`; the Rust `detection_engine.rs` has no `queue_event` — a
    /// later row), recorded as a no-op seam.
    ///
    /// # Safety
    /// `p` must be a valid packet with a non-null `pkth` (ground derefs
    /// `p->pkth->ts` unguarded at stream.cc:186).
    pub unsafe fn midstream_allowed(p: *const crate::protocols::packet::Packet, alert: bool) -> bool {
        // ground stream.cc:185: int t = get_network_policy()->hs_timeout;
        let t = crate::main::policy::active_network_policy_hs_timeout();

        // ground stream.cc:186: if ( (t < 0) or (p->pkth->ts.tv_sec - packet_first_time() < t) )
        //     return true;
        // Rust: pkth is *const DAQ_PktHdr_t; ts flattened to ts_sec:i64 (ips_context.rs:107).
        let pkth = unsafe { (*p).pkth };
        let ts_sec = if pkth.is_null() { 0 } else { unsafe { (*pkth).ts_sec } };
        // ground: packet_first_time() (time/packet_time.cc:81-84) — the s_first_packet seat.
        let first = crate::time::packet_time::packet_first_time();
        if (t < 0) || ((ts_sec as i64 - first as i64) < t as i64) {
            return true;
        }

        // ground stream.cc:189-200: if ( alert ) { queue_event(...); stream_log(...); }
        // The want_flow call site passes alert=false, so this leg is NOT reached.
        // The queue_event face is the deferred DetectionEngine monolith (no-op seam).
        if alert {
            // ground stream.cc:192: DetectionEngine::queue_event(GID_STREAM_TCP, STREAM_TCP_NO_3WHS);
            // Rust: DetectionEngine::queue_event is a later row (detection_engine.h:96);
            // no-op seam recorded (event_gen.rs:18-22 DetectionEventSink precedent).
            // ground stream.cc:194-198: stream_log(p, "Stream: midstream pickup disabled ...");
            // Rust: stream_log is a no-op stub (stream_log_impl.rs:65).
        }

        // ground stream.cc:204: return false;
        false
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
