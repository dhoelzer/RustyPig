// tcp_event_logger - ported from stream/tcp/tcp_event_logger.h (73 L)
// Original: 73 lines, md5: 7263c38af34d1776c43057c13a04d60f @ fe29cbe7403a
//
// TcpEventLogger - TCP stream component.
// Ground class TcpEventLogger (tcp_event_logger.h:55-71) holds a uint32_t
// tcp_events bitmask with two inline mutators; log_tcp_events() /
// log_internal_event() live in the .cc and are deferred (see impl file).
//
// Deviations (documented):
// - ground uses a class; the Rust port uses a struct.
// - The class name is TcpEventLogger in ground; the Rust type keeps the
//   existing short name EventLogger (call sites already reference it).

// ---- event bitmask constants (ground: tcp_event_logger.h:33-53) ----
/// ground: `#define EVENT_SYN_ON_EST 0x00000001` (tcp_event_logger.h:33)
pub const EVENT_SYN_ON_EST: u32 = 0x00000001;
/// ground: `#define EVENT_DATA_ON_SYN 0x00000002` (tcp_event_logger.h:34)
pub const EVENT_DATA_ON_SYN: u32 = 0x00000002;
/// ground: `#define EVENT_DATA_ON_CLOSED 0x00000004` (tcp_event_logger.h:35)
pub const EVENT_DATA_ON_CLOSED: u32 = 0x00000004;
/// ground: `#define EVENT_BAD_TIMESTAMP 0x00000008` (tcp_event_logger.h:36)
pub const EVENT_BAD_TIMESTAMP: u32 = 0x00000008;
/// ground: `#define EVENT_WINDOW_TOO_LARGE 0x00000010` (tcp_event_logger.h:37)
pub const EVENT_WINDOW_TOO_LARGE: u32 = 0x00000010;
/// ground: `#define EVENT_DATA_AFTER_RESET 0x00000020` (tcp_event_logger.h:38)
pub const EVENT_DATA_AFTER_RESET: u32 = 0x00000020;
/// ground: `#define EVENT_SESSION_HIJACK_CLIENT 0x00000040` (tcp_event_logger.h:39)
pub const EVENT_SESSION_HIJACK_CLIENT: u32 = 0x00000040;
/// ground: `#define EVENT_SESSION_HIJACK_SERVER 0x00000080` (tcp_event_logger.h:40)
pub const EVENT_SESSION_HIJACK_SERVER: u32 = 0x00000080;
/// ground: `#define EVENT_DATA_WITHOUT_FLAGS 0x00000100` (tcp_event_logger.h:41)
pub const EVENT_DATA_WITHOUT_FLAGS: u32 = 0x00000100;
/// ground: `#define EVENT_4WHS 0x00000200` (tcp_event_logger.h:42)
pub const EVENT_4WHS: u32 = 0x00000200;
/// ground: `#define EVENT_NO_TIMESTAMP 0x00000400` (tcp_event_logger.h:43)
pub const EVENT_NO_TIMESTAMP: u32 = 0x00000400;
/// ground: `#define EVENT_BAD_RST 0x00000800` (tcp_event_logger.h:44)
pub const EVENT_BAD_RST: u32 = 0x00000800;
/// ground: `#define EVENT_BAD_FIN 0x00001000` (tcp_event_logger.h:45)
pub const EVENT_BAD_FIN: u32 = 0x00001000;
/// ground: `#define EVENT_BAD_ACK 0x00002000` (tcp_event_logger.h:46)
pub const EVENT_BAD_ACK: u32 = 0x00002000;
/// ground: `#define EVENT_DATA_AFTER_RST_RCVD 0x00004000` (tcp_event_logger.h:47)
pub const EVENT_DATA_AFTER_RST_RCVD: u32 = 0x00004000;
/// ground: `#define EVENT_WINDOW_SLAM 0x00008000` (tcp_event_logger.h:48)
pub const EVENT_WINDOW_SLAM: u32 = 0x00008000;
/// ground: `#define EVENT_NO_3WHS 0x00010000` (tcp_event_logger.h:49)
pub const EVENT_NO_3WHS: u32 = 0x00010000;
/// ground: `#define EVENT_EXCESSIVE_OVERLAP 0x00020000` (tcp_event_logger.h:50)
pub const EVENT_EXCESSIVE_OVERLAP: u32 = 0x00020000;
/// ground: `#define EVENT_MAX_SMALL_SEGS_EXCEEDED 0x00040000` (tcp_event_logger.h:51)
pub const EVENT_MAX_SMALL_SEGS_EXCEEDED: u32 = 0x00040000;
/// ground: `#define EVENT_MAX_QUEUED_BYTES_EXCEEDED 0x00080000` (tcp_event_logger.h:52)
pub const EVENT_MAX_QUEUED_BYTES_EXCEEDED: u32 = 0x00080000;
/// ground: `#define EVENT_MAX_QUEUED_SEGS_EXCEEDED 0x00100000` (tcp_event_logger.h:53)
pub const EVENT_MAX_QUEUED_SEGS_EXCEEDED: u32 = 0x00100000;

/// EventLogger - ground: TcpEventLogger class (tcp_event_logger.h:55-71)
pub struct EventLogger {
    /// ground: `uint32_t tcp_events = 0` (tcp_event_logger.h:70)
    pub tcp_events: u32,
}

impl EventLogger {
    /// ground: `TcpEventLogger() = default` (tcp_event_logger.h:58)
    pub fn new() -> Self {
        Self { tcp_events: 0 }
    }

    /// ground: `void clear_tcp_events() { tcp_events = 0; }` (tcp_event_logger.h:60-61)
    pub fn clear_tcp_events(&mut self) {
        self.tcp_events = 0;
    }

    /// ground: `void set_tcp_event(int eventcode) { tcp_events |= eventcode; }` (tcp_event_logger.h:63-64)
    pub fn set_tcp_event(&mut self, eventcode: u32) {
        self.tcp_events |= eventcode;
    }

    /// ground: `void log_tcp_events()` (tcp_event_logger.h:66, body tcp_event_logger.cc:97-112)
    /// DEVIATION: not ported. Ground walks the set bits with ffs() and calls
    /// DetectionEngine::queue_event(GID_STREAM_TCP, sid) + stream_log() +
    /// tcpStats.events++. Those faces (DetectionEngine::queue_event, GID_STREAM_TCP,
    /// the tcp_event_sids[] table, stream_log, tcpStats) are not ported yet, so
    /// this is a no-op. The bitmask itself is still maintained by set_tcp_event().
    pub fn log_tcp_events(&mut self) {
        // no-op (deferred)
    }

    /// ground: `static void log_internal_event(uint32_t eventSid, snort::Flow& flow)`
    /// (tcp_event_logger.h:67, body tcp_event_logger.cc:76-95)
    /// DEVIATION: not ported. Ground resolves DetectionEngine::get_context(),
    /// checks is_internal_event_enabled(rate_filter_config), then
    /// RateFilter_SessionEvent + DetectionEngine::log_builtin_event. Those faces
    /// are not ported yet, so this is a no-op.
    /// (Ground declares it static but call sites invoke it as `tel.log_internal_event(...)`;
    /// a `&self` param keeps that call shape.)
    pub fn log_internal_event(&self, _event_sid: u32, _flow: &crate::flow::flow::Flow) {
        // no-op (deferred)
    }
}

impl Default for EventLogger {
    fn default() -> Self {
        Self::new()
    }
}