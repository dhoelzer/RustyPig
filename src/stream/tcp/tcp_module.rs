// tcp_module - ported from stream/tcp/tcp_module.h (185 L)
// Original: 185 lines, md5: 69f12ffa621ba8814d574f53d15fc80e @ fe29cbe7403a
//
// TcpModule - module for TCP stream processing.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.

/// TcpModule - ground: stream/tcp/tcp_module.h:30-45 (class TcpModule)
pub struct TcpModule {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

/// ground: `#define GID_STREAM_TCP 129` (tcp_module.h:28) — the stream TCP alert
/// generator id.
pub const GID_STREAM_TCP: u32 = 129;

/// ground: `#define STREAM_TCP_SYN_ON_EST 1` (tcp_module.h:30)
pub const STREAM_TCP_SYN_ON_EST: u32 = 1;
/// ground: `#define STREAM_TCP_DATA_ON_SYN 2` (tcp_module.h:31)
pub const STREAM_TCP_DATA_ON_SYN: u32 = 2;
/// ground: `#define STREAM_TCP_DATA_ON_CLOSED 3` (tcp_module.h:32)
pub const STREAM_TCP_DATA_ON_CLOSED: u32 = 3;
/// ground: `#define STREAM_TCP_BAD_TIMESTAMP 4` (tcp_module.h:33)
pub const STREAM_TCP_BAD_TIMESTAMP: u32 = 4;
// ground: `//#define STREAM_TCP_BAD_SEGMENT 5 deleted` (tcp_module.h:34) — deleted.
/// ground: `#define STREAM_TCP_WINDOW_TOO_LARGE 6` (tcp_module.h:35)
pub const STREAM_TCP_WINDOW_TOO_LARGE: u32 = 6;
/// ground: `#define STREAM_TCP_EXCESSIVE_TCP_OVERLAPS 7` (tcp_module.h:36)
pub const STREAM_TCP_EXCESSIVE_TCP_OVERLAPS: u32 = 7;
/// ground: `#define STREAM_TCP_DATA_AFTER_RESET 8` (tcp_module.h:37)
pub const STREAM_TCP_DATA_AFTER_RESET: u32 = 8;
/// ground: `#define STREAM_TCP_SESSION_HIJACKED_CLIENT 9` (tcp_module.h:38)
pub const STREAM_TCP_SESSION_HIJACKED_CLIENT: u32 = 9;
/// ground: `#define STREAM_TCP_SESSION_HIJACKED_SERVER 10` (tcp_module.h:39)
pub const STREAM_TCP_SESSION_HIJACKED_SERVER: u32 = 10;
/// ground: `#define STREAM_TCP_DATA_WITHOUT_FLAGS 11` (tcp_module.h:40)
pub const STREAM_TCP_DATA_WITHOUT_FLAGS: u32 = 11;
/// ground: `#define STREAM_TCP_SMALL_SEGMENT 12` (tcp_module.h:41)
pub const STREAM_TCP_SMALL_SEGMENT: u32 = 12;
/// ground: `#define STREAM_TCP_4WAY_HANDSHAKE 13` (tcp_module.h:42)
pub const STREAM_TCP_4WAY_HANDSHAKE: u32 = 13;
/// ground: `#define STREAM_TCP_NO_TIMESTAMP 14` (tcp_module.h:43)
pub const STREAM_TCP_NO_TIMESTAMP: u32 = 14;
/// ground: `#define STREAM_TCP_BAD_RST 15` (tcp_module.h:44)
pub const STREAM_TCP_BAD_RST: u32 = 15;
/// ground: `#define STREAM_TCP_BAD_FIN 16` (tcp_module.h:45)
pub const STREAM_TCP_BAD_FIN: u32 = 16;
/// ground: `#define STREAM_TCP_BAD_ACK 17` (tcp_module.h:46)
pub const STREAM_TCP_BAD_ACK: u32 = 17;
/// ground: `#define STREAM_TCP_DATA_AFTER_RST_RCVD 18` (tcp_module.h:47)
pub const STREAM_TCP_DATA_AFTER_RST_RCVD: u32 = 18;
/// ground: `#define STREAM_TCP_WINDOW_SLAM 19` (tcp_module.h:48)
pub const STREAM_TCP_WINDOW_SLAM: u32 = 19;
/// ground: `#define STREAM_TCP_NO_3WHS 20` (tcp_module.h:49)
pub const STREAM_TCP_NO_3WHS: u32 = 20;
/// ground: `#define STREAM_TCP_MAX_QUEUED_BYTES_EXCEEDED 21` (tcp_module.h:50)
pub const STREAM_TCP_MAX_QUEUED_BYTES_EXCEEDED: u32 = 21;
/// ground: `#define STREAM_TCP_MAX_QUEUED_SEGS_EXCEEDED 22` (tcp_module.h:51)
pub const STREAM_TCP_MAX_QUEUED_SEGS_EXCEEDED: u32 = 22;
/// ground: `#define STREAM_TCP_MAX_EVENTS 32` (tcp_module.h:52)
pub const STREAM_TCP_MAX_EVENTS: u32 = 32;

impl TcpModule {
    /// ground: TcpModule() { } (tcp_module.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for TcpModule {
    fn default() -> Self {
        Self::new()
    }
}
