// tcp_normalizer - ported from stream/tcp/tcp_normalizer.h (124 L)
// Original: 124 lines, md5: 4d93f9da020f4309e5afc118479e5d9d @ fe29cbe7403a
//
// Normalizer - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// Normalizer - ground: stream/tcp/tcp_normalizer.h:30-45 (class Normalizer)
pub struct Normalizer {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl Normalizer {
    /// ground: Normalizer() { } (tcp_normalizer.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for Normalizer {
    fn default() -> Self {
        Self::new()
    }
}

/// ground: enum NormStatus { NORM_BAD_SEQ = -1, NORM_TRIMMED = 0, NORM_OK = 1 }
/// (tcp_normalizer.h:67)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum NormStatus {
    BadSeq = -1,
    Trimmed = 0,
    Ok = 1,
}

/// ground: enum RstStatus { RST_BAD_ACK = -2, RST_BAD_SEQ = -1, RST_OK = 1, RST_IN_WINDOW = 2 }
/// (tcp_normalizer.h:68-69)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum RstStatus {
    BadAck = -2,
    BadSeq = -1,
    Ok = 1,
    InWindow = 2,
}

/// ground: struct TcpNormalizerState (tcp_normalizer.h:38-61)
///
/// Per-tracker normalizer state. Ground TcpNormalizerPolicy holds both seats:
/// `TcpNormalizer* norm = nullptr;` (tcp_normalizers.h:152) and
/// `TcpNormalizerState tns;` (tcp_normalizers.h:153). The four pointer legs
/// are null until init() wires them.
pub struct TcpNormalizerState {
    /// ground: TcpSession* session = nullptr (h:40)
    pub session: *mut crate::stream::tcp::tcp_session::TcpSession,
    /// ground: TcpStreamTracker* tracker = nullptr (h:41)
    pub tracker: *mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker,
    /// ground: TcpStreamTracker* peer_tracker = nullptr (h:42)
    pub peer_tracker: *mut crate::stream::tcp::tcp_stream_tracker::TcpStreamTracker,
    /// ground: TcpNormalizer* prev_norm = nullptr (h:43)
    /// Rust: the factory returns a &'static instance; no owned prev pointer yet.
    pub prev_norm: *mut Normalizer,

    /// ground: Normalizer::Policy norm_policy = Normalizer::Policy::DEFAULT (h:45)
    /// DEFAULT = OS_BSD = 4 (tcp_defs.h:90)
    pub norm_policy: crate::stream::tcp::tcp_defs::NormalizerPolicy,

    /// ground: int32_t paws_ts_fudge = 0 (h:47)
    pub paws_ts_fudge: i32,
    /// ground: int tcp_ts_flags = 0 (h:48)
    pub tcp_ts_flags: i32,
    /// ground: uint32_t zwp_seq = 0 (h:49)
    pub zwp_seq: u32,

    /// ground: int8_t trim_syn = 0 (h:51)
    pub trim_syn: i8,
    /// ground: int8_t trim_rst = 0 (h:52)
    pub trim_rst: i8,
    /// ground: int8_t trim_win = 0 (h:53)
    pub trim_win: i8,
    /// ground: int8_t trim_mss = 0 (h:54)
    pub trim_mss: i8,
    /// ground: int8_t strip_ecn = 0 (h:55)
    pub strip_ecn: i8,
    /// ground: int8_t tcp_block = 0 (h:56)
    pub tcp_block: i8,
    /// ground: int8_t opt_block = 0 (h:57)
    pub opt_block: i8,

    /// ground: bool tcp_ips_enabled = false (h:59)
    pub tcp_ips_enabled: bool,
    /// ground: bool paws_drop_zero_ts = false (h:60)
    pub paws_drop_zero_ts: bool,
}

impl TcpNormalizerState {
    /// ground: TcpNormalizerState() = default — every field has a default member
    /// initializer (h:40-60). Rust equivalent:
    pub fn new() -> Self {
        Self {
            session: std::ptr::null_mut(),
            tracker: std::ptr::null_mut(),
            peer_tracker: std::ptr::null_mut(),
            prev_norm: std::ptr::null_mut(),
            norm_policy: crate::stream::tcp::tcp_defs::NormalizerPolicy::OsBsd,
            paws_ts_fudge: 0,
            tcp_ts_flags: 0,
            zwp_seq: 0,
            trim_syn: 0,
            trim_rst: 0,
            trim_win: 0,
            trim_mss: 0,
            strip_ecn: 0,
            tcp_block: 0,
            opt_block: 0,
            tcp_ips_enabled: false,
            paws_drop_zero_ts: false,
        }
    }
}

impl Default for TcpNormalizerState {
    fn default() -> Self {
        Self::new()
    }
}
