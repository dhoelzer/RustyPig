// tcp_defs - ported from stream/tcp/tcp_defs.h (148 L)
// Original: 148 lines, md5: e6cca7e25bc95a52ecb607b6e53f1c53 @ fe29cbe7403a
//
// TCP definitions and constants.
//
// Deviations (documented):
// - ground uses C++ enums and constants; the Rust port uses Rust constants.

/// TCP definitions - ground: stream/tcp/tcp_defs.h:30-100
pub mod tcp_defs {
    /// ground: PAWS_WINDOW (tcp_defs.h:50)
    pub const PAWS_WINDOW: u32 = 60;
    /// ground: PAWS_24DAYS (tcp_defs.h:51) - 24 days in seconds
    pub const PAWS_24DAYS: u32 = 2073600;
    /// ground: STREAM_DEFAULT_MAX_SMALL_SEG_SIZE (tcp_defs.h:53) - disabled
    pub const STREAM_DEFAULT_MAX_SMALL_SEG_SIZE: u32 = 0;
    /// ground: STREAM_DEFAULT_CONSEC_SMALL_SEGS (tcp_defs.h:54) - disabled
    pub const STREAM_DEFAULT_CONSEC_SMALL_SEGS: u32 = 0;
    /// ground: SLAM_MAX (tcp_defs.h:55)
    pub const SLAM_MAX: u32 = 4;
    /// ground: MAX_TCP_WINDOW_SCALED (tcp_defs.h:57) - 1GB, max window with 14-bit scaling
    pub const MAX_TCP_WINDOW_SCALED: u32 = 0x40000000;
    /// ground: MAX_TCP_SEQ_DISTANCE (tcp_defs.h:58) - 0xFFFFFFFF - MAX_TCP_WINDOW_SCALED (~3GB)
    pub const MAX_TCP_SEQ_DISTANCE: u32 = 0xFFFFFFFF - 0x40000000;
    /// ground: TCP_SEQ_MIDPOINT (tcp_defs.h:59) - 2GB, midpoint of 32-bit TCP seq space
    pub const TCP_SEQ_MIDPOINT: u32 = 0x80000000;
    /// ground: TCP_MAX_WSCALE (tcp_defs.h:61) - max window scale exponent per RFC 7323
    pub const TCP_MAX_WSCALE: u32 = 14;
    /// ground: MAX_ZERO_WIN_PROBE_LEN (tcp_defs.h:63)
    pub const MAX_ZERO_WIN_PROBE_LEN: u32 = 1;
    /// ground: MAX_KEEP_ALIVE_PROBE_LEN (tcp_defs.h:64)
    pub const MAX_KEEP_ALIVE_PROBE_LEN: u32 = 1;
}

/// Normalizer::Policy - ground: stream/tcp/tcp_defs.h:69-90 (enum)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NormalizerPolicy {
    First = 0,
    Last = 1,
    OsLinux = 2,
    OsOldLinux = 3,
    OsBsd = 4,
    OsMacos = 5,
    OsSolaris = 6,
    OsIrix = 7,
    OsHpux11 = 8,
    OsHpux10 = 9,
    OsWindows = 10,
    OsWindows2k3 = 11,
    OsVista = 12,
    Proxy = 13,
    Missed3Whs = 14,
    MaxNormPolicy = 15,
}

/// Overlap::Policy - ground: stream/tcp/tcp_defs.h:109-128 (enum)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OverlapPolicy {
    First = 0,
    Last = 1,
    OsLinux = 2,
    OsOldLinux = 3,
    OsBsd = 4,
    OsMacos = 5,
    OsSolaris = 6,
    OsIrix = 7,
    OsHpux11 = 8,
    OsHpux10 = 9,
    OsWindows = 10,
    OsWindows2k3 = 11,
    OsVista = 12,
    MaxOverlapPolicy = 13,
}
