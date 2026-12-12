// normalize helpers - ported from network_inspectors/normalize/normalize.h
// Ground: normalize.h 77 L / md5 ccf0767bd47b4ecfb76de9f3103198fa @ fe29cbe7403a
//
// Unit 1 of the normalize seat: the NormFlags + NormMode enums (ground
// normalize.h:24-65). Pure constants, zero deps. These unblock the TCP
// normalizer init legs (tcp_normalizers.cc:610-617) which read
// tns.tcp_ips_enabled = Normalize_IsEnabled(NORM_TCP_IPS) etc.

/// ground: enum NormFlags (normalize.h:24-58) — 23 protocol-normalization
/// bitmask constants. Rust: the enum is a plain u32 bitmask; each constant is
/// a `pub const` so call sites read exactly like the C++ (`NORM_TCP_IPS` etc.).
pub mod norm_flags {
    /// ground: NORM_IP4_BASE = 0x00000001 (normalize.h:26) — core ip4 norms
    pub const NORM_IP4_BASE: u32 = 0x0000_0001;
    /// ground: NORM_IP4_DF = 0x00000004 (normalize.h:28) — clear df
    pub const NORM_IP4_DF: u32 = 0x0000_0004;
    /// ground: NORM_IP4_RF = 0x00000008 (normalize.h:29) — clear rf
    pub const NORM_IP4_RF: u32 = 0x0000_0008;
    /// ground: NORM_IP4_TTL = 0x00000010 (normalize.h:30) — ensure min ttl
    pub const NORM_IP4_TTL: u32 = 0x0000_0010;
    /// ground: NORM_IP4_TOS = 0x00000020 (normalize.h:31) — clear tos/diff-serv
    pub const NORM_IP4_TOS: u32 = 0x0000_0020;
    /// ground: NORM_IP4_TRIM = 0x00000040 (normalize.h:32) — enforce min frame
    pub const NORM_IP4_TRIM: u32 = 0x0000_0040;

    /// ground: NORM_IP6_BASE = 0x00000100 (normalize.h:34) — core ip6 norms
    pub const NORM_IP6_BASE: u32 = 0x0000_0100;
    /// ground: NORM_IP6_TTL = 0x00000200 (normalize.h:35) — ensure min hop limit
    pub const NORM_IP6_TTL: u32 = 0x0000_0200;
    /// ground: NORM_ICMP4 = 0x00000400 (normalize.h:36) — core icmp4 norms
    pub const NORM_ICMP4: u32 = 0x0000_0400;
    /// ground: NORM_ICMP6 = 0x00000800 (normalize.h:37) — core icmp6 norms
    pub const NORM_ICMP6: u32 = 0x0000_0800;

    /// ground: NORM_TCP_ECN_PKT = 0x00001000 (normalize.h:39) — clear ece and cwr
    pub const NORM_TCP_ECN_PKT: u32 = 0x0000_1000;
    /// ground: NORM_TCP_ECN_STR = 0x00002000 (normalize.h:40) — clear if not negotiated (stream)
    pub const NORM_TCP_ECN_STR: u32 = 0x0000_2000;
    /// ground: NORM_TCP_URP = 0x00004000 (normalize.h:41) — trim urp to dsize
    pub const NORM_TCP_URP: u32 = 0x0000_4000;
    /// ground: NORM_TCP_OPT = 0x00008000 (normalize.h:42) — nop over non-essential options
    pub const NORM_TCP_OPT: u32 = 0x0000_8000;
    /// ground: NORM_TCP_IPS = 0x00010000 (normalize.h:43) — enable stream normalization/pre-ack flushing
    pub const NORM_TCP_IPS: u32 = 0x0001_0000;

    /// ground: NORM_TCP_TRIM_SYN = 0x00020000 (normalize.h:45) — strip data from syn
    pub const NORM_TCP_TRIM_SYN: u32 = 0x0002_0000;
    /// ground: NORM_TCP_TRIM_RST = 0x00040000 (normalize.h:46) — strip data from rst
    pub const NORM_TCP_TRIM_RST: u32 = 0x0004_0000;
    /// ground: NORM_TCP_TRIM_WIN = 0x00080000 (normalize.h:47) — trim to window
    pub const NORM_TCP_TRIM_WIN: u32 = 0x0008_0000;
    /// ground: NORM_TCP_TRIM_MSS = 0x00100000 (normalize.h:48) — trim to mss
    pub const NORM_TCP_TRIM_MSS: u32 = 0x0010_0000;

    /// ground: NORM_TCP_BLOCK = 0x00200000 (normalize.h:50) — enable tcp norms (normalizer indexing)
    pub const NORM_TCP_BLOCK: u32 = 0x0020_0000;
    /// ground: NORM_TCP_RSV = 0x00400000 (normalize.h:51) — clear reserved bits
    pub const NORM_TCP_RSV: u32 = 0x0040_0000;
    /// ground: NORM_TCP_PAD = 0x00800000 (normalize.h:52) — clear option padding bytes
    pub const NORM_TCP_PAD: u32 = 0x0080_0000;
    /// ground: NORM_TCP_REQ_URG = 0x01000000 (normalize.h:53) — clear URP if URG = 0
    pub const NORM_TCP_REQ_URG: u32 = 0x0100_0000;
    /// ground: NORM_TCP_REQ_PAY = 0x02000000 (normalize.h:54) — clear URP/URG on no payload
    pub const NORM_TCP_REQ_PAY: u32 = 0x0200_0000;
    /// ground: NORM_TCP_REQ_URP = 0x04000000 (normalize.h:55) — clear URG if URP is not set
    pub const NORM_TCP_REQ_URP: u32 = 0x0400_0000;

    /// ground: NORM_ALL = 0xFFFFFFFF (normalize.h:57) — all normalizations on
    pub const NORM_ALL: u32 = 0xFFFF_FFFF;
}

/// ground: enum NormMode (normalize.h:60-64) — TEST=0, ON=1, MAX=2.
/// Rust: the MAX sentinel rides `NORM_MODE_MAX` in norm_stats.rs:27 (ONE-HOME).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NormMode {
    /// ground: NORM_MODE_TEST (normalize.h:62)
    Test = 0,
    /// ground: NORM_MODE_ON (normalize.h:63)
    On = 1,
}

pub struct Normalize {
    // Stub: C integration point.
}

impl Normalize {
    pub fn new() -> Self {
        Self {}
    }
}
