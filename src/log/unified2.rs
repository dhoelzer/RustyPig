//! `log/unified2.h` (236 L, md5 `c046b23be08fa4aa38d11fac9644ad80`).
//!
//! Unified2 — the shared Unified2 record-format header.
//! Ground: `/opt/data/snort3-src/src/log/unified2.h`.
//!
//! This is the binary wire-format shared header for Unified2 logging. The
//! CLEAN, self-contained pieces landed here are the record-type constants, the
//! fixed-length field limits, and the `Serial_Unified2_Header` POD. The
//! `Unified2` log module class itself (the file writer) is WALLED — not landed.
//!
//! Ground record-type constants (unified2.h:38-46):
//!
//! ```text
//! #define UNIFIED2_PACKET                2
//! #define UNIFIED2_BUFFER                3  // !legacy_events
//! #define UNIFIED2_IDS_EVENT_VLAN      104
//! #define UNIFIED2_IDS_EVENT_IPV6_VLAN 105
//! #define UNIFIED2_IDS_EVENT_VLAN_V2   106
//! #define UNIFIED2_IDS_EVENT_IPV6_VLAN_V2 107
//! #define UNIFIED2_EXTRA_DATA          110
//! #define UNIFIED2_EVENT3              114
//! ```
//!
//! Fixed-length field limits (unified2.h:48-53):
//!
//! ```text
//! #define MAX_EVENT_APPNAME_LEN         64
//! #define MAX_HTTP_METHOD_LEN           80
//! #define MAX_HTTP_VERSION_LEN          16
//! #define MAX_HTTP_USER_AGENT_LEN      256
//! #define MAX_HTTP_REFERER_LEN         256
//! #define MAX_MESSAGE_DETAIL_LEN       256
//! ```
//!
//! `Serial_Unified2_Header` (unified2.h:56-60):
//!
//! ```text
//! struct Serial_Unified2_Header
//! {
//!     uint32_t type;
//!     uint32_t length;
//! };
//! ```
//!
//! Deviations:
//! - The earlier `Unified2` struct placeholder is REMOVED — the ground's `Unified2`
//!   is the log-module file-writer class (WALLED), not a POD. The landed face is
//!   the record-format constants + `Serial_Unified2_Header`.
//! - The full record structs (`Unified2Event`, `Unified2IDSEvent`, etc.) have
//!   `char[]` fixed arrays, unions, and `IpProtocol` enum fields — they are the
//!   wire-format payloads and are NOT landed here (only the header + constants).

/// `UNIFIED2_PACKET` (unified2.h:39).
pub const UNIFIED2_PACKET: u32 = 2;

/// `UNIFIED2_BUFFER` (unified2.h:40).
pub const UNIFIED2_BUFFER: u32 = 3;

/// `UNIFIED2_IDS_EVENT_VLAN` (unified2.h:41).
pub const UNIFIED2_IDS_EVENT_VLAN: u32 = 104;

/// `UNIFIED2_IDS_EVENT_IPV6_VLAN` (unified2.h:42).
pub const UNIFIED2_IDS_EVENT_IPV6_VLAN: u32 = 105;

/// `UNIFIED2_IDS_EVENT_VLAN_V2` (unified2.h:43).
pub const UNIFIED2_IDS_EVENT_VLAN_V2: u32 = 106;

/// `UNIFIED2_IDS_EVENT_IPV6_VLAN_V2` (unified2.h:44).
pub const UNIFIED2_IDS_EVENT_IPV6_VLAN_V2: u32 = 107;

/// `UNIFIED2_EXTRA_DATA` (unified2.h:45).
pub const UNIFIED2_EXTRA_DATA: u32 = 110;

/// `UNIFIED2_EVENT3` (unified2.h:46).
pub const UNIFIED2_EVENT3: u32 = 114;

/// `MAX_EVENT_APPNAME_LEN` (unified2.h:48).
pub const MAX_EVENT_APPNAME_LEN: usize = 64;

/// `MAX_HTTP_METHOD_LEN` (unified2.h:49).
pub const MAX_HTTP_METHOD_LEN: usize = 80;

/// `MAX_HTTP_VERSION_LEN` (unified2.h:50).
pub const MAX_HTTP_VERSION_LEN: usize = 16;

/// `MAX_HTTP_USER_AGENT_LEN` (unified2.h:51).
pub const MAX_HTTP_USER_AGENT_LEN: usize = 256;

/// `MAX_HTTP_REFERER_LEN` (unified2.h:52).
pub const MAX_HTTP_REFERER_LEN: usize = 256;

/// `MAX_MESSAGE_DETAIL_LEN` (unified2.h:53).
pub const MAX_MESSAGE_DETAIL_LEN: usize = 256;

/// `Serial_Unified2_Header` (unified2.h:56-60).
/// The data structure used for serialization of Unified2 Records — a fixed
/// 8-byte header (type + length), both `uint32_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Serial_Unified2_Header {
    /// `type` (unified2.h:58) — the record type (one of the `UNIFIED2_*` constants).
    /// Ground field name is `type` (a Rust keyword), so the Rust twin uses `typ`.
    pub typ: u32,
    /// `length` (unified2.h:59) — the record length in bytes.
    pub length: u32,
}

impl Serial_Unified2_Header {
    /// Ground size: 2 x `uint32_t` = 8 bytes (packed, no padding).
    pub const SIZE: usize = 8;
}