// decode_data.rs — Phase 1, Step 29 (row 1055).
// Ground: framework/decode_data.h 199 L / 6659 B / md5 cb7d98c20cbbe9e742e6d8be5dcfd89f.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use crate::protocols::ip_api::IpApi;
use crate::protocols::mpls::MplsHdr;

/// Packet type enum (ground: PktType).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PktType {
    None = 0,
    Ip = 1,
    Tcp = 2,
    Udp = 3,
    Icmp = 4,
    User = 5,
    File = 6,
    Pdu = 7,
    Max = 8,
}

/// LRU type enum (ground: LRUType).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LRUType {
    None = 0,
    Ip = 1,
    Tcp = 2,
    Udp = 3,
    Icmp = 4,
    User = 5,
    File = 6,
    Pdu = 7,
    AllowList = 8,
    Max = 9,
}

/// Protocol bit constants (ground: PROTO_BIT__*).
pub const PROTO_BIT__NONE: u32 = 0x000000;
pub const PROTO_BIT__IP: u32 = 0x000001;
pub const PROTO_BIT__TCP: u32 = 0x000002;
pub const PROTO_BIT__UDP: u32 = 0x000004;
pub const PROTO_BIT__ICMP: u32 = 0x000008;
pub const PROTO_BIT__USER: u32 = 0x000010;
pub const PROTO_BIT__FILE: u32 = 0x000020;
pub const PROTO_BIT__PDU: u32 = 0x000040;
pub const PROTO_BIT__TEREDO: u32 = 0x000080;
pub const PROTO_BIT__GTP: u32 = 0x000100;
pub const PROTO_BIT__MPLS: u32 = 0x000200;
pub const PROTO_BIT__VLAN: u32 = 0x000400;
pub const PROTO_BIT__ETH: u32 = 0x000800;
pub const PROTO_BIT__TCP_EMBED_ICMP: u32 = 0x001000;
pub const PROTO_BIT__UDP_EMBED_ICMP: u32 = 0x002000;
pub const PROTO_BIT__ICMP_EMBED_ICMP: u32 = 0x004000;
pub const PROTO_BIT__ICMP_EMBED_OTHER: u32 = 0x008000;
pub const PROTO_BIT__IP6_EXT: u32 = 0x010000;
pub const PROTO_BIT__CISCO_META_DATA: u32 = 0x020000;
pub const PROTO_BIT__VXLAN: u32 = 0x040000;
pub const PROTO_BIT__UDP_TUNNELED: u32 = 0x080000;
pub const PROTO_BIT__OTHER: u32 = 0x100000;
pub const PROTO_BIT__GENEVE: u32 = 0x200000;
pub const PROTO_BIT__ARP: u32 = 0x400000;
pub const PROTO_BIT__ALL: u32 = 0x7FFFFF;
pub const PROTO_BIT__TUNNEL_DECAP: u32 = 0x800000;

pub const PROTO_BIT__ICMP_EMBED: u32 = 
    PROTO_BIT__TCP_EMBED_ICMP | PROTO_BIT__UDP_EMBED_ICMP | 
    PROTO_BIT__ICMP_EMBED_ICMP | PROTO_BIT__ICMP_EMBED_OTHER;

pub const PROTO_BIT__ANY_UDP_TUNNEL: u32 = 
    PROTO_BIT__GTP | PROTO_BIT__TEREDO | PROTO_BIT__VXLAN | PROTO_BIT__GENEVE;

pub const PROTO_BIT__ANY_IP: u32 = 
    PROTO_BIT__IP | PROTO_BIT__TCP | PROTO_BIT__UDP | PROTO_BIT__ICMP;

pub const PROTO_BIT__ANY_PDU: u32 = 
    PROTO_BIT__TCP | PROTO_BIT__UDP | PROTO_BIT__PDU;

pub const PROTO_BIT__ANY_SSN: u32 = 
    PROTO_BIT__ANY_IP | PROTO_BIT__PDU | PROTO_BIT__FILE | PROTO_BIT__USER;

pub const PROTO_BIT__ANY_TYPE: u32 = 
    PROTO_BIT__ANY_SSN | PROTO_BIT__ARP;

/// Decode flags enum (ground: DecodeFlags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DecodeFlags {
    DecodeErrCksumIp = 0x00000001,
    DecodeErrCksumTcp = 0x00000002,
    DecodeErrCksumUdp = 0x00000004,
    DecodeErrCksumIcmp = 0x00000008,
    DecodeErrBadTtl = 0x00000010,
    DecodePktTrust = 0x00000020,
    DecodeFrag = 0x00000040,
    DecodeMf = 0x00000080,
    DecodeDf = 0x00000100,
    DecodeC2s = 0x00000200,
    DecodeSof = 0x00000400,
    DecodeEof = 0x00000800,
    DecodeGtp = 0x00001000,
    DecodeTcpMss = 0x00002000,
    DecodeTcpTs = 0x00004000,
    DecodeTcpWs = 0x00008000,
    DecodeErrLen = 0x00010000,
}

/// Decode data (ground: DecodeData).
#[derive(Debug, Clone)]
pub struct DecodeData {
    /// ground: decode_data.h:166 `const snort::tcp::TCPHdr* tcph = nullptr;`
    pub tcph: *const crate::protocols::tcp::TCPHdr,
    /// ground: decode_data.h:167 `const snort::udp::UDPHdr* udph = nullptr;`
    pub udph: *const crate::protocols::udp::UDPHdr,
    /// ground: decode_data.h:168 `const snort::icmp::ICMPHdr* icmph = nullptr;`
    /// DEVIATION: ground icmp::ICMPHdr lives in protocols/icmp4.h in this tree;
    /// the Rust port keeps one ICMPHdr type in protocols/icmp4.rs.
    pub icmph: *const crate::protocols::icmp4::ICMPHdr,
    pub sp: u16,
    pub dp: u16,
    pub decode_flags: u32,
    pub pkt_type: PktType,
    /// ground: decode_data.h:176 `snort::ip::IpApi ip_api;` (held BY VALUE)
    pub ip_api: IpApi,
    /// ground: decode_data.h:177 `snort::mpls::MplsHdr mplsHdr = {};` (held BY VALUE)
    pub mpls_hdr: MplsHdr,
}

impl DecodeData {
    pub fn new() -> Self {
        Self {
            tcph: std::ptr::null(),
            udph: std::ptr::null(),
            icmph: std::ptr::null(),
            sp: 0,
            dp: 0,
            decode_flags: 0,
            pkt_type: PktType::None,
            ip_api: IpApi::new(),
            mpls_hdr: MplsHdr::default(),
        }
    }

    /// Reset (ground: reset).
    pub fn reset(&mut self) {
        self.tcph = std::ptr::null();
        self.udph = std::ptr::null();
        self.icmph = std::ptr::null();
        self.sp = 0;
        self.dp = 0;
        self.decode_flags = 0;
        self.pkt_type = PktType::None;
        // ground: decode_data.h:188 `ip_api.reset();`
        self.ip_api.reset();
        // ground: decode_data.h:189 `mplsHdr = {};`
        self.mpls_hdr = MplsHdr::default();
    }

    /// Set packet type (ground: set_pkt_type).
    pub fn set_pkt_type(&mut self, pkt_type: PktType) {
        self.pkt_type = pkt_type;
    }

    /// Get packet type (ground: get_pkt_type).
    pub fn get_pkt_type(&self) -> PktType {
        self.pkt_type
    }
}

/// Get packet type from IP protocol (ground: get_pkt_type_from_ip_proto).
pub fn get_pkt_type_from_ip_proto(_proto: u8) -> PktType {
    // Stub for now — the ground has a switch statement
    PktType::None
}

// ============================================================================
// Bare decode-flag bitmask constants (ground: framework/decode_data.h:151-153)
// ----------------------------------------------------------------------------
// The ground `want_flow` (flow_control.cc:402) ORs these bare constants:
// ```text
// if ( p->ptrs.decode_flags & (DECODE_TCP_MSS | DECODE_TCP_TS | DECODE_TCP_WS) )
// ```
// The DecodeFlags enum above (:105-:107) carries the same values as enum
// variants; these bare `u32` mirrors exist for the bitwise-OR face (the
// packet.rs:216 `DECODE_FRAG` bare-const precedent). Values verbatim ground.
// ============================================================================

/// ground: `DECODE_TCP_MSS = 0x00002000` (decode_data.h:151).
pub const DECODE_TCP_MSS: u32 = 0x00002000;

/// ground: `DECODE_TCP_TS = 0x00004000` (decode_data.h:152).
pub const DECODE_TCP_TS: u32 = 0x00004000;

/// ground: `DECODE_TCP_WS = 0x00008000` (decode_data.h:153).
pub const DECODE_TCP_WS: u32 = 0x00008000;
