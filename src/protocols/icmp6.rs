//! Ported from protocols/icmp6.h (snort3 @ fe29cbe7)
//! Original: 120 lines, md5: 82d1e46945aab1d09a44420819718d93

/// ICMPv6 header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Icmp6 {
    pub type_: u8,
    pub code: u8,
    pub cksum: u32,
}

impl Icmp6 {
    /// Get type
    pub fn icmp_type(&self) -> u8 {
        self.type_
    }
    
    /// Get code
    pub fn icmp_code(&self) -> u8 {
        self.code
    }
    
    /// Get checksum
    pub fn checksum(&self) -> u32 {
        u32::from_be(self.cksum)
    }
}

/// ICMPv6 type constants
pub mod icmp6_types {
    pub const DEST_UNREACH: u8 = 1;
    pub const PACKET_TOO_BIG: u8 = 2;
    pub const TIME_EXCEEDED: u8 = 3;
    pub const PARAM_PROB: u8 = 4;
    pub const ECHO_REQUEST: u8 = 128;
    pub const ECHO_REPLY: u8 = 129;
    pub const MLD_LISTENER_QUERY: u8 = 130;
    pub const MLD_LISTENER_REPORT: u8 = 131;
    pub const MLD_LISTENER_REDUCED: u8 = 132;
    pub const MLD_LISTENER_DONE: u8 = 133;
    pub const ROUTER_SOLICIT: u8 = 133;
    pub const ROUTER_ADVERT: u8 = 134;
    pub const NEIGHBOR_SOLICIT: u8 = 135;
    pub const NEIGHBOR_ADVERT: u8 = 136;
    pub const REDIRECT: u8 = 137;
}
