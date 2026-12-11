#![allow(non_upper_case_globals)]  // Phase 8: ground-faithful C const names (ETHERTYPE_PPPoE, IPv6) preserved
#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! Ported from protocols/ip.h (snort3 @ fe29cbe7)
//! Original: 250 lines, md5: 53197e83737680c7b1da234e164c7b42

/// IPv4 header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Ip {
    pub h_len: u8,
    pub dscp: u8,
    pub tot_len: u16,
    pub id: u16,
    pub frag_off: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub check: u16,
    pub saddr: u32,
    pub daddr: u32,
}

impl Ip {
    /// Get header length (in 32-bit words)
    pub fn header_length(&self) -> u8 {
        (self.h_len & 0xF) * 4
    }
    
    /// Get DSCP (Differentiated Services Code Point)
    pub fn dscp(&self) -> u8 {
        (self.h_len >> 2) & 0x3F
    }
    
    /// Get ECN (Explicit Congestion Notification)
    pub fn ecn(&self) -> u8 {
        self.h_len & 0x3
    }
    
    /// Get total length (host byte order)
    pub fn total_length(&self) -> u16 {
        u16::from_be(self.tot_len)
    }
    
    /// Get identification
    pub fn identification(&self) -> u16 {
        u16::from_be(self.id)
    }
    
    /// Get fragment offset
    pub fn fragment_offset(&self) -> u16 {
        u16::from_be(self.frag_off)
    }
    
    /// Get TTL
    pub fn ttl(&self) -> u8 {
        self.ttl
    }
    
    /// Get protocol
    pub fn protocol(&self) -> u8 {
        self.protocol
    }
    
    /// Get checksum
    pub fn checksum(&self) -> u16 {
        u16::from_be(self.check)
    }
    
    /// Get source address
    pub fn source_address(&self) -> u32 {
        u32::from_be(self.saddr)
    }
    
    /// Get destination address
    pub fn destination_address(&self) -> u32 {
        u32::from_be(self.daddr)
    }
}

/// IP protocol constants
pub mod ip_protocols {
    pub const ICMP: u8 = 1;
    pub const IGMP: u8 = 2;
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
    pub const IPv6: u8 = 41;
    pub const GRE: u8 = 47;
    pub const ESP: u8 = 50;
    pub const AH: u8 = 51;
    pub const ICMPV6: u8 = 58;
    pub const OSPF: u8 = 89;
}
