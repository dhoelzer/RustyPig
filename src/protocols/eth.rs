#![allow(non_upper_case_globals)]  // Phase 8: ground-faithful C const names (ETHERTYPE_PPPoE, IPv6) preserved
#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! Ported from protocols/eth.h (snort3 @ fe29cbe7)
//! Original: 75 lines, md5: 619af7185cd748e8500d5e0b3d655c56

/// Ethernet header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Eth {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ether_type: u16,
}

impl Eth {
    /// Get the destination MAC address as a string
    pub fn dst_str(&self) -> String {
        self.dst.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(":")
    }
    
    /// Get the source MAC address as a string
    pub fn src_str(&self) -> String {
        self.src.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(":")
    }
}

/// Ethernet protocol constants
pub mod eth_types {
    pub const ETHERTYPE_IP: u16 = 0x0800;
    pub const ETHERTYPE_ARP: u16 = 0x0806;
    pub const ETHERTYPE_IPV6: u16 = 0x86DD;
    pub const ETHERTYPE_VLAN: u16 = 0x8100;
    pub const ETHERTYPE_MPLS: u16 = 0x8847;
    pub const ETHERTYPE_MPLS_MULTI: u16 = 0x8848;
    pub const ETHERTYPE_PPPoE_DISC: u16 = 0x8863;
    pub const ETHERTYPE_PPPoE: u16 = 0x8864;
}
