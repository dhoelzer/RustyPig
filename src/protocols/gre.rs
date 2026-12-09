//! Ported from protocols/gre.h (snort3 @ fe29cbe7)
//! Original: 51 lines, md5: 7b07af8eb173251c944960c891bae79e

/// GRE header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Gre {
    pub csum: u16,
    pub reserved1: u16,
    pub flags: u16,
    pub proto: u16,
}

impl Gre {
    /// Check if checksum is present
    pub fn has_checksum(&self) -> bool {
        (self.flags & 0x80) != 0
    }
    
    /// Check if routing is present
    pub fn has_routing(&self) -> bool {
        (self.flags & 0x40) != 0
    }
    
    /// Check if key is present
    pub fn has_key(&self) -> bool {
        (self.flags & 0x20) != 0
    }
    
    /// Check if sequence number is present
    pub fn has_sequence(&self) -> bool {
        (self.flags & 0x10) != 0
    }
}

/// GRE protocol constants
pub mod gre_protos {
    pub const GRE_IP: u16 = 0x0800;
    pub const GRE_NWIP: u16 = 0x0800;
    pub const GRE_PUP: u16 = 0x0207;
    pub const GRE_ARP: u16 = 0x0806;
    pub const GRE_IPX: u16 = 0x8137;
    pub const GRE_IPV6: u16 = 0x86DD;
    pub const GRE_MPLS: u16 = 0x8847;
    pub const GRE_MPLS_MULTI: u16 = 0x8848;
}
