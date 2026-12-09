//! Ported from protocols/geneve.h (snort3 @ fe29cbe7)
//! Original: 61 lines, md5: 10cfe860d4dab013aca85b7cdbdde9a2

/// Geneve header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Geneve {
    pub ver: u8,
    pub opt_len: u8,
    pub oam: u8,
    pub critical: u8,
    pub protocol_type: u16,
    pub vni: u32,
    pub reserved: u8,
}

impl Geneve {
    /// Get version
    pub fn version(&self) -> u8 {
        (self.ver >> 6) & 0x3
    }
    
    /// Get option length (in 4-byte words)
    pub fn option_length(&self) -> u8 {
        (self.opt_len & 0x3F) * 4
    }
    
    /// Check if OAM packet
    pub fn is_oam(&self) -> bool {
        (self.ver & 0x20) != 0
    }
    
    /// Check if critical options present
    pub fn has_critical(&self) -> bool {
        (self.ver & 0x10) != 0
    }
    
    /// Get protocol type (host byte order)
    pub fn protocol_type(&self) -> u16 {
        u16::from_be(self.protocol_type)
    }
    
    /// Get VNI (Virtual Network Identifier)
    pub fn vni(&self) -> u32 {
        u32::from_be(self.vni) & 0xFFFFFF
    }
}
