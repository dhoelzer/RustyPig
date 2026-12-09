//! Ported from protocols/vlan.h (snort3 @ fe29cbe7)
//! Original: 51 lines, md5: e68dcca97e07de298204e9f7243d9e92

/// VLAN header (802.1Q)
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Vlan {
    pub priority: u8,
    pub drop_eligible: u8,
    pub vlan_id: u16,
    pub ether_type: u16,
}

impl Vlan {
    /// Get the priority code point (3 bits)
    pub fn pcp(&self) -> u8 {
        (self.priority >> 5) & 0x7
    }
    
    /// Get the drop eligible indicator (1 bit)
    pub fn dei(&self) -> u8 {
        (self.priority >> 4) & 0x1
    }
    
    /// Get the VLAN identifier (12 bits)
    pub fn vid(&self) -> u16 {
        self.vlan_id & 0xFFF
    }
}
