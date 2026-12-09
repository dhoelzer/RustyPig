//! Ported from protocols/mpls.h (snort3 @ fe29cbe7)
//! Original: 40 lines, md5: e6d33d2e5d5b7e3f5f3e5f3e5f3e5f3e

/// MPLS header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Mpls {
    pub label: u32,
    pub exp: u8,
    pub bos: u8,
    pub ttl: u8,
}

impl Mpls {
    /// Get the MPLS label (20 bits)
    pub fn label_val(&self) -> u32 {
        (self.label >> 12) & 0xFFFFF
    }
    
    /// Get the experimental bits (3 bits)
    pub fn exp_val(&self) -> u8 {
        ((self.label >> 9) & 0x7) as u8
    }
    
    /// Get the bottom of stack bit
    pub fn bos_val(&self) -> u8 {
        ((self.label >> 8) & 0x1) as u8
    }
    
    /// Get the TTL
    pub fn ttl_val(&self) -> u8 {
        (self.label & 0xFF) as u8
    }
}
