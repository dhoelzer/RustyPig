//! Ported from protocols/ipv6.h (snort3 @ fe29cbe7)
//! Original: 226 lines, md5: 45b2f5efc2788f5ebc9011a40e7c5b54

/// IPv6 header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Ipv6 {
    pub version_class: u32,
    pub payload_len: u16,
    pub next_hdr: u8,
    pub hop_limit: u8,
    pub saddr: [u32; 4],
    pub daddr: [u32; 4],
}

impl Ipv6 {
    /// Get version
    pub fn version(&self) -> u8 {
        ((self.version_class >> 28) & 0xF) as u8
    }
    
    /// Get traffic class
    pub fn traffic_class(&self) -> u8 {
        ((self.version_class >> 20) & 0xFF) as u8
    }
    
    /// Get flow label
    pub fn flow_label(&self) -> u32 {
        self.version_class & 0xFFFFF
    }
    
    /// Get payload length (host byte order)
    pub fn payload_length(&self) -> u16 {
        u16::from_be(self.payload_len)
    }
    
    /// Get next header
    pub fn next_header(&self) -> u8 {
        self.next_hdr
    }
    
    /// Get hop limit
    pub fn hop_limit(&self) -> u8 {
        self.hop_limit
    }
    
    /// Get source address
    pub fn source_address(&self) -> [u32; 4] {
        self.saddr
    }
    
    /// Get destination address
    pub fn destination_address(&self) -> [u32; 4] {
        self.daddr
    }
}
