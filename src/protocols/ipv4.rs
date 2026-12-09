//! Ported from protocols/ipv4.h (snort3 @ fe29cbe7)
//! Original: 691 lines, md5: 700131617a824120707a54fa8332b782

/// IPv4 header (extended version)
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Ipv4 {
    pub version: u8,
    pub ihl: u8,
    pub tos: u8,
    pub tot_len: u16,
    pub id: u16,
    pub frag_off: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub check: u16,
    pub saddr: u32,
    pub daddr: u32,
}

impl Ipv4 {
    /// Get version
    pub fn version(&self) -> u8 {
        (self.version >> 4) & 0xF
    }
    
    /// Get header length
    pub fn header_length(&self) -> u8 {
        (self.ihl & 0xF) * 4
    }
    
    /// Get Type of Service
    pub fn tos(&self) -> u8 {
        self.tos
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
    
    /// Check if this is a fragment
    pub fn is_fragment(&self) -> bool {
        (self.frag_off & 0x1FFF) != 0 || (self.frag_off & 0x2000) != 0
    }
    
    /// Check if more fragments follow
    pub fn more_fragments(&self) -> bool {
        (self.frag_off & 0x2000) != 0
    }
}
