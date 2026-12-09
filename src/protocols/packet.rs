//! Ported from protocols/packet.h (snort3 @ fe29cbe7)
//! Original: 156 lines, md5: 1be562b2779b7b8d21cdf6122893645a

/// Packet structure
#[derive(Debug, Clone)]
pub struct Packet {
    pub data: Vec<u8>,
    pub linktype: u16,
    pub caplen: u32,
    pub len: u32,
}

impl Packet {
    /// Create a new packet from data
    pub fn new(data: Vec<u8>, linktype: u16) -> Self {
        let len = data.len() as u32;
        Self {
            data,
            linktype,
            caplen: len,
            len,
        }
    }
    
    /// Get packet data as slice
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    
    /// Get packet data as mutable slice
    pub fn data_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }
    
    /// Get linktype
    pub fn linktype(&self) -> u16 {
        self.linktype
    }
    
    /// Get captured length
    pub fn caplen(&self) -> u32 {
        self.caplen
    }
    
    /// Get original length
    pub fn len(&self) -> u32 {
        self.len
    }
    
    /// Check if packet is empty
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// Link-layer type constants
pub mod linktypes {
    pub const NULL: u16 = 0;
    pub const ETHERNET: u16 = 1;
    pub const TOKEN_RING: u16 = 6;
    pub const SLIP: u16 = 8;
    pub const PPP: u16 = 50;
    pub const FRELAY: u16 = 15;
    pub const LOOPBACK: u16 = 772;
    pub const LINUX_SLL: u16 = 113;
    pub const RAW: u16 = 101;
}
