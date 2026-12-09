//! Ported from protocols/packet_manager.h (snort3 @ fe29cbe7)
//! Original: 98 lines, md5: d6774515fffd0e1a105df7e65b30ac22

use crate::protocols::packet::Packet;

/// Packet manager for handling packet allocation and reuse
pub struct PacketManager {
    packets: Vec<Packet>,
}

impl PacketManager {
    /// Create a new packet manager
    pub fn new() -> Self {
        Self {
            packets: Vec::new(),
        }
    }
    
    /// Allocate a new packet
    pub fn alloc(&mut self, data: Vec<u8>, linktype: u16) -> Packet {
        Packet::new(data, linktype)
    }
    
    /// Reuse a packet
    pub fn reuse(&mut self, packet: Packet) {
        self.packets.push(packet);
    }
    
    /// Get packet count
    pub fn packet_count(&self) -> usize {
        self.packets.len()
    }
}

impl Default for PacketManager {
    fn default() -> Self {
        Self::new()
    }
}
