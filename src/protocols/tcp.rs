//! Ported from protocols/tcp.h (snort3 @ fe29cbe7)
//! Original: 191 lines, md5: a7ac7b82ce15c24d57b2fb9114a52cf9

/// TCP header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Tcp {
    pub source: u16,
    pub dest: u16,
    pub seq: u32,
    pub ack_seq: u32,
    pub doff: u8,
    pub fin: u8,
    pub syn: u8,
    pub rst: u8,
    pub psh: u8,
    pub ack: u8,
    pub urg: u8,
    pub ece: u8,
    pub cwr: u8,
    pub window: u16,
    pub check: u16,
    pub urg_ptr: u16,
}

impl Tcp {
    /// Get source port (host byte order)
    pub fn source_port(&self) -> u16 {
        u16::from_be(self.source)
    }
    
    /// Get destination port (host byte order)
    pub fn dest_port(&self) -> u16 {
        u16::from_be(self.dest)
    }
    
    /// Get sequence number (host byte order)
    pub fn sequence(&self) -> u32 {
        u32::from_be(self.seq)
    }
    
    /// Get acknowledgment number (host byte order)
    pub fn ack_number(&self) -> u32 {
        u32::from_be(self.ack_seq)
    }
    
    /// Get data offset (header length in 32-bit words)
    pub fn data_offset(&self) -> u8 {
        (self.doff >> 4) & 0xF
    }
    
    /// Get window size (host byte order)
    pub fn window_size(&self) -> u16 {
        u16::from_be(self.window)
    }
    
    /// Get checksum (host byte order)
    pub fn checksum(&self) -> u16 {
        u16::from_be(self.check)
    }
    
    /// Get urgent pointer (host byte order)
    pub fn urgent_pointer(&self) -> u16 {
        u16::from_be(self.urg_ptr)
    }
}

/// TCP flags
pub mod tcp_flags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;
}
