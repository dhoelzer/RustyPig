//! Ported from protocols/icmp4.h (snort3 @ fe29cbe7)
//! Original: 156 lines, md5: 1a9126d08c2641368e9ac1307b1a8c03

/// ICMPv4 header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Icmp4 {
    pub type_: u8,
    pub code: u8,
    pub cksum: u16,
    pub id: u16,
    pub seq: u16,
}

impl Icmp4 {
    /// Get type (host byte order)
    pub fn icmp_type(&self) -> u8 {
        self.type_
    }
    
    /// Get code
    pub fn icmp_code(&self) -> u8 {
        self.code
    }
    
    /// Get checksum
    pub fn checksum(&self) -> u16 {
        u16::from_be(self.cksum)
    }
    
    /// Get ID (for echo requests/replies)
    pub fn id(&self) -> u16 {
        u16::from_be(self.id)
    }
    
    /// Get sequence number (for echo requests/replies)
    pub fn seq(&self) -> u16 {
        u16::from_be(self.seq)
    }
}

/// ICMPv4 type constants
pub mod icmp4_types {
    pub const ECHO_REPLY: u8 = 0;
    pub const ECHO_REQUEST: u8 = 8;
    pub const DEST_UNREACH: u8 = 3;
    pub const SOURCE_QUENCH: u8 = 4;
    pub const REDIRECT: u8 = 5;
    pub const TIME_EXCEEDED: u8 = 11;
    pub const PARAM_PROB: u8 = 12;
    pub const TIMESTAMP_REQUEST: u8 = 13;
    pub const TIMESTAMP_REPLY: u8 = 14;
}

/// Ground: protocols/icmp4.h:42-100 — struct ICMPHdr
/// The raw ICMP header as it appears on the wire.
/// Note: Ground has a complex union; this is a simplified version.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct ICMPHdr {
    pub type_: u8,
    pub code: u8,
    pub csum: u16,
    pub data: [u8; 4],  /* Simplified: union field as 4 bytes */
}

impl ICMPHdr {
    /// Get type
    pub fn icmp_type(&self) -> u8 {
        self.type_
    }

    /// Get code
    pub fn icmp_code(&self) -> u8 {
        self.code
    }

    /// Get checksum (host byte order)
    pub fn cksum(&self) -> u16 {
        u16::from_be(self.csum)
    }

    /// Get raw checksum
    pub fn raw_cksum(&self) -> u16 {
        self.csum
    }
}
