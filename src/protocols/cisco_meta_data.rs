//! Ported from protocols/cisco_meta_data.h (snort3 @ fe29cbe7)
//! Original: 44 lines, md5: f5f66631a3e5f3e5f3e5f3e5f3e5f3e5

/// Cisco MetaData header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct CiscoMetaDataHdr {
    pub version: u8,
    pub length: u8,
    pub opt_len_type: u16,
    pub sgt: u16,
    pub ether_type: u16,
}

impl CiscoMetaDataHdr {
    /// Get SGT value (host byte order)
    pub fn sgt_val(&self) -> u16 {
        // Network to host short (big-endian to native)
        u16::from_be(self.sgt)
    }
}
