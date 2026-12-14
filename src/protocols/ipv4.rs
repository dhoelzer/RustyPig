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

    // ---- ground IP4Hdr flag/offset accessors (ipv4.h:77-93) ----
    // The Rust `Ipv4.frag_off` seat stores the RAW wire (big-endian) 16-bit
    // fragment/flags word, exactly like ground `IP4Hdr.ip_off`. Ground reads it
    // through ntohs() in every accessor; the port mirrors that with `.to_be()`
    // (BE -> host), the same idiom the landed `IpApi::off()` uses
    // (ip_api.rs:328 `((*p).frag_off.to_be() & 0x1FFF) << 3`).

    /// ground: ipv4.h:80-81 `inline uint16_t rb() const { return ntohs(ip_off) & 0x8000; }`
    pub fn rb(&self) -> u16 {
        self.frag_off.to_be() & 0x8000
    }

    /// ground: ipv4.h:83-84 `inline uint16_t df() const { return ntohs(ip_off) & 0x4000; }`
    pub fn df(&self) -> u16 {
        self.frag_off.to_be() & 0x4000
    }

    /// ground: ipv4.h:86-87 `inline uint16_t mf() const { return ntohs(ip_off) & 0x2000; }`
    pub fn mf(&self) -> u16 {
        self.frag_off.to_be() & 0x2000
    }

    /// ground: ipv4.h:89-90 `inline uint16_t off() const { return (uint16_t)((ntohs(ip_off) & 0x1FFF) << 3); }`
    /// NOTE: distinct from the pre-divergent `fragment_offset()` (ipv4.rs:48,
    /// which returns the RAW off_w_flags word unmasked/unshifted). Ground's
    /// `off()` masks the 3 flag bits and shifts the 13-bit offset left by 3
    /// (the byte offset), exactly as ported here.
    pub fn off(&self) -> u16 {
        ((self.frag_off.to_be() & 0x1FFF) << 3) as u16
    }

    /// ground: ipv4.h:77-78 `inline uint16_t off_w_flags() const { return ntohs(ip_off); }`
    pub fn off_w_flags(&self) -> u16 {
        self.frag_off.to_be()
    }

    /// ground: ipv4.h:109-110 `inline bool has_options() const { return hlen() > 20; }`
    pub fn has_options(&self) -> bool {
        self.header_length() > 20
    }
}
