//! Ported from protocols/udp.h (snort3 @ fe29cbe7)
//! Original: 69 lines, md5: c7671d5dc8bb32080dea47e6e8c37f50

/// UDP header
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Udp {
    pub source: u16,
    pub dest: u16,
    pub len: u16,
    pub check: u16,
}

impl Udp {
    /// Get source port (host byte order)
    pub fn source_port(&self) -> u16 {
        u16::from_be(self.source)
    }
    
    /// Get destination port (host byte order)
    pub fn dest_port(&self) -> u16 {
        u16::from_be(self.dest)
    }
    
    /// Get length (host byte order)
    pub fn length(&self) -> u16 {
        u16::from_be(self.len)
    }
    
    /// Get checksum (host byte order)
    pub fn checksum(&self) -> u16 {
        u16::from_be(self.check)
    }
}

/// UDP protocol constants
pub mod udp_ports {
    pub const UDP_PORT_DNS: u16 = 53;
    pub const UDP_PORT_DHCP: u16 = 67;
    pub const UDP_PORT_DHCPV6: u16 = 547;
    pub const UDP_PORT_NETBIOS: u16 = 137;
    pub const UDP_PORT_NTP: u16 = 123;
    pub const UDP_PORT_SNMP: u16 = 161;
    pub const UDP_PORT_SNMPTRAP: u16 = 162;
    pub const UDP_PORT_SYSLOG: u16 = 514;
}

/// Ground: protocols/udp.h:32-69 — struct UDPHdr
/// The raw UDP header as it appears on the wire.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct UDPHdr {
    pub uh_sport: u16,
    pub uh_dport: u16,
    pub uh_len: u16,
    pub uh_chk: u16,
}

impl UDPHdr {
    /// Ground: udp.h:42 — inline uint16_t src_port() const { return ntohs(uh_sport); }
    pub fn src_port(&self) -> u16 {
        u16::from_be(self.uh_sport)
    }

    /// Ground: udp.h:45 — inline uint16_t dst_port() const { return ntohs(uh_dport); }
    pub fn dst_port(&self) -> u16 {
        u16::from_be(self.uh_dport)
    }

    /// Ground: udp.h:48 — inline uint16_t len() const { return ntohs(uh_len); }
    pub fn len(&self) -> u16 {
        u16::from_be(self.uh_len)
    }

    /// Ground: udp.h:51 — inline uint16_t cksum() const { return ntohs(uh_chk); }
    pub fn cksum(&self) -> u16 {
        u16::from_be(self.uh_chk)
    }

    /// Ground: udp.h:54 — inline uint16_t raw_src_port() const { return uh_sport; }
    pub fn raw_src_port(&self) -> u16 {
        self.uh_sport
    }

    /// Ground: udp.h:57 — inline uint16_t raw_dst_port() const { return uh_dport; }
    pub fn raw_dst_port(&self) -> u16 {
        self.uh_dport
    }

    /// Ground: udp.h:60 — inline uint16_t raw_len() const { return uh_len; }
    pub fn raw_len(&self) -> u16 {
        self.uh_len
    }

    /// Ground: udp.h:63 — inline uint16_t raw_cksum() const { return uh_chk; }
    pub fn raw_cksum(&self) -> u16 {
        self.uh_chk
    }
}
