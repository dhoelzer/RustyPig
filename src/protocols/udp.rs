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
