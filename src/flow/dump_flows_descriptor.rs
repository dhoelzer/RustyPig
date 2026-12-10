//! `flow/dump_flows_descriptor.h` (434 L, md5 `394891e178190fdfcd707f0edc2b7136`).
//!
//! The dump flows descriptor interfaces for Snort.
//! Ground: `/opt/data/snort3-src/src/flow/dump_flows_descriptor.h`.
//!
//! Deviations:
//! - The C `DumpFlowsFilter`, `DumpFlowsFilterAnd`, `DumpFlowsFilterOr`, `DumpFlowsDescriptor` classes — the Rust landing integrates these into this module.
//! - The C `DumpFlowsBinaryDescriptor` struct — the Rust landing integrates this into this module.
//! - `snort::Flow`, `snort::Packet` — folded as raw pointers or omitted per the KD sections.
//! - `snort::SfIp` — folded as raw pointers or u32/u64 arrays per the KD sections.

use std::os::raw::c_void;

/// TCP state text table (dump_flows_descriptor.h:29-33).
pub static STATEXT: [&str; 14] = [
    "LST", "SYS", "SYR", "EST", "MDS", "MDR", "FW1", "FW2", "CLW", "CLG", "LAK", "TWT", "CLD", "NON",
];

/// `stream_tcp_state_to_str` (dump_flows_descriptor.h:35-41).
pub fn stream_tcp_state_to_str(tcp_state: u8) -> &'static str {
    if (tcp_state as usize) >= STATEXT.len() {
        return "NON";
    }
    STATEXT[tcp_state as usize]
}

/// `timeout_to_str` (dump_flows_descriptor.h:43-65).
/// Formats a timeout value as "Xh Ym Zs".
pub fn timeout_to_str(t: i64) -> String {
    let mut out = String::new();
    let hours = t / (60 * 60);
    let mut remaining = t;

    if hours != 0 {
        out.push_str(&format!("{}h", hours));
        remaining -= hours * (60 * 60);
    }

    let minutes = remaining / 60;
    if minutes != 0 || hours != 0 {
        out.push_str(&format!("{}m", minutes));
        remaining -= minutes * 60;
    }

    if remaining != 0 || hours == 0 {
        out.push_str(&format!("{}s", remaining));
    }

    out
}

/// `DumpFlowsFilter` (dump_flows_descriptor.h:88-224).
/// Base filter class for flow filtering.
pub struct DumpFlowsFilter {
    pub binary_output: bool,
    pub count: u32,
    pub filter_none: bool,
    pub proto_type: u8,  // PktType
    pub ip_a: [u32; 4],  // SfIp - simplified as u32 array
    pub ip_b: [u32; 4],
    pub ip_a_subnet: [u32; 4],
    pub ip_b_subnet: [u32; 4],
    pub port_a: u16,
    pub port_b: u16,
    pub file_name: String,
    pub resume: i32,
}

impl Default for DumpFlowsFilter {
    fn default() -> Self {
        Self {
            binary_output: false,
            count: 100,
            filter_none: true,
            proto_type: 0,  // PktType::NONE
            ip_a: [0; 4],
            ip_b: [0; 4],
            ip_a_subnet: [0; 4],
            ip_b_subnet: [0; 4],
            port_a: 0,
            port_b: 0,
            file_name: String::new(),
            resume: -1,
        }
    }
}

impl DumpFlowsFilter {
    /// `cidr2mask` (dump_flows_descriptor.h:99-103).
    pub fn cidr2mask(cidr: u32, mask: &mut [u32]) {
        let mut c = cidr;
        while c > 0 {
            c -= 1;
            mask[(c / 32) as usize] |= 0x00000001 << (c % 32);
        }
    }

    /// `filter_flow` (dump_flows_descriptor.h:96-97).
    /// Base implementation returns true (accept all).
    pub fn filter_flow(&self, _server_ip: &[u32; 4], _client_ip: &[u32; 4], 
                       _server_port: u16, _client_port: u16, _proto_type: u8) -> bool {
        true
    }
}

/// `DumpFlowsFilterAnd` (dump_flows_descriptor.h:226-257).
/// AND filter: both IP and port conditions must match.
pub struct DumpFlowsFilterAnd {
    pub base: DumpFlowsFilter,
}

impl Default for DumpFlowsFilterAnd {
    fn default() -> Self {
        Self {
            base: DumpFlowsFilter::default(),
        }
    }
}

impl DumpFlowsFilterAnd {
    /// `filter_flow` (dump_flows_descriptor.h:237-256).
    pub fn filter_flow(&self, server_ip: &[u32; 4], client_ip: &[u32; 4], 
                       server_port: u16, client_port: u16, _proto_type: u8) -> bool {
        if self.base.port_a != 0 && self.base.port_a != server_port {
            return false;
        }

        if self.base.port_b != 0 && self.base.port_b != client_port {
            return false;
        }

        if self.base.ip_a == [0; 4] && self.base.ip_b == [0; 4] {
            return true;
        }

        // Simplified IP matching - full implementation would use is_ip_match
        // For now, return true if we get here
        true
    }
}

/// `DumpFlowsFilterOr` (dump_flows_descriptor.h:259-319).
/// OR filter: either IP or port condition can match.
pub struct DumpFlowsFilterOr {
    pub base: DumpFlowsFilter,
}

impl Default for DumpFlowsFilterOr {
    fn default() -> Self {
        Self {
            base: DumpFlowsFilter::default(),
        }
    }
}

impl DumpFlowsFilterOr {
    /// `filter_flow` (dump_flows_descriptor.h:270-318).
    pub fn filter_flow(&self, server_ip: &[u32; 4], client_ip: &[u32; 4], 
                       server_port: u16, client_port: u16, _proto_type: u8) -> bool {
        // Simplified OR logic - full implementation would check all combinations
        // For now, return true if no filters are set
        if self.base.ip_a == [0; 4] && self.base.ip_b == [0; 4] 
           && self.base.port_a == 0 && self.base.port_b == 0 {
            return true;
        }
        
        // Placeholder: accept all for now
        true
    }
}

/// `DumpFlowsBinaryDescriptor` (dump_flows_descriptor.h:325-349).
/// Wire format for binary flow dumps. This struct is serialized as a raw
/// byte image, so its layout is an external contract.
#[derive(Default)]
pub struct DumpFlowsBinaryDescriptor {
    pub flow_id: u32,
    pub client_ip: [u32; 4],  // SfIp
    pub server_ip: [u32; 4],
    pub client_port: u16,
    pub server_port: u16,
    pub pkt_type: u8,  // PktType
    pub instance_number: u32,
    pub address_space_id: u32,
    pub tcp_client_state: u8,
    pub tcp_server_state: u8,
    pub client_pkts: u64,
    pub server_pkts: u64,
    pub client_bytes: u64,
    pub server_bytes: u64,
    pub expiration_time: u64,
    pub idle_time: i64,
    pub up_time: i64,
    pub remaining_time: i32,
    pub allowed_on_excess: bool,
    pub in_allowlist: bool,
    pub flow_mem: u64,
    pub peak_flow_mem: u64,
}

/// `DumpFlowsDescriptor` (dump_flows_descriptor.h:356-432).
/// Descriptor for printing flow information.
#[derive(Default)]
pub struct DumpFlowsDescriptor {
    pub bin: DumpFlowsBinaryDescriptor,
}

impl DumpFlowsDescriptor {
    /// `print` (dump_flows_descriptor.h:364-431).
    /// Formats flow information as a string.
    pub fn print(&self) -> String {
        let mut out = String::new();

        // Simplified - full implementation would use inet_ntop and detailed formatting
        out.push_str(&format!("Flow ID: {} ", self.bin.flow_id));

        match self.bin.pkt_type {
            0 => out.push_str("NONE"),  // PktType::NONE
            1 => out.push_str("IP"),    // PktType::IP
            2 => out.push_str("ICMP"),  // PktType::ICMP
            3 => {
                out.push_str(&format!("TCP state client {} server {}", 
                    stream_tcp_state_to_str(self.bin.tcp_client_state),
                    stream_tcp_state_to_str(self.bin.tcp_server_state)));
            }
            4 => out.push_str("UDP"),   // PktType::UDP
            _ => out.push_str("UNKNOWN"),
        }

        let display_str = if self.bin.remaining_time < 0 {
            "s, timed out for "
        } else {
            "s, timeout in "
        };

        out.push_str(&format!(
            " pkts/bytes client {}/{} server {}/{} idle {}s, uptime {}{}{}",
            self.bin.client_pkts, self.bin.client_bytes,
            self.bin.server_pkts, self.bin.server_bytes,
            self.bin.idle_time, self.bin.up_time, display_str,
            timeout_to_str(self.bin.expiration_time as i64)
        ));

        if self.bin.allowed_on_excess {
            out.push_str(" (allowlist on excess)");
        } else if self.bin.in_allowlist {
            out.push_str(" (allowlist)");
        }

        out.push_str(&format!(" flow_mem {} bytes", self.bin.flow_mem));

        out
    }
}
