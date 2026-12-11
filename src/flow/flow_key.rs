// flow_key.rs — Phase 1, Step 16 (row 1042).
// Ground: flow/flow_key.h 127 L / 4250 B / md5 7b7521fecaacfaab4cf0eb5dcecbb17b.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// struct SfIp; // un-landed
// struct SnortConfig; // un-landed
// enum PktType; // un-landed
// enum IpProtocol; // un-landed
// struct DAQ_PktHdr_t; // un-landed

/// PktType constants (ground: DAQ_PKTHDR_UNKNOWN).
pub const DAQ_PKTHDR_UNKNOWN: i16 = -1;

/// Flow hash key operations (ground: FlowHashKeyOps).
/// Note: This is a stub — the ground class inherits from HashKeyOperations.
pub struct FlowHashKeyOps {
    // Stub fields
}

impl FlowHashKeyOps {
    pub fn new(_rows: i32) -> Self {
        Self {}
    }

    pub fn do_hash(&self, _k: *const u8, _len: i32) -> u32 {
        // Stub for now
        0
    }

    pub fn key_compare(&self, _k1: *const c_void, _k2: *const c_void) -> bool {
        // Stub for now
        false
    }
}

/// Flow key flags (ground: FlowKey::flags).
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowKeyFlags {
    pub group_used: bool,
    pub tunnel_encapsulated: bool,
    pub padding_bits: u8,
}

/// Flow key (ground: FlowKey).
/// Note: This is a stub — the ground struct has bitfields and complex init methods.
#[derive(Debug, Clone)]
pub struct FlowKey {
    pub ip_l: [u32; 4],  // Low IP
    pub ip_h: [u32; 4],  // High IP
    pub mpls_label: u32,
    pub address_space_id: u32,
    pub tenant_id: u32,
    pub port_l: u16,  // Low Port - 0 if ICMP
    pub port_h: u16,  // High Port - 0 if ICMP
    pub group_l: i16,
    pub group_h: i16,
    pub vlan_tag: u16,
    pub padding: u16,
    pub ip_protocol: u8,
    pub pkt_type: u8,
    pub version: u8,
    pub flags: FlowKeyFlags,
}

impl FlowKey {
    pub fn new() -> Self {
        Self {
            ip_l: [0; 4],
            ip_h: [0; 4],
            mpls_label: 0,
            address_space_id: 0,
            tenant_id: 0,
            port_l: 0,
            port_h: 0,
            group_l: 0,
            group_h: 0,
            vlan_tag: 0,
            padding: 0,
            ip_protocol: 0,
            pkt_type: 0,
            version: 0,
            flags: FlowKeyFlags::default(),
        }
    }

    pub fn init(
        &mut self,
        _config: *const c_void,
        _pkt_type: u8,
        _ip_protocol: u8,
        _src_ip: *const c_void,
        _src_port: u16,
        _dst_ip: *const c_void,
        _dst_port: u16,
        _vlan_id: u16,
        _mpls_id: u32,
        _addr_space_id: u32,
        _tid: u32,
        _significant_groups: bool,
        _group_h: i16,
        _group_l: i16,
    ) -> bool {
        // Stub for now
        false
    }

    pub fn init_mpls(&mut self, _config: *const c_void, _mpls_id: u32) {
        // Stub for now
    }

    pub fn init_vlan(&mut self, _config: *const c_void, _vlan_id: u16) {
        // Stub for now
    }

    pub fn init_address_space(&mut self, _config: *const c_void, _addr_space_id: u32) {
        // Stub for now
    }

    pub fn init_groups(&mut self, _group_h: i16, _group_l: i16, _significant_groups: bool) {
        // Stub for now
    }

    pub fn is_equal(_k1: &FlowKey, _k2: &FlowKey) -> bool {
        // Stub for now — ground uses memcmp
        false
    }
}
