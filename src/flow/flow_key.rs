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
#[derive(Debug, Clone, Default)]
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

    /// Serialize the FlowKey to a fixed-size byte array for ZHash storage.
    /// Ground: `FlowHashKeyOps::do_hash` memcpy's the struct into a u32 array
    /// (flow_key.cc:379-431). Rust deviation: explicit little-endian
    /// serialization of the logical fields, since the Rust FlowKey layout
    /// does not match the ground struct layout (bitfields vs plain fields).
    /// The byte representation is used as the hash key; it is NOT required
    /// to match ground's do_hash output (hash distribution only).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        let mut off = 0usize;
        // ip_l: 16 bytes
        for i in 0..4 { buf[off+i*4..off+i*4+4].copy_from_slice(&self.ip_l[i].to_le_bytes()); }
        off += 16;
        // ip_h: 16 bytes
        for i in 0..4 { buf[off+i*4..off+i*4+4].copy_from_slice(&self.ip_h[i].to_le_bytes()); }
        off += 16;
        // mpls_label: 4
        buf[off..off+4].copy_from_slice(&self.mpls_label.to_le_bytes()); off += 4;
        // address_space_id: 4
        buf[off..off+4].copy_from_slice(&self.address_space_id.to_le_bytes()); off += 4;
        // tenant_id: 4
        buf[off..off+4].copy_from_slice(&self.tenant_id.to_le_bytes()); off += 4;
        // port_l: 2, port_h: 2
        buf[off..off+2].copy_from_slice(&self.port_l.to_le_bytes()); off += 2;
        buf[off..off+2].copy_from_slice(&self.port_h.to_le_bytes()); off += 2;
        // group_l: 2, group_h: 2
        buf[off..off+2].copy_from_slice(&self.group_l.to_le_bytes()); off += 2;
        buf[off..off+2].copy_from_slice(&self.group_h.to_le_bytes()); off += 2;
        // vlan_tag: 2
        buf[off..off+2].copy_from_slice(&self.vlan_tag.to_le_bytes()); off += 2;
        // padding: 2
        buf[off..off+2].copy_from_slice(&self.padding.to_le_bytes()); off += 2;
        // ip_protocol: 1
        buf[off] = self.ip_protocol; off += 1;
        // pkt_type: 1
        buf[off] = self.pkt_type; off += 1;
        // version: 1
        buf[off] = self.version; off += 1;
        // flags byte
        buf[off] = (self.flags.group_used as u8) | ((self.flags.tunnel_encapsulated as u8) << 1) | (self.flags.padding_bits << 2);
        buf
    }
}
