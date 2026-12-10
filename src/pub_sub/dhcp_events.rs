//! `pub_sub/dhcp_events.h` (112 L, md5 `f93dc60be591594136c1f0be6dd482e0`).
//!
//! DHCP events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/dhcp_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :25, :60) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :27, :62) — folded as raw pointer.
//! - `DHCP_OP55_MAX_SIZE`/`DHCP_OP60_MAX_SIZE` macros (ground :21-22) — folded as consts.

use std::os::raw::c_void;

/// `DHCP_OP55_MAX_SIZE` (dhcp_events.h:21).
pub const DHCP_OP55_MAX_SIZE: usize = 64;

/// `DHCP_OP60_MAX_SIZE` (dhcp_events.h:22).
pub const DHCP_OP60_MAX_SIZE: usize = 64;

/// `DHCPInfoEvent` (dhcp_events.h:25-55).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct DHCPInfoEvent {
    pkt: *const c_void, // const snort::Packet* (ground :50)
    ip_address: u32, // (ground :51)
    eth_addr: [u8; 6], // (ground :52)
    subnet_mask: u32, // (ground :53)
    lease_secs: u32, // (ground :54)
    router: u32, // (ground :55)
}

impl DHCPInfoEvent {
    /// Constructor (dhcp_events.h:27-33).
    pub fn new(p: *const c_void, ip_address: u32, eth: &[u8; 6], subnet_mask: u32, lease_secs: u32, router: u32) -> Self {
        let mut eth_addr = [0u8; 6];
        eth_addr.copy_from_slice(eth);
        Self { pkt: p, ip_address, eth_addr, subnet_mask, lease_secs, router }
    }

    /// `get_packet` (dhcp_events.h:35-36, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }

    /// `get_ip_address` (dhcp_events.h:38-39).
    pub fn get_ip_address(&self) -> u32 {
        self.ip_address
    }

    /// `get_eth_addr` (dhcp_events.h:41-42).
    pub fn get_eth_addr(&self) -> &[u8; 6] {
        &self.eth_addr
    }

    /// `get_subnet_mask` (dhcp_events.h:44-45).
    pub fn get_subnet_mask(&self) -> u32 {
        self.subnet_mask
    }

    /// `get_lease_secs` (dhcp_events.h:47-48).
    pub fn get_lease_secs(&self) -> u32 {
        self.lease_secs
    }

    /// `get_router` (dhcp_events.h:50-51).
    pub fn get_router(&self) -> u32 {
        self.router
    }
}

/// `DHCPDataEvent` (dhcp_events.h:60-102).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct DHCPDataEvent {
    pkt: *const c_void, // const snort::Packet* (ground :96)
    op55_len: u32, // (ground :97)
    op60_len: u32, // (ground :98)
    op55: [u8; DHCP_OP55_MAX_SIZE], // (ground :99)
    op60: [u8; DHCP_OP60_MAX_SIZE], // (ground :100)
    eth_addr: [u8; 6], // (ground :101)
}

impl DHCPDataEvent {
    /// Constructor (dhcp_events.h:62-70).
    pub fn new(p: *const c_void, op55_len: u32, op60_len: u32, op55_val: &[u8], op60_val: &[u8], eth: &[u8; 6]) -> Self {
        let mut op55 = [0u8; DHCP_OP55_MAX_SIZE];
        let len55 = std::cmp::min(op55_len as usize, DHCP_OP55_MAX_SIZE);
        op55[..len55].copy_from_slice(&op55_val[..len55]);
        
        let mut op60 = [0u8; DHCP_OP60_MAX_SIZE];
        if op60_len > 0 {
            let len60 = std::cmp::min(op60_len as usize, DHCP_OP60_MAX_SIZE);
            op60[..len60].copy_from_slice(&op60_val[..len60]);
        }
        
        let mut eth_addr = [0u8; 6];
        eth_addr.copy_from_slice(eth);
        
        Self { pkt: p, op55_len, op60_len, op55, op60, eth_addr }
    }

    /// `get_packet` (dhcp_events.h:72-73, override).
    pub fn get_packet(&self) -> *const c_void {
        self.pkt
    }

    /// `get_op55_len` (dhcp_events.h:75-76).
    pub fn get_op55_len(&self) -> u32 {
        self.op55_len
    }

    /// `get_op60_len` (dhcp_events.h:78-79).
    pub fn get_op60_len(&self) -> u32 {
        self.op60_len
    }

    /// `get_op55` (dhcp_events.h:81-82).
    pub fn get_op55(&self) -> &[u8; DHCP_OP55_MAX_SIZE] {
        &self.op55
    }

    /// `get_op60` (dhcp_events.h:84-85).
    pub fn get_op60(&self) -> &[u8; DHCP_OP60_MAX_SIZE] {
        &self.op60
    }

    /// `get_eth_addr` (dhcp_events.h:87-88).
    pub fn get_eth_addr(&self) -> &[u8; 6] {
        &self.eth_addr
    }
}
