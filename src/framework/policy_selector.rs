// policy_selector.rs — Phase 1, Step 10 (row 1036).
// Ground: framework/policy_selector.h 99 L / 2881 B / md5 5578833b5dfb688437c917dc12b5a1e6.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// struct _daq_flow_stats; // un-landed
// struct _daq_pkt_hdr; // un-landed
// struct SnortConfig; // un-landed
// struct Module; // un-landed

/// Policy select stats (ground: PolicySelectStats).
#[derive(Debug, Clone, Default)]
pub struct PolicySelectStats {
    pub packets: u64,
    pub no_match: u64,
}

/// Policy select use (ground: PolicySelectUse).
#[derive(Debug, Clone, Default)]
pub struct PolicySelectUse {
    pub name: String,
    pub network_index: u32,
    pub inspection_index: u32,
    pub ips_index: u32,
}

impl PolicySelectUse {
    pub fn stringify(&self) -> String {
        format!("file = {}", self.name)
    }
}

/// Policy selector API (ground: PolicySelectorApi).
/// Note: This is a stub — Rust uses trait objects instead of virtual tables.
pub struct PolicySelectorApi {
    pub base: *const c_void, // BaseApi
    pub ctor: Option<fn(*mut c_void) -> *mut c_void>,
    pub dtor: Option<fn(*mut c_void)>,
}

/// Policy selector trait (ground: PolicySelector).
/// Note: This is a stub — Rust uses trait objects instead of virtual tables.
pub trait PolicySelector {
    fn select_default_policies_pkt(&self, _pkt: *const c_void, _config: *const c_void) -> bool {
        false
    }

    fn select_default_policies_flow(&self, _flow: *const c_void, _config: *const c_void) -> bool {
        false
    }

    fn show(&self) {}

    fn get_api(&self) -> *const PolicySelectorApi {
        std::ptr::null()
    }
}

/// Free policy selector (ground: PolicySelector::free_policy_selector).
pub fn free_policy_selector(_ps: *mut c_void) {
    // Stub for now
}
