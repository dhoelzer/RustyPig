//! pcrm.h — Packet Classification-Rule Manager (row 984).
//!
//! Ground: pcrm.h :25-:58 (59 L),
//! pcrm.cc :1-:143 (143 L).
//!
//! Rule groups by source and dest ports as well as any (generic refers to any).

use crate::ports::port_item::SFPO_MAX_PORTS;
use crate::ports::port_group::RuleGroup;

/// ANYPORT constant (pcrm.h :35).
pub const ANYPORT: i32 = -1;

/// Port rule map (pcrm.h :37-:49).
#[derive(Debug)]
pub struct PortRuleMap {
    pub prm_num_dst_rules: i32,
    pub prm_num_src_rules: i32,
    pub prm_num_generic_rules: i32,
    pub prm_num_dst_groups: i32,
    pub prm_num_src_groups: i32,
    // src_port, dst_port, generic are un-landed (depend on RuleGroup)
    pub _placeholder: *mut std::os::raw::c_void,
}

impl PortRuleMap {
    /// Create a new port rule map (pcrm.cc).
    pub fn new() -> Self {
        Self {
            prm_num_dst_rules: 0,
            prm_num_src_rules: 0,
            prm_num_generic_rules: 0,
            prm_num_dst_groups: 0,
            prm_num_src_groups: 0,
            _placeholder: std::ptr::null_mut(),
        }
    }
}

/// Create a new port rule map (pcrm.h :51).
pub fn prm_new_map() -> *mut PortRuleMap {
    Box::into_raw(Box::new(PortRuleMap::new()))
}

/// Find rule group for TCP (pcrm.h :53).
pub fn prm_find_rule_group_tcp(
    _map: *mut PortRuleMap,
    _src_port: i32,
    _dst_port: i32,
) -> i32 {
    // Placeholder — will be implemented when RuleGroup arrays are landed
    0
}

/// Find rule group for UDP (pcrm.h :54).
pub fn prm_find_rule_group_udp(
    _map: *mut PortRuleMap,
    _src_port: i32,
    _dst_port: i32,
) -> i32 {
    // Placeholder — will be implemented when RuleGroup arrays are landed
    0
}

/// Find rule group for IP (pcrm.h :55).
pub fn prm_find_rule_group_ip(
    _map: *mut PortRuleMap,
    _proto: i32,
) -> i32 {
    // Placeholder — will be implemented when RuleGroup arrays are landed
    0
}

/// Find rule group for ICMP (pcrm.h :56).
pub fn prm_find_rule_group_icmp(
    _map: *mut PortRuleMap,
    _type_code: i32,
) -> i32 {
    // Placeholder — will be implemented when RuleGroup arrays are landed
    0
}
