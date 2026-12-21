//! pcrm.h — Packet Classification-Rule Manager (row 984).
//!
//! Ground: pcrm.h :25-:58 (59 L),
//! pcrm.cc :1-:143 (143 L).
//!
//! Rule groups by source and dest ports as well as any (generic refers to any).

use crate::ports::port_group::RuleGroup;

/// ANYPORT constant (pcrm.h :35).
pub const ANYPORT: i32 = -1;

/// MAX_PORTS constant (packet.h).
pub const MAX_PORTS: usize = 65536;

/// Port rule map (pcrm.h :37-:49).
#[derive(Debug)]
pub struct PortRuleMap {
    pub prm_num_dst_rules: i32,
    pub prm_num_src_rules: i32,
    pub prm_num_generic_rules: i32,
    pub prm_num_dst_groups: i32,
    pub prm_num_src_groups: i32,
    /// Source port rule groups (pcrm.h :46).
    pub prm_src_port: [*mut RuleGroup; MAX_PORTS],
    /// Destination port rule groups (pcrm.h :47).
    pub prm_dst_port: [*mut RuleGroup; MAX_PORTS],
    /// Generic rule group (pcrm.h :48).
    pub prm_generic: *mut RuleGroup,
}

impl PortRuleMap {
    /// Create a new port rule map (pcrm.cc :47-:50).
    pub fn new() -> Self {
        Self {
            prm_num_dst_rules: 0,
            prm_num_src_rules: 0,
            prm_num_generic_rules: 0,
            prm_num_dst_groups: 0,
            prm_num_src_groups: 0,
            prm_src_port: [std::ptr::null_mut(); MAX_PORTS],
            prm_dst_port: [std::ptr::null_mut(); MAX_PORTS],
            prm_generic: std::ptr::null_mut(),
        }
    }
}

/// Create a new port rule map (pcrm.h :51, pcrm.cc :47-:50).
///
/// HYGIENE: ground `prmNewMap` is `snort_calloc(sizeof(PORT_RULE_MAP))` (pcrm.cc :47-:50)
/// — a ZEROED HEAP alloc. The prior Rust body was `Box::into_raw(Box::new(PortRuleMap::new()))`,
/// and `PortRuleMap::new()` builds the two `[*mut RuleGroup; MAX_PORTS(=65536)]` arrays as
/// ~512 KiB STACK temporaries (~1 MiB total), overflowing the stack in the pcrm_callable_faces
/// parity test (SIGABRT). PortRuleMap is all-POD (i32 counters + raw pointers, zero == null),
/// so a zeroed heap alloc is both ground-faithful AND avoids the stack construction.
pub fn prm_new_map() -> *mut PortRuleMap {
    let layout = std::alloc::Layout::new::<PortRuleMap>();
    // SAFETY: PortRuleMap is POD (no Drop, all-zero == the ground calloc's zeroed state);
    // alloc_zeroed returns null on OOM, matching calloc's failure face.
    unsafe { std::alloc::alloc_zeroed(layout) as *mut PortRuleMap }
}

/// Find rule group (pcrm.cc :77-:111).
///
/// Given a PORT_RULE_MAP, this function selects the RuleGroup or
/// RuleGroups necessary to fully match a given dport, sport pair.
///
/// Returns:
/// - 0: Don't evaluate
/// - 1: There are port groups to evaluate
fn prm_find_rule_group(
    p: *mut PortRuleMap,
    dport: i32,
    sport: i32,
    src: *mut *mut RuleGroup,
    dst: *mut *mut RuleGroup,
    generic: *mut *mut RuleGroup,
) -> i32 {
    if p.is_null() {
        return 0;
    }

    unsafe {
        let map = &*p;
        
        // Initialize output pointers to null
        if !src.is_null() {
            *src = std::ptr::null_mut();
        }
        if !dst.is_null() {
            *dst = std::ptr::null_mut();
        }
        if !generic.is_null() {
            *generic = std::ptr::null_mut();
        }

        // Check destination port
        if dport != ANYPORT && (dport as usize) < MAX_PORTS {
            if !dst.is_null() {
                *dst = map.prm_dst_port[dport as usize];
            }
        }

        // Check source port
        if sport != ANYPORT && (sport as usize) < MAX_PORTS {
            if !src.is_null() {
                *src = map.prm_src_port[sport as usize];
            }
        }

        // If no Src/Dst rules - use the generic set, if any exist
        if !map.prm_generic.is_null() {
            let generic_ref = &*map.prm_generic;
            if generic_ref.rule_count > 0 {
                // Note: The ground checks SnortConfig::get_conf()->fast_pattern_config->get_split_any_any()
                // For now, we'll use the generic if there's no src or dst
                let has_src = !src.is_null() && !(*src).is_null();
                let has_dst = !dst.is_null() && !(*dst).is_null();
                
                if !has_src && !has_dst {
                    if !generic.is_null() {
                        *generic = map.prm_generic;
                    }
                }
            }
        }

        // Return 1 if any rule group was found
        let has_src = !src.is_null() && !(*src).is_null();
        let has_dst = !dst.is_null() && !(*dst).is_null();
        let has_gen = !generic.is_null() && !(*generic).is_null();

        if has_src || has_dst || has_gen {
            return 1;
        }
    }

    0
}

/// Find rule group for IP (pcrm.h :55, pcrm.cc :120-:124).
pub fn prm_find_rule_group_ip(
    prm: *mut PortRuleMap,
    ip_proto: i32,
    ip_group: *mut *mut RuleGroup,
    generic: *mut *mut RuleGroup,
) -> i32 {
    let mut src: *mut RuleGroup = std::ptr::null_mut();
    prm_find_rule_group(prm, ip_proto, ANYPORT, &mut src, ip_group, generic)
}

/// Find rule group for ICMP (pcrm.h :56, pcrm.cc :126-:130).
pub fn prm_find_rule_group_icmp(
    prm: *mut PortRuleMap,
    type_: i32,
    type_group: *mut *mut RuleGroup,
    generic: *mut *mut RuleGroup,
) -> i32 {
    let mut src: *mut RuleGroup = std::ptr::null_mut();
    prm_find_rule_group(prm, type_, ANYPORT, &mut src, type_group, generic)
}

/// Find rule group for TCP (pcrm.h :53, pcrm.cc :132-:136).
pub fn prm_find_rule_group_tcp(
    prm: *mut PortRuleMap,
    dport: i32,
    sport: i32,
    src: *mut *mut RuleGroup,
    dst: *mut *mut RuleGroup,
    generic: *mut *mut RuleGroup,
) -> i32 {
    prm_find_rule_group(prm, dport, sport, src, dst, generic)
}

/// Find rule group for UDP (pcrm.h :54, pcrm.cc :138-:142).
pub fn prm_find_rule_group_udp(
    prm: *mut PortRuleMap,
    dport: i32,
    sport: i32,
    src: *mut *mut RuleGroup,
    dst: *mut *mut RuleGroup,
    generic: *mut *mut RuleGroup,
) -> i32 {
    prm_find_rule_group(prm, dport, sport, src, dst, generic)
}
