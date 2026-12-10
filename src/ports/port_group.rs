//! port_group.h — port group (row 983).
//!
//! Ground: port_group.h :25-:93 (94 L),
//! port_group.cc :1-:103 (103 L).
//!
//! RuleGroup contains a set of fast patterns in the form of an MPSE and a
//! set of non-fast-pattern (nfp) rules.

/// Rule node (port_group.h :45-:50).
#[derive(Debug)]
pub struct RuleNode {
    pub rn_next: *mut RuleNode,
    pub rn_rule_data: *mut std::os::raw::c_void,
    pub i_rule_node_id: i32,
}

/// Pattern matcher type (port_group.h :54).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternMatcherType {
    Pkt = 0,
    File = 1,
    Pdu = 2,
}

/// Pattern matcher (port_group.h :52-:65).
#[derive(Debug)]
pub struct PatternMatcher {
    pub type_: PatternMatcherType,
    pub name: *const std::os::raw::c_char,
    pub raw_data: bool,
    // MpseGroup and IpsOption are un-landed
    pub _placeholder: *mut std::os::raw::c_void,
}

/// Rule group (port_group.h :67-:91).
#[derive(Debug, Default)]
pub struct RuleGroup {
    /// Non-fast-pattern list head (port_group.h :73).
    pub nfp_head: *mut RuleNode,
    /// Non-fast-pattern list tail (port_group.h :74).
    pub nfp_tail: *mut RuleNode,
    /// Detection option tree (port_group.h :81).
    pub nfp_tree: *mut std::os::raw::c_void,
    /// Rule count (port_group.h :83).
    pub rule_count: u32,
    /// NFP rule count (port_group.h :84).
    pub nfp_rule_count: u32,
}

impl RuleGroup {
    /// Create a new rule group (port_group.h :69).
    pub fn new() -> Self {
        Self {
            nfp_head: std::ptr::null_mut(),
            nfp_tail: std::ptr::null_mut(),
            nfp_tree: std::ptr::null_mut(),
            rule_count: 0,
            nfp_rule_count: 0,
        }
    }

    /// Add a rule (port_group.cc).
    pub fn add_rule(&mut self) {
        // Placeholder — will be implemented when MPSE is landed
    }

    /// Add a non-fast-pattern rule (port_group.cc).
    pub fn add_nfp_rule(&mut self, _rule: *mut std::os::raw::c_void) -> bool {
        // Placeholder — will be implemented when MPSE is landed
        false
    }

    /// Delete non-fast-pattern rules (port_group.cc).
    pub fn delete_nfp_rules(&mut self) {
        // Placeholder — will be implemented when MPSE is landed
    }

    /// Get a pattern matcher (port_group.cc).
    pub fn get_pattern_matcher(
        &mut self,
        _type: PatternMatcherType,
        _name: *const std::os::raw::c_char,
        _sect: u32,
    ) -> *mut PatternMatcher {
        // Placeholder — will be implemented when MPSE is landed
        std::ptr::null_mut()
    }
}
