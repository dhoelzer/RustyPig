// rule_option_types.rs — Phase 1, Step 7 (row 1033).
// Ground: detection/rule_option_types.h 32 L / 1419 B / md5 db6362429da2f560a64ce3ad52ec7148.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

/// Rule option type enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum option_type_t {
    RULE_OPTION_TYPE_LEAF_NODE = 0,    // internal use by rule compiler
    RULE_OPTION_TYPE_CONTENT = 1,      // ideally would be eliminated
    RULE_OPTION_TYPE_FLOWBIT = 2,      // ideally would be eliminated
    RULE_OPTION_TYPE_OTHER = 3,        // for all new buffer independent rule options
}
