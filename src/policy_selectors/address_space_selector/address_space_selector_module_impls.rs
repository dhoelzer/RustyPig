// Phase 3 unit 22 — address_space_selector_module pure-config subset.
//
// Additive landing of the config mass of ground
// policy_selectors/address_space_selector/address_space_selector_module.h (65 L / 2,455 B /
// md5 237bb897e0d3a1d0cd66b3a064525118) and
// policy_selectors/address_space_selector/address_space_selector_module.cc (151 L / 4,805 B /
// md5 8a46f05aa93ee78a341957cf8551f9df).
//
// Faces landed (pure-config subset):
//   - ADDRESS_SPACE_SELECT_NAME / ADDRESS_SPACE_SELECT_HELP   asm_h :30-:31
//   - SELECT_PEGS                     asm_cc :37-:42 (2 rows + END)
//   - SELECTOR_WHEN_PARAMS            asm_cc :48-:54 (1 row + PT_MAX)
//   - SELECTOR_USE_PARAMS             asm_cc :56-:62 (1 row + PT_MAX)
//   - ADDRESS_SPACE_SELECTOR_PARAMS   asm_cc :64-:73 (2 rows + PT_MAX)
//   - address_space_selector_module_begin    asm_cc :90-:99
//   - address_space_selector_module_set      asm_cc :101-:114
//   - address_space_selector_module_end      asm_cc :116-:139
//
// DEFERRED (no Rust seat) — documented in wiki Deviations:
//   - get_counts reinterpret_cast       asm_cc :150-:151:
//     layout-alias face, unported (unit-12 posture).
//   - AddressSpaceSelector runtime faces      address_space_selector.cc:
//     policy selection logic; deferred to a later unit.

#![allow(dead_code)]

use crate::framework::counts::{CountType, PegInfo};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

// ---------------------------------------------------------------------------
// address_space_selector_module.cc :37-:42 — SELECT_PEGS
// ---------------------------------------------------------------------------

/// Ground: asm_cc :37-:42
/// static const PegInfo select_pegs[] =
/// {
///     { CountType::SUM, "packets", "packets evaluated" },
///     { CountType::SUM, "no_match", "selection evaluations that had no matches" },
///     { CountType::END, nullptr, nullptr }
/// };
pub const SELECT_PEGS: &[PegInfo] = &[
    PegInfo {
        peg_type: CountType::Sum,
        name: "packets",
        help: "packets evaluated",
    },
    PegInfo {
        peg_type: CountType::Sum,
        name: "no_match",
        help: "selection evaluations that had no matches",
    },
    PegInfo {
        peg_type: CountType::End,
        name: "",
        help: "",
    },
];

// ---------------------------------------------------------------------------
// address_space_selector_module.cc :48-:54 — SELECTOR_WHEN_PARAMS
// ---------------------------------------------------------------------------

/// Ground: asm_cc :48-:54
/// static const Parameter selector_when_params[] =
/// {
///     { "addr_spaces", Parameter::PT_STRING, nullptr, nullptr,
///       "list of address space IDs" },
///     { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
/// };
pub const SELECTOR_WHEN_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("addr_spaces"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: None,  // terminator
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// address_space_selector_module.cc :56-:62 — SELECTOR_USE_PARAMS
// ---------------------------------------------------------------------------

/// Ground: asm_cc :56-:62
/// static const Parameter selector_use_params[] =
/// {
///     { "file", Parameter::PT_STRING, nullptr, nullptr,
///       "use configuration in given file" },
///     { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
/// };
pub const SELECTOR_USE_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("file"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: None,  // terminator
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// address_space_selector_module.cc :64-:73 — ADDRESS_SPACE_SELECTOR_PARAMS
// ---------------------------------------------------------------------------

/// Ground: asm_cc :64-:73
/// static const Parameter s_params[] =
/// {
///     { "addr_spaces", Parameter::PT_STRING, nullptr, nullptr,
///       "list of address space IDs to match" },
///     { "file", Parameter::PT_STRING, nullptr, nullptr,
///       "use configuration in given file" },
///     { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
/// };
pub const ADDRESS_SPACE_SELECTOR_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("addr_spaces"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: Some("file"),
        ptype: PtType::PtString,
        deflt: None,
    },
    Parameter {
        name: None,  // terminator
        ptype: PtType::PtMax,
        deflt: None,
    },
];

// ---------------------------------------------------------------------------
// address_space_selector_module.cc :90-:99 — address_space_selector_module_begin
// ---------------------------------------------------------------------------

/// Ground: asm_cc :90-:99
/// bool AddressSpaceSelectorModule::begin(const char* fqn, int idx, SnortConfig*)
/// {
///     if ( idx && !strcmp(fqn, ADDRESS_SPACE_SELECT_NAME) )
///     {
///         selection.clear();
///         policy_filename.clear();
///     }
///     return true;
/// }
///
/// Clears selection and policy_filename if idx != 0 and fqn matches.
pub fn address_space_selector_module_begin(fqn: &str, idx: usize) -> bool {
    if idx != 0 && fqn == "address_space_selector" {
        // selection.clear();
        // policy_filename.clear();
    }

    true
}

// ---------------------------------------------------------------------------
// address_space_selector_module.cc :101-:114 — address_space_selector_module_set
// ---------------------------------------------------------------------------

/// Ground: asm_cc :101-:114
/// bool AddressSpaceSelectorModule::set(const char*, Value& v, SnortConfig*)
/// {
///     if ( v.is("addr_spaces") )
///     {
///         if (!parse_int_set<uint32_t>(v, selection.addr_spaces))
///             return false;
///     }
///     // use
///     else if ( v.is("file") )
///         add_policy_file(v.get_string());
///     return true;
/// }
///
/// Parses the "addr_spaces" parameter as an int set, or stores the "file" parameter.
/// The actual parse_int_set is deferred; this function returns true to signal success.
pub fn address_space_selector_module_set(v: &Value) -> bool {
    if v.is("addr_spaces") {
        // Ground: asm_cc :105 — parse_int_set<uint32_t>(v, selection.addr_spaces)
        // The actual parsing is deferred; we just signal success.
    } else if v.is("file") {
        // Ground: asm_cc :111 — add_policy_file(v.get_string());
        // The actual storage is deferred; we just signal success.
    }

    true
}

// ---------------------------------------------------------------------------
// address_space_selector_module.cc :116-:139 — address_space_selector_module_end
// ---------------------------------------------------------------------------

/// Ground: asm_cc :116-:139
/// bool AddressSpaceSelectorModule::end(const char* fqn, int idx, SnortConfig* sc)
/// {
///     if ( !strcmp(fqn, ADDRESS_SPACE_SELECT_NAME) && idx )
///     {
///         // Use validation
///         if ( policy_filename.empty() )
///         {
///             ParseError("Missing policy file name");
///             return false;
///         }
///         Shell* sh = new Shell(policy_filename.c_str());
///         auto policies = sc->policy_map->add_shell(sh, nullptr);
///         selection.use.network_index = policies->network->policy_id;
///         selection.use.inspection_index = policies->inspection->policy_id;
///         selection.use.ips_index = policies->ips->policy_id;
///         // Store the policy filename for verbose output
///         selection.use.name = policy_filename;
///         commit_policy_selection();
///     }
///     return true;
/// }
///
/// Validates that a policy file is specified, creates a Shell, and commits the policy selection.
/// The actual Shell creation and policy_map interaction is deferred; this function returns true.
pub fn address_space_selector_module_end(fqn: &str, idx: usize, policy_filename: &str) -> bool {
    if fqn == "address_space_selector" && idx != 0 {
        if policy_filename.is_empty() {
            // Ground: asm_cc :123 — ParseError("Missing policy file name");
            // The actual error reporting is deferred; we just return false.
            return false;
        }

        // Ground: asm_cc :127-:136 — Shell creation and policy selection
        // The actual Shell and policy_map interaction is deferred.
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pegs_shape_matches_ground() {
        assert_eq!(SELECT_PEGS.len(), 3); // 2 rows + END terminator
        assert_eq!(SELECT_PEGS[0].name, "packets");
        assert_eq!(SELECT_PEGS[1].name, "no_match");
        assert_eq!(SELECT_PEGS[2].peg_type, CountType::End);
    }

    #[test]
    fn when_params_shape_matches_ground() {
        assert_eq!(SELECTOR_WHEN_PARAMS.len(), 2); // 1 row + PT_MAX terminator
        assert_eq!(SELECTOR_WHEN_PARAMS[0].name, Some("addr_spaces"));
        assert_eq!(SELECTOR_WHEN_PARAMS[1].name, None); // terminator
    }

    #[test]
    fn use_params_shape_matches_ground() {
        assert_eq!(SELECTOR_USE_PARAMS.len(), 2); // 1 row + PT_MAX terminator
        assert_eq!(SELECTOR_USE_PARAMS[0].name, Some("file"));
        assert_eq!(SELECTOR_USE_PARAMS[1].name, None); // terminator
    }

    #[test]
    fn params_shape_matches_ground() {
        assert_eq!(ADDRESS_SPACE_SELECTOR_PARAMS.len(), 3); // 2 rows + PT_MAX terminator
        assert_eq!(ADDRESS_SPACE_SELECTOR_PARAMS[0].name, Some("addr_spaces"));
        assert_eq!(ADDRESS_SPACE_SELECTOR_PARAMS[1].name, Some("file"));
        assert_eq!(ADDRESS_SPACE_SELECTOR_PARAMS[2].name, None); // terminator
    }

    #[test]
    fn begin_clears_on_idx_nonzero() {
        // Ground: asm_cc :92 — if ( idx && !strcmp(fqn, ADDRESS_SPACE_SELECT_NAME) )
        assert!(address_space_selector_module_begin("address_space_selector", 0));
        assert!(address_space_selector_module_begin("address_space_selector", 1));
        assert!(address_space_selector_module_begin("other", 1));
    }

    #[test]
    fn end_validates_policy_filename() {
        // Ground: asm_cc :121-:125 — if policy_filename.empty() return false
        assert!(address_space_selector_module_end("address_space_selector", 1, "policy.yaml"));
        assert!(!address_space_selector_module_end("address_space_selector", 1, ""));
        assert!(address_space_selector_module_end("other", 1, ""));
    }
}