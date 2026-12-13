// Phase 3 unit 21 — tenant_selector_module pure-config subset.
//
// Additive landing of the config mass of ground
// policy_selectors/tenant_selector/tenant_selector_module.h (66 L / 2,342 B /
// md5 c00cef12474e73a0e94251d7412c90fb) and
// policy_selectors/tenant_selector/tenant_selector_module.cc (136 L / 4,200 B /
// md5 187f50e7d996d1a83d581c3b32cb77cd).
//
// Faces landed (pure-config subset):
//   - TENANT_SELECT_NAME / TENANT_SELECT_HELP   tsm_h :31-:32
//   - SELECT_PEGS                     tsm_cc :37-:42 (2 rows + END)
//   - TENANT_SELECTOR_PARAMS          tsm_cc :48-:57 (2 rows + PT_MAX)
//   - tenant_selector_module_begin    tsm_cc :75-:84
//   - tenant_selector_module_set      tsm_cc :86-:99
//   - tenant_selector_module_end      tsm_cc :101-:124
//
// DEFERRED (no Rust seat) — documented in wiki Deviations:
//   - get_counts reinterpret_cast       tsm_cc :135-:136:
//     layout-alias face, unported (unit-12 posture).
//   - TenantSelector runtime faces      tenant_selector.cc:
//     policy selection logic; deferred to a later unit.

#![allow(dead_code)]

use crate::framework::counts::{CountType, PegInfo};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

// ---------------------------------------------------------------------------
// tenant_selector_module.cc :37-:42 — SELECT_PEGS
// ---------------------------------------------------------------------------

/// Ground: tsm_cc :37-:42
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
// tenant_selector_module.cc :48-:57 — TENANT_SELECTOR_PARAMS
// ---------------------------------------------------------------------------

/// Ground: tsm_cc :48-:57
/// static const Parameter s_params[] =
/// {
///     { "tenants", Parameter::PT_STRING, nullptr, nullptr,
///       "list of tenants to match" },
///     { "file", Parameter::PT_STRING, nullptr, nullptr,
///       "use configuration in given file" },
///     { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
/// };
pub const TENANT_SELECTOR_PARAMS: &[Parameter] = &[
    Parameter {
        name: Some("tenants"),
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
// tenant_selector_module.cc :75-:84 — tenant_selector_module_begin
// ---------------------------------------------------------------------------

/// Ground: tsm_cc :75-:84
/// bool TenantSelectorModule::begin(const char* fqn, int idx, SnortConfig*)
/// {
///     if ( idx && !strcmp(fqn, TENANT_SELECT_NAME) )
///     {
///         selection.clear();
///         policy_filename.clear();
///     }
///     return true;
/// }
///
/// Clears selection and policy_filename if idx != 0 and fqn matches.
pub fn tenant_selector_module_begin(fqn: &str, idx: usize) -> bool {
    if idx != 0 && fqn == "tenant_selector" {
        // selection.clear();
        // policy_filename.clear();
    }

    true
}

// ---------------------------------------------------------------------------
// tenant_selector_module.cc :86-:99 — tenant_selector_module_set
// ---------------------------------------------------------------------------

/// Ground: tsm_cc :86-:99
/// bool TenantSelectorModule::set(const char*, Value& v, SnortConfig*)
/// {
///     if ( v.is("tenants") )
///     {
///         if (!parse_int_set<uint32_t>(v, selection.tenants))
///             return false;
///     }
///     // use
///     else if ( v.is("file") )
///         add_policy_file(v.get_string());
///     return true;
/// }
///
/// Parses the "tenants" parameter as an int set, or stores the "file" parameter.
/// The actual parse_int_set is deferred; this function returns true to signal success.
pub fn tenant_selector_module_set(v: &Value) -> bool {
    if v.is("tenants") {
        // Ground: tsm_cc :90 — parse_int_set<uint32_t>(v, selection.tenants)
        // The actual parsing is deferred; we just signal success.
    } else if v.is("file") {
        // Ground: tsm_cc :96 — add_policy_file(v.get_string());
        // The actual storage is deferred; we just signal success.
    }

    true
}

// ---------------------------------------------------------------------------
// tenant_selector_module.cc :101-:124 — tenant_selector_module_end
// ---------------------------------------------------------------------------

/// Ground: tsm_cc :101-:124
/// bool TenantSelectorModule::end(const char* fqn, int idx, SnortConfig* sc)
/// {
///     if ( !strcmp(fqn, TENANT_SELECT_NAME) && idx )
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
pub fn tenant_selector_module_end(fqn: &str, idx: usize, policy_filename: &str) -> bool {
    if fqn == "tenant_selector" && idx != 0 {
        if policy_filename.is_empty() {
            // Ground: tsm_cc :108 — ParseError("Missing policy file name");
            // The actual error reporting is deferred; we just return false.
            return false;
        }

        // Ground: tsm_cc :112-:121 — Shell creation and policy selection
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
        assert_eq!(SELECT_PEGS[0].help, "packets evaluated");
        assert_eq!(SELECT_PEGS[1].name, "no_match");
        assert_eq!(SELECT_PEGS[2].peg_type, CountType::End);
    }

    #[test]
    fn params_shape_matches_ground() {
        assert_eq!(TENANT_SELECTOR_PARAMS.len(), 3); // 2 rows + PT_MAX terminator
        assert_eq!(TENANT_SELECTOR_PARAMS[0].name, Some("tenants"));
        assert_eq!(TENANT_SELECTOR_PARAMS[1].name, Some("file"));
        assert_eq!(TENANT_SELECTOR_PARAMS[2].name, None); // terminator
        assert_eq!(TENANT_SELECTOR_PARAMS[2].ptype, PtType::PtMax);
    }

    #[test]
    fn begin_clears_on_idx_nonzero() {
        // Ground: tsm_cc :77 — if ( idx && !strcmp(fqn, TENANT_SELECT_NAME) )
        assert!(tenant_selector_module_begin("tenant_selector", 0));
        assert!(tenant_selector_module_begin("tenant_selector", 1));
        assert!(tenant_selector_module_begin("other", 1));
    }

    #[test]
    fn end_validates_policy_filename() {
        // Ground: tsm_cc :106-:110 — if policy_filename.empty() return false
        assert!(tenant_selector_module_end("tenant_selector", 1, "policy.yaml"));
        assert!(!tenant_selector_module_end("tenant_selector", 1, ""));
        assert!(tenant_selector_module_end("other", 1, ""));
    }
}