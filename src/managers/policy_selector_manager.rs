// policy_selector_manager — ported from managers/policy_selector_manager.h (44 L / 1726 B, md5 e00657c26933800c8bc172944c700fd8)
//                                           + managers/policy_selector_manager.cc (76 L / 2425 B / md5 5f9e543820d7b4fd91708dde5394e416)
//
// FACES LANDED (row 924):
//   PolicySelectorManager struct — the policy selector manager
//     get_interface(api) -> *mut c_void (h :35 static; cc :55-:56)
//     print_config(sc) (h :37 static; cc :58-:69)
//
// DEVIATIONS (row 924):
//   - snort::PolicySelectorApi* (h :35) folded to *mut c_void — the policy selector API is not yet ported;
//     the C face calls api->ctor(mod) which is stubs.
//   - snort::SnortConfig* (h :37) folded to *mut c_void — the config is not yet ported;
//     the C face accesses sc->policy_map->get_policy_selector() which is stubs.
//   - PlugInterface* (h :35) folded to *mut c_void — the plug interface is landed but the C face
//     uses virtual dispatch (instantiate) which is not yet ported.
//   - PsPlugIntf inner class (cc :37-:50) not landed — the C face uses virtual dispatch (instantiate)
//     which is not yet ported; the Rust face returns a raw pointer placeholder.
//   - get_interface (cc :55-:56) returns a raw pointer placeholder (the C face allocates PsPlugIntf).
//   - print_config (cc :58-:69) accesses sc->policy_map and calls ps->show() which are stubs;
//     the Rust face is a no-op placeholder.

use std::os::raw::c_void;
use crate::framework::policy_selector::PolicySelectorApi;
use crate::main::policy::PolicyMap;

/// h :33-:39 — the policy selector manager
pub struct PolicySelectorManager {
    // Stub: C integration point.
}

impl PolicySelectorManager {
    /// h :35 `static PlugInterface* get_interface(const PolicySelectorApi*)`
    /// cc :55-:56 — the get_interface implementation
    /// The C face allocates a PsPlugIntf object; the Rust face returns a raw pointer placeholder.
    pub fn get_interface(api: *const PolicySelectorApi) -> *mut c_void {
        if api.is_null() {
            return std::ptr::null_mut();
        }
        // Ground: return new PsPlugIntf(api);
        // For now, return the api pointer as a placeholder
        api as *mut c_void
    }

    /// h :37 `static void print_config(const SnortConfig*)`
    /// cc :58-:69 — the print_config implementation
    /// The C face accesses sc->policy_map->get_policy_selector() and calls ps->show();
    /// the Rust face is a no-op placeholder (the config and policy selector are stubs).
    pub fn print_config(sc: *const c_void) {
        if sc.is_null() {
            return;
        }
        // Ground: const PolicySelector* ps = sc->policy_map->get_policy_selector();
        //         if (ps) { LogLabel("Policy Selector"); ... ps->show(); }
        // For now, just a no-op since PolicySelector is a stub
        unsafe {
            let _sc_ref = &*(sc as *const PolicyMap);
            // The policy selector is Option<()> so we can't call show() on it
            // This is a placeholder for the ground logic
        }
    }
}