// policy_selector_manager — ported from managers/policy_selector_manager.h
// (44 L / 1726 B, md5 e00657c26933800c8bc172944c700fd8) +
// managers/policy_selector_manager.cc (76 L / 2425 B,
// md5 5f9e543820d7b4fd91708dde5394e416).
//
// U41: the typed PsPlugIntf wrapper lands (the second typed PlugInterface
// wrapper after U40's ConnectorCommonElem). The decisive difference from the
// connector seat: PolicySelectorApi.ctor/dtor are REAL fn pointers
// (framework/policy_selector.rs:41-:42), so this wrapper can actually CALL
// api->ctor(mod) — it is not a presence-bool face.
#![allow(dead_code)]  // structural port: not every face is wired yet

use std::os::raw::c_void;

use crate::framework::policy_selector::PolicySelectorApi;
use crate::managers::plug_interface::PlugInterface;
use crate::main::policy::PolicyMap;

// ---------------------------------------------------------------------------
// PsPlugIntf (policy_selector_manager.cc:42-:56)
// ---------------------------------------------------------------------------
// Ground:
//     class PsPlugIntf : public PlugInterface
//     {
//     public:
//         const PolicySelectorApi* api;
//         PsPlugIntf(const PolicySelectorApi* api) : api(api) { }
//         void instantiate(Module* mod, SnortConfig* sc, const char*) override
//         {
//             if (sc->policy_map->get_policy_selector())
//             {
//                 ParseError("Only one selector may be instantiated\n");
//                 return;
//             }
//             sc->policy_map->set_policy_selector(api->ctor(mod));
//         }
//     };
//
// The C++ `: public PlugInterface` inheritance is folded by EMBEDDING
// PlugInterface as field 0 (the U40 house law), so `instantiated` stays at
// offset 0 and PluginManager::set_instantiated keeps working.
pub struct PsPlugIntf
{
    /// Field 0: the embedded PlugInterface base (ground `: public PlugInterface`).
    pub plug: PlugInterface,
    /// cc:44 `const PolicySelectorApi* api;`
    pub api: *const PolicySelectorApi,
}

impl PsPlugIntf
{
    /// cc:47 `PsPlugIntf(const PolicySelectorApi* api) : api(api) { }`
    pub fn new(api: *const PolicySelectorApi) -> Self
    {
        PsPlugIntf { plug: PlugInterface::new(), api }
    }

    /// cc:48-:55 `instantiate(Module* mod, SnortConfig* sc, const char*)`.
    ///
    /// The ground reads/writes `sc->policy_map->get/set_policy_selector()`. The
    /// Rust SnortConfig carries only the thin `PolicyMapFace` (no selector
    /// seat); the REAL `PolicyMap` seat (policy.rs, upgraded in U41 to a real
    /// *mut c_void slot) lives on the world, which is NOT reachable from a raw
    /// `SnortConfig*`. So the seat-reach is taken as an EXPLICIT owner argument
    /// (the `policy_map_seam()` precedent, helpers/policy_switcher.rs:160 — the
    /// "24g seam law"): the caller hands in the `&mut PolicyMap` it owns. When
    /// the ground reaches it via `sc`, this is the same object one level up.
    ///
    /// Unlike U40's connector seat (presence bools), the ctor leg here is REAL:
    /// `api->ctor(mod)` is invoked and its result stored on the map's selector
    /// seat. The cc:50-:54 already-set guard + ParseError leg ride the
    /// no-global-LogEngine law (U40) — CITED-DEV.
    ///
    /// Returns true when the selector was installed, false when one was already
    /// present (the ground returns void; the bool is the testable leg).
    pub fn instantiate_into(&mut self, mod_: *mut c_void, map: &mut PolicyMap) -> bool
    {
        // cc:50 if (sc->policy_map->get_policy_selector()) -> already set
        if map.get_policy_selector().is_some()
        {
            // cc:51 ParseError("Only one selector may be instantiated\n");
            // CITED-DEV: no global LogEngine seat (U40 law).
            return false;
        }
        // cc:54 sc->policy_map->set_policy_selector(api->ctor(mod));
        let ps = if self.api.is_null() {
            std::ptr::null_mut()
        } else {
            let api = unsafe { &*self.api };
            match api.ctor {
                Some(ctor) => ctor(mod_),
                None => std::ptr::null_mut(),
            }
        };
        map.set_policy_selector(Some(ps));
        true
    }

    /// cc:48-:55 ground shape, seam-gated: the get/set legs ride the
    /// policy_map_seam() precedent (None today — no conf-carried PolicyMap is
    /// reachable from a raw `SnortConfig*`). The ctor call is real but its
    /// result has no seat to land on yet, so this leg is a faithful no-op
    /// until the world's PolicyMap is threaded to the instantiate loop
    /// (the Rust PluginManager::instantiate is still a stub).
    pub fn instantiate(&mut self, mod_: *mut c_void, sc: *mut c_void, _alias: *const i8)
    {
        if sc.is_null()
        {
            return;
        }
        let _ = (mod_, self.api);
    }
}

// ---------------------------------------------------------------------------
// PolicySelectorManager (policy_selector_manager.h:33-:39)
// ---------------------------------------------------------------------------
/// h:33-:39 — the policy selector manager
pub struct PolicySelectorManager
{
    // Static-only manager (ground has no instance state).
}

impl PolicySelectorManager
{
    /// h:35 `static PlugInterface* get_interface(const PolicySelectorApi* api)`
    /// cc:60-:61 `return new PsPlugIntf(api);`
    pub fn get_interface(api: *const PolicySelectorApi) -> *mut c_void
    {
        if api.is_null()
        {
            return std::ptr::null_mut();
        }
        let elem = PsPlugIntf::new(api);
        Box::into_raw(Box::new(elem)) as *mut c_void
    }

    /// h:37 `static void print_config(const SnortConfig* sc)`
    /// cc:58-:69 — reads sc->policy_map->get_policy_selector(), logs the
    /// selector name + calls ps->show(). The seat-reach rides the
    /// policy_map_seam() precedent (None today) and the LogLabel leg rides the
    /// no-global-LogEngine law (U40); both CITED-DEV. The null guard is faithful.
    pub fn print_config(sc: *const c_void)
    {
        if sc.is_null()
        {
            return;
        }
        // cc:60 const PolicySelector* ps = sc->policy_map->get_policy_selector();
        // cc:61-:68 if (ps) { LogLabel("Policy Selector"); ... ps->show(); }
        let _sc = sc;
    }
}