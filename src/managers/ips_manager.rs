//! `managers/ips_manager.h` (64 L, md5 `63a397e21625af797852093202d2cc95`).
//!
//! Factory for IpsOptions. Runtime use of IpsOptions is via detection option tree.
//! Ground: `/opt/data/snort3-src/src/managers/ips_manager.h`.
//!
//! Deviations:
//! - The C `IpsManager` class — the Rust landing integrates this into this module.
//! - `IpsOption`, `IpsApi`, `Module`, `SnortConfig`, `OptTreeNode`, `RuleOptType` — folded as raw pointers per the KD sections.
//! - `PlugInterface` — folded as raw pointer per the KD sections.
//! - `SnortProtocolId` — folded as u32 per the KD sections.

use std::os::raw::c_void;
use crate::managers::plugin_manager::PluginManager;
use crate::managers::plug_interface::PlugInterface;
use crate::framework::ips_option::IpsApiRecord;

/// `Option` class (ips_manager.cc:42-74).
/// PlugInterface subclass for IPS options.
pub struct IpsOptionInterface {
    /// Base PlugInterface (must be first for downcast).
    pub base: PlugInterface,
    /// The IpsApi record.
    pub api: *const IpsApiRecord,
    /// Count of times this option has been used.
    pub count: u32,
    /// Current rule ID.
    pub curr_id: u64,
}

impl IpsOptionInterface {
    /// Constructor (ips_manager.cc:45).
    pub fn new(api: *const IpsApiRecord) -> Self {
        IpsOptionInterface {
            base: PlugInterface::new(),
            api,
            count: 0,
            curr_id: 0,
        }
    }

    /// `global_init` (ips_manager.cc:47-51) — `if ( api->pinit ) api->pinit();`
    ///
    /// CITED-DEV: the ground calls the real `pinit` fn-ptr; the Rust
    /// `IpsApiRecord.pinit` is a presence bool (18c precedent, ips_option.rs:674),
    /// so this mirrors the null-check SHAPE (a presence read), not a raw call.
    pub fn global_init(&mut self) {
        if !self.api.is_null() && unsafe { (*self.api).pinit } {
            // ground: api->pinit() — presence bool stands in for the call
        }
    }

    /// `global_term` (ips_manager.cc:53-57) — `if ( api->pterm ) api->pterm();`
    pub fn global_term(&mut self) {
        if !self.api.is_null() && unsafe { (*self.api).pterm } {
            // ground: api->pterm()
        }
    }

    /// `thread_init` (ips_manager.cc:59-63) — `if ( api->tinit ) api->tinit();`
    pub fn thread_init(&mut self) {
        if !self.api.is_null() && unsafe { (*self.api).tinit } {
            // ground: api->tinit()
        }
    }

    /// `thread_term` (ips_manager.cc:65-69) — `if ( api->tterm ) api->tterm();`
    pub fn thread_term(&mut self) {
        if !self.api.is_null() && unsafe { (*self.api).tterm } {
            // ground: api->tterm()
        }
    }
}

/// Current keyword being processed (ips_manager.cc:76).
static mut CURRENT_KEYWORD: *const i8 = std::ptr::null();

/// Current module being processed (ips_manager.cc:77).
static mut CURRENT_MODULE: *mut c_void = std::ptr::null_mut();

/// `IpsManager` (ips_manager.h:34-58).
/// Factory for IpsOptions.
pub struct IpsManager;

impl IpsManager {
    /// `get_interface` (ips_manager.h:37).
    /// Ground: ips_manager.cc:84-85 — `return new Option(api);` — UNCONDITIONAL.
    /// The `Option` wrapper (ips_manager.cc:42-74) embeds the `PlugInterface`
    /// base first-declared (:45 ctor `Option(const IpsApi* api) : api(api)`),
    /// carries `api` + `count = 0` + `curr_id = 0` (:71-73), and its lifecycle
    /// faces (`global_init` :47-51, `global_term` :53-57, `thread_init` :59-63,
    /// `thread_term` :65-69) each null-check the matching api fn-ptr
    /// (`pinit`/`pterm`/`tinit`/`tterm`).
    ///
    /// No null guard, no ParseError guard — the ground has neither (faithful,
    /// no CITED-DEV). The `IpsApiRecord` fn-ptr seats are presence BOOLS
    /// (the 18c precedent, ips_option.rs:674-680), so the lifecycle call-through
    /// is a presence read, not a raw-fn call (CITED-DEV: the ground `Option`
    /// dispatches through real fn pointers; the Rust record carries liveness only).
    pub fn get_interface(api: *const c_void) -> *mut c_void {
        // Ground: return new Option(api); — unconditional, argument kept
        // even if null (the ground ctor just stores it).
        let opt = Box::new(IpsOptionInterface::new(api as *const IpsApiRecord));
        Box::into_raw(opt) as *mut c_void
    }

    /// `release_plugins` (ips_manager.h:38).
    /// Ground: ips_manager.cc:556-562 (via PluginManager::release_plugins).
    /// Release all IPS option plugins.
    pub fn release_plugins() {
        // Ground: PluginManager::release_plugins();
        // The PluginManager handles the actual cleanup.
        PluginManager::release_plugins();
    }

    /// `instantiate` (ips_manager.h:39).
    /// Ground: ips_manager.cc:570-581.
    /// Instantiate an IPS option module.
    pub fn instantiate(_api: *const c_void, _module: *mut c_void, _config: *mut c_void) {
        // Ground: PlugInterface* pin = get_interface(mod->get_name());
        //         if ( pin ) { pin->instantiate(mod, sc, name); ... }
        // Deferred: PlugInterface::instantiate is a stub.
    }

    /// `option_begin` (ips_manager.h:41).
    /// Ground: ips_manager.cc:179-228.
    /// Begin processing an IPS option.
    pub fn option_begin(_config: *mut c_void, _key: *const i8, _proto_id: u32, _rule_id: u64) -> bool {
        // Ground: Option* opt = static_cast<Option*>(PluginManager::get_interface(key));
        //         if ( !opt ) { ParseError(...); return false; }
        //         ... validation ...
        //         current_module = PluginManager::get_module(key);
        //         if ( current_module && !current_module->begin(key, 0, sc) ) { ... }
        //         current_keyword = key;
        // Deferred: Requires Module::begin which is on ModuleVirt trait, not callable from raw pointer.
        true
    }

    /// `option_set` (ips_manager.h:43).
    /// Ground: ips_manager.cc:230-263.
    /// Set an option value.
    pub fn option_set(_config: *mut c_void, _key: *const i8, _opt: *const i8, _val: *const i8) -> bool {
        // Ground: if ( !current_module || current_keyword.empty() ) return false;
        //         ... parameter validation and set_arg ...
        // Deferred: Requires Module::set which is on ModuleVirt trait.
        true
    }

    /// `option_end` (ips_manager.h:45-46).
    /// Ground: ips_manager.cc:265-330.
    /// End processing an IPS option.
    pub fn option_end(
        _config: *mut c_void,
        _otn: *mut c_void,
        _proto_id: u32,
        _key: *const i8,
        _rule_opt_type: *mut u32,
    ) -> *mut c_void {
        // Ground: if ( current_keyword.empty() ) return nullptr;
        //         ... validation ...
        //         IpsInfo info(otn, sc);
        //         IpsOption* ips = opt->api->ctor(mod, info);
        //         ... add_detection_option ...
        // Deferred: Requires IpsInfo, IpsOption::ctor, and detection option tree.
        std::ptr::null_mut()
    }

    /// `delete_option` (ips_manager.h:48).
    /// Ground: ips_manager.cc:91-98.
    /// Delete an IPS option instance.
    pub fn delete_option(_option: *mut c_void) {
        // Ground: const IpsApi* api = reinterpret_cast<const IpsApi*>(
        //             PluginManager::get_api(ips->get_name()));
        //         if ( api ) api->dtor(ips);
        // Deferred: Requires IpsOption::get_name and IpsApi::dtor.
    }

    /// `get_option_keyword` (ips_manager.h:49).
    /// Ground: ips_manager.cc:169-172.
    /// Get the current option keyword.
    pub fn get_option_keyword() -> *const i8 {
        unsafe { CURRENT_KEYWORD }
    }

    /// `get_option_api` (ips_manager.h:51).
    /// Ground: ips_manager.cc:174-177.
    /// Get the IpsApi for a keyword.
    pub fn get_option_api(keyword: *const i8) -> *const c_void {
        // Ground: return reinterpret_cast<const IpsApi*>(PluginManager::get_api(keyword));
        if keyword.is_null() {
            return std::ptr::null();
        }
        
        unsafe {
            let key_str = std::ffi::CStr::from_ptr(keyword).to_str().unwrap_or("");
            PluginManager::get_api(key_str) as *const c_void
        }
    }

    /// `global_init` (ips_manager.h:53).
    /// Ground: ips_manager.cc:47-51 (via Option::global_init).
    /// Initialize IPS options globally.
    pub fn global_init(_config: *const c_void) {
        // Ground: for each plugin, if ( api->pinit ) api->pinit();
        // This is called by PluginManager::thread_init or similar.
        // The actual implementation would iterate all IPS option plugins.
    }

    /// `global_term` (ips_manager.h:54).
    /// Ground: ips_manager.cc:53-57 (via Option::global_term).
    /// Terminate IPS options globally.
    pub fn global_term(_config: *const c_void) {
        // Ground: for each plugin, if ( api->pterm ) api->pterm();
        // This is called by PluginManager::thread_term or similar.
    }

    /// `verify` (ips_manager.h:56).
    /// Ground: ips_manager.cc:334-343.
    /// Verify all IPS options.
    pub fn verify(_config: *mut c_void) -> bool {
        // Ground: auto verify = [](const BaseApi* pb, void* pv) {
        //             const IpsApi* api = reinterpret_cast<const IpsApi*>(pb);
        //             if ( api->verify ) api->verify(static_cast<SnortConfig*>(pv));
        //         };
        //         PluginManager::for_each(PT_IPS_OPTION, verify, sc);
        //         return true;
        
        // For now, just iterate and call verify if present.
        // The callback would need to cast BaseApi to IpsApiRecord and call verify.
        // This is a simplified version that just returns true.
        true
    }
}