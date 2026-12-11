//! `managers/action_manager.h` (64 L, md5 `f7c47bd660ff4bbdd9ab03a894d08670`).
//!
//! Factory for IpsActions. Also manages their associated action queue,
//! which is just a single response deferred until end of current packet processing.
//! Ground: `/opt/data/snort3-src/src/managers/action_manager.h`.
//!
//! Deviations:
//! - The C `ActionManager` class — the Rust landing integrates this into this module.
//! - `SnortConfig`, `Packet`, `IpsAction`, `ActionApi`, `Module`, `IpsPolicy` — folded as raw pointers per the KD sections.
//! - `PlugInterface` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;
use crate::framework::ips_action::{ActionApi, IpsAction};

/// `ActionClass` (action_manager.cc:35-72).
/// Wraps ActionApi and implements PlugInterface methods.
/// Ground: class ActionClass : public PlugInterface
pub struct ActionClass {
    pub api: *const ActionApi,
}

impl ActionClass {
    /// Constructor (action_manager.cc:38).
    pub fn new(api: *const ActionApi) -> Self {
        Self { api }
    }

    /// `global_init` (action_manager.cc:40-43).
    pub fn global_init(&self) {
        unsafe {
            if let Some(pinit) = (*self.api).pinit {
                pinit();
            }
        }
    }

    /// `global_term` (action_manager.cc:45-48).
    pub fn global_term(&self) {
        unsafe {
            if let Some(pterm) = (*self.api).pterm {
                pterm();
            }
        }
    }

    /// `thread_init` (action_manager.cc:50-53).
    pub fn thread_init(&self) {
        unsafe {
            if let Some(tinit) = (*self.api).tinit {
                tinit();
            }
        }
    }

    /// `thread_term` (action_manager.cc:55-58).
    pub fn thread_term(&self) {
        unsafe {
            if let Some(tterm) = (*self.api).tterm {
                tterm();
            }
        }
    }
}

/// `ActionInst` (action_manager.cc:74-77).
/// Pairs ActionClass with IpsAction instance.
/// Ground: struct ActionInst { ActionClass& cls; IpsAction* act; }
pub struct ActionInst {
    pub cls: ActionClass,
    pub act: *mut IpsAction,
}

impl ActionInst {
    /// Constructor (action_manager.cc:77).
    pub fn new(cls: ActionClass, act: *mut IpsAction) -> Self {
        Self { cls, act }
    }
}

/// `IpsActionsConfig` (action_manager.cc:79-82).
/// Holds vector of ActionInst for a configuration.
/// Ground: struct IpsActionsConfig { vector<ActionInst> clist; }
pub struct IpsActionsConfig {
    pub clist: Vec<ActionInst>,
}

impl IpsActionsConfig {
    /// Constructor (action_manager.cc:82).
    pub fn new() -> Self {
        Self { clist: Vec::new() }
    }
}

/// `ActionManager` (action_manager.h:40-58).
/// Factory for IpsActions.
/// 
/// Phase 1 status: structural port with config lifecycle.
/// instantiate/instantiate_action_with_param/initialize_policies are stubs
/// pending PluginManager port.
pub struct ActionManager;

impl ActionManager {
    /// `get_interface` (action_manager.h:43).
    /// Ground: action_manager.cc:89-93
    /// Registers action type/priority and returns ActionClass.
    /// Phase 1: stub pending PluginManager integration.
    pub fn get_interface(_api: *const ActionApi) -> *mut c_void {
        // TODO Phase 1: integrate with PluginManager::get_interface
        // Ground creates ActionClass and returns it as PlugInterface*
        std::ptr::null_mut()
    }

    /// `new_config` (action_manager.h:45).
    /// Ground: action_manager.cc:163-166
    /// Creates IpsActionsConfig for this config.
    pub fn new_config(_config: *mut c_void) {
        // TODO Phase 1: integrate with SnortConfig
        // Ground: sc->ips_actions_config = new IpsActionsConfig;
    }

    /// `delete_config` (action_manager.h:46).
    /// Ground: action_manager.cc:168-176
    /// Destroys all IpsAction instances and the IpsActionsConfig.
    pub fn delete_config(_config: *mut c_void) {
        // TODO Phase 1: integrate with SnortConfig
        // Ground: iterate clist, call dtor on each act, delete config
    }

    /// `initialize_policies` (action_manager.h:48).
    /// Ground: action_manager.cc:273-292
    /// Instantiates all actions for all policies.
    /// Phase 1: stub pending PluginManager::for_each integration.
    pub fn initialize_policies(_config: *mut c_void) {
        // TODO Phase 1: integrate with PluginManager::for_each
        // Ground: iterate policies, call PluginManager::for_each(PT_IPS_ACTION, ...)
    }

    /// `instantiate_action_with_param` (action_manager.h:50-51).
    /// Ground: action_manager.cc:212-271
    /// Creates action instance with parameter.
    /// Phase 1: stub pending PluginManager integration.
    pub fn instantiate_action_with_param(
        _action_name: *const i8,
        _param: *const i8,
        _value: *const i8,
        _config: *mut c_void,
    ) -> *mut c_void {
        // TODO Phase 1: integrate with PluginManager::get_interface
        // Ground: complex logic with Module parameter verification
        std::ptr::null_mut()
    }

    /// `get_action_string` (action_manager.h:53).
    /// Ground: action_manager.cc:95-107
    /// Lookup action type -> name.
    /// NOTE: This is already ported in framework/ips_action.rs as ActionRegistry::get_action_string
    pub fn get_action_string(_type: u32) -> *const i8 {
        // TODO Phase 1: delegate to ActionRegistry
        std::ptr::null()
    }

    /// `get_action_type` (action_manager.h:54).
    /// Ground: action_manager.cc:109-117
    /// Lookup action name -> type.
    /// NOTE: This is already ported in framework/ips_action.rs as ActionRegistry::get_action_type
    pub fn get_action_type(_name: *const i8) -> u32 {
        // TODO Phase 1: delegate to ActionRegistry
        0
    }

    /// `get_max_action_types` (action_manager.h:55).
    /// Ground: action_manager.cc:119-122
    /// Return s_act_index (max registered action types).
    /// NOTE: This is already ported in framework/ips_action.rs as ActionRegistry::get_max_action_types
    pub fn get_max_action_types() -> u32 {
        // TODO Phase 1: delegate to ActionRegistry
        0
    }

    /// `get_action_priorities` (action_manager.h:56).
    /// Ground: action_manager.cc:124-151
    /// Format priority list with optional alert_before_pass expansion.
    /// NOTE: This is already ported in framework/ips_action.rs as ActionRegistry::get_action_priorities
    pub fn get_action_priorities(_verbose: bool) -> *const i8 {
        // TODO Phase 1: delegate to ActionRegistry
        std::ptr::null()
    }

    /// `instantiate` (action_manager.h:61, private).
    /// Ground: action_manager.cc:178-210
    /// Creates action instance for policy.
    /// Phase 1: stub pending PluginManager integration.
    #[allow(dead_code)]
    fn instantiate(
        _api: *const ActionApi,
        _mod: *mut c_void,
        _config: *mut c_void,
        _ips: *mut c_void,
    ) {
        // TODO Phase 1: integrate with PluginManager
        // Ground: get_action_class, call ctor, add to config clist
    }
}