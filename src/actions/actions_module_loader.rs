// actions_module - ported from actions/actions_module.cc (132 L)
// Original: 132 lines, md5: 59aaa91291564128dbd3d87ffd37ad14 @ fe29cbe7403a
//
// Actions module loader - registers all IPS actions with the plugin manager.
//
// Deviations (documented):
// - ground uses PluginManager::get_module("ips_actions") (actions_module.cc:45)
//   to register action pegs; the Rust port is a TODO stub.
// - ground uses THREAD_LOCAL ActionsModuleStats; the Rust port uses a
//   thread-local static.

use crate::framework::ips_action::{IpsAction, IpsActionPriority};
use crate::framework::module::Module;

/// module_name - ground: actions_module.cc:25
pub const MODULE_NAME: &str = "ips_actions";

/// module_help - ground: actions_module.cc:26-27
pub const MODULE_HELP: &str = "manage the counters for IPS actions";

/// ActionsModule - ground: actions_module.cc:35-55
pub struct ActionsModule {
    pub base: Module,
}

impl ActionsModule {
    /// ground: ActionsModule() : Module(module_name, module_help) { }
    pub fn new() -> Self {
        Self {
            base: Module::new(MODULE_NAME, MODULE_HELP),
        }
    }

    /// ground: bool stats_are_aggregated() const override
    pub fn stats_are_aggregated(&self) -> bool {
        true
    }

    /// ground: void show_stats() override
    pub fn show_stats(&self) {}
}

impl Default for ActionsModule {
    fn default() -> Self {
        Self::new()
    }
}

/// load_actions - ground: actions_module.cc:60-75 (void load_actions)
///   Registers alert, drop, block, reject, pass, log, replace, react, file_id.
/// Rust: PluginManager not ported; TODO stub.
pub fn load_actions() {
    // ground :62-73: register_action_pegs calls for each action
    // Rust: deferred to world shim
}
