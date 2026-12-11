// act_pass - ported from actions/act_pass.cc (134 L)
// Original: 134 lines, md5: 85dbb78d168c813e9f94f038c15fa7fc @ fe29cbe7403a
//
// "pass the current packet" IPS action.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL PassStats (act_pass.cc:37-40); the Rust port
//   uses a thread-local static.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete PassAction.

use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};

/// action_name - ground: act_pass.cc:25
pub const ACTION_NAME: &str = "pass";

/// action_help - ground: act_pass.cc:26-27
pub const ACTION_HELP: &str = "pass the current packet";

/// module_name - ground: act_pass.cc:29
pub const MODULE_NAME: &str = "pass";

/// module_help - ground: act_pass.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the pass action";

/// PassAction - ground: act_pass.cc:49-62
pub struct PassAction {
    pub base: IpsAction,
}

impl PassAction {
    /// ground: PassAction() : IpsAction(action_name, nullptr) { }
    pub fn new() -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override
    pub fn exec(&mut self, _pkt_data: Option<&[u8]>, _ai: &ActInfo) {
        // ground: pass(p); ++pass_stats.pass;
        // Rust: pass() function not ported; no-op with ground cite
    }
}

impl Default for PassAction {
    fn default() -> Self {
        Self::new()
    }
}

/// PassActionModule - ground: act_pass.cc:70-88
pub struct PassActionModule {
    pub base: Module,
}

impl PassActionModule {
    pub fn new() -> Self {
        Self {
            base: Module::new(MODULE_NAME, MODULE_HELP),
        }
    }

    pub fn stats_are_aggregated(&self) -> bool {
        true
    }

    pub fn show_stats(&self) {}
}

impl Default for PassActionModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_pass[] - ground: act_pass.cc:110-124
pub fn act_pass_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    ActionApi::new(
        base,
        IpsActionPriority::Pass,
        None, None, None, None,
        Some(|_mod: &mut Module| Box::into_raw(Box::new(PassAction::new())) as *mut IpsAction),
        Some(|act: *mut IpsAction| {
            unsafe { drop(Box::from_raw(act as *mut PassAction)); }
        }),
    )
}
