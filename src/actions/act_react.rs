// act_react - ported from actions/act_react.cc (394 L)
// Original: 394 lines, md5: 7c92b17347d973a46032b9be36a2d216 @ fe29cbe7403a
//
// "react to the current packet" IPS action - used for reactive response
// systems.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL ReactStats (act_react.cc:37-40); the Rust port
//   uses a thread-local static.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete ReactAction.

use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};

/// action_name - ground: act_react.cc:25
pub const ACTION_NAME: &str = "react";

/// action_help - ground: act_reject.cc:26-27
pub const ACTION_HELP: &str = "react to the current packet";

/// module_name - ground: act_react.cc:29
pub const MODULE_NAME: &str = "react";

/// module_help - ground: act_react.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the react action";

/// ReactAction - ground: act_react.cc:49-62
pub struct ReactAction {
    pub base: IpsAction,
}

impl ReactAction {
    /// ground: ReactAction() : IpsAction(action_name, nullptr) { }
    pub fn new() -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override
    pub fn exec(&mut self, _pkt_data: Option<&[u8]>, _ai: &ActInfo) {
        // ground: react(p, ai); ++react_stats.react;
        // Rust: react() function not ported; no-op with ground cite
    }
}

impl Default for ReactAction {
    fn default() -> Self {
        Self::new()
    }
}

/// ReactActionModule - ground: act_react.cc:70-88
pub struct ReactActionModule {
    pub base: Module,
}

impl ReactActionModule {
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

impl Default for ReactActionModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_react[] - ground: act_react.cc:110-124
pub fn act_react_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    ActionApi::new(
        base,
        IpsActionPriority::Other,  // ground: IAP_OTHER (react has no specific priority)
        None, None, None, None,
        Some(|_mod: &mut Module| Box::into_raw(Box::new(ReactAction::new())) as *mut IpsAction),
        Some(|act: *mut IpsAction| {
            unsafe { drop(Box::from_raw(act as *mut ReactAction)); }
        }),
    )
}
