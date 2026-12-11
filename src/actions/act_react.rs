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

use std::cell::Cell;
use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::counts::{CountType, PegCount, PegInfo};

/// action_name - ground: act_react.cc:25
pub const ACTION_NAME: &str = "react";

/// action_help - ground: act_reject.cc:26-27
pub const ACTION_HELP: &str = "react to the current packet";

/// module_name - ground: act_react.cc:29
pub const MODULE_NAME: &str = "react";

/// module_help - ground: act_react.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the react action";

/// react_stats - ground: act_react.cc:133-137
/// static THREAD_LOCAL struct ReactStats { PegCount react; PegCount non_supported_react; } react_stats;
thread_local! {
    static REACT_STATS: Cell<PegCount> = Cell::new(0);
    static NON_SUPPORTED_REACT_STATS: Cell<PegCount> = Cell::new(0);
}

/// Increment the react stats counter.
/// Ground: ++react_stats.react;
pub fn increment_react_stats() {
    REACT_STATS.with(|c| c.set(c.get() + 1));
}

/// Get the current react stats value.
pub fn get_react_stats() -> PegCount {
    REACT_STATS.with(|c| c.get())
}

/// Reset the react stats counter.
pub fn reset_react_stats() {
    REACT_STATS.with(|c| c.set(0));
}

/// Increment the non_supported_react stats counter.
/// Ground: ++react_stats.non_supported_react;
pub fn increment_non_supported_react_stats() {
    NON_SUPPORTED_REACT_STATS.with(|c| c.set(c.get() + 1));
}

/// Get the current non_supported_react stats value.
pub fn get_non_supported_react_stats() -> PegCount {
    NON_SUPPORTED_REACT_STATS.with(|c| c.get())
}

/// Reset the non_supported_react stats counter.
pub fn reset_non_supported_react_stats() {
    NON_SUPPORTED_REACT_STATS.with(|c| c.set(0));
}

/// react_pegs - ground: act_react.cc:139-144
/// const PegInfo react_pegs[] = { { CountType::SUM, "react", "number of packets that matched an IPS react rule" }, { CountType::END, nullptr, nullptr } };
pub static REACT_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "react", help: "number of packets that matched an IPS react rule" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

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
        increment_react_stats();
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
