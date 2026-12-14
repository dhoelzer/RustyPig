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

use std::cell::Cell;
use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::counts::{CountType, PegCount, PegInfo};

/// action_name - ground: act_pass.cc:25
pub const ACTION_NAME: &str = "pass";

/// action_help - ground: act_pass.cc:26-27
pub const ACTION_HELP: &str = "pass the current packet";

/// module_name - ground: act_pass.cc:29
pub const MODULE_NAME: &str = "pass";

/// module_help - ground: act_pass.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the pass action";

// pass_stats - ground: act_pass.cc:37-40
// static THREAD_LOCAL struct PassStats { PegCount pass; } pass_stats;
thread_local! {
    static PASS_STATS: Cell<PegCount> = Cell::new(0);
}

/// Increment the pass stats counter.
/// Ground: ++pass_stats.pass;
pub fn increment_pass_stats() {
    PASS_STATS.with(|c| c.set(c.get() + 1));
}

/// Get the current pass stats value.
pub fn get_pass_stats() -> PegCount {
    PASS_STATS.with(|c| c.get())
}

/// Reset the pass stats counter.
pub fn reset_pass_stats() {
    PASS_STATS.with(|c| c.set(0));
}

/// pass_pegs - ground: act_pass.cc:42-47
/// const PegInfo pass_pegs[] = { { CountType::SUM, "pass", "number of packets that matched an IPS pass rule" }, { CountType::END, nullptr, nullptr } };
pub static PASS_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "pass", help: "number of packets that matched an IPS pass rule" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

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

    /// ground: void exec(Packet*, const ActInfo&) override (act_pass.cc:54)
    /// Ground: act_pass.cc:59-64
    ///   void PassAction::exec(Packet* p, const ActInfo& ai)
    ///   {
    ///       if ( log_it(ai) )
    ///       {
    ///           pass();
    ///           p->packet_flags |= PKT_PASS_RULE;
    ///           ++pass_stats.pass;
    ///       }
    ///   }
    pub fn exec(&mut self, _pkt_data: Option<&[u8]>, ai: &ActInfo) {
        // ground :60: if ( log_it(ai) )
        if ai.log {
            // ground :62: pass();
            // ground :63: p->packet_flags |= PKT_PASS_RULE;
            // ground :64: ++pass_stats.pass;
            //
            // Rust: pass() function and PKT_PASS_RULE flag not yet wired;
            // stats increment only with ground cite
            increment_pass_stats();
        }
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
