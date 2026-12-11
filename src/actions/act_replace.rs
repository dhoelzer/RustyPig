// act_replace - ported from actions/act_replace.cc (194 L)
// Original: 194 lines, md5: f52a0a3a58bb1e6a717ecbbd85995dc2 @ fe29cbe7403a
//
// "replace the current packet" IPS action - used for packet rewriting.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL ReplaceStats (act_replace.cc:37-40); the Rust
//   port uses a thread-local static.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete ReplaceAction.
// - ground Packet rewrite methods (protocols/packet.h) not ported; the
//   replace action is a no-op with ground cite.

use std::cell::Cell;
use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::counts::{CountType, PegCount, PegInfo};

/// action_name - ground: act_replace.cc:25
pub const ACTION_NAME: &str = "replace";

/// action_help - ground: act_replace.cc:26-27
pub const ACTION_HELP: &str = "replace the current packet";

/// module_name - ground: act_replace.cc:29
pub const MODULE_NAME: &str = "replace";

/// module_help - ground: act_replace.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the replace action";

/// replace_stats - ground: act_replace.cc:37-40
/// static THREAD_LOCAL struct ReplaceStats { PegCount replace; } replace_stats;
thread_local! {
    static REPLACE_STATS: Cell<PegCount> = Cell::new(0);
}

/// Increment the replace stats counter.
/// Ground: ++replace_stats.replace;
pub fn increment_replace_stats() {
    REPLACE_STATS.with(|c| c.set(c.get() + 1));
}

/// Get the current replace stats value.
pub fn get_replace_stats() -> PegCount {
    REPLACE_STATS.with(|c| c.get())
}

/// Reset the replace stats counter.
pub fn reset_replace_stats() {
    REPLACE_STATS.with(|c| c.set(0));
}

/// replace_pegs - ground: act_replace.cc:42-47
/// const PegInfo replace_pegs[] = { { CountType::SUM, "rewrite", "number of packets that matched an IPS rewrite rule" }, { CountType::END, nullptr, nullptr } };
pub static REPLACE_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "rewrite", help: "number of packets that matched an IPS rewrite rule" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// ReplaceAction - ground: act_replace.cc:49-62
pub struct ReplaceAction {
    pub base: IpsAction,
}

impl ReplaceAction {
    /// ground: ReplaceAction() : IpsAction(action_name, nullptr) { }
    pub fn new() -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override
    pub fn exec(&mut self, _pkt_data: Option<&[u8]>, _ai: &ActInfo) {
        // ground: p->rewrite(p); ++replace_stats.replace;
        // Rust: p->rewrite not ported; no-op with ground cite
        increment_replace_stats();
    }
}

impl Default for ReplaceAction {
    fn default() -> Self {
        Self::new()
    }
}

/// ReplaceActionModule - ground: act_replace.cc:70-88
pub struct ReplaceActionModule {
    pub base: Module,
}

impl ReplaceActionModule {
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

impl Default for ReplaceActionModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_replace[] - ground: act_replace.cc:110-124
pub fn act_replace_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    ActionApi::new(
        base,
        IpsActionPriority::Rewrite,  // ground: IAP_REWRITE
        None, None, None, None,
        Some(|_mod: &mut Module| Box::into_raw(Box::new(ReplaceAction::new())) as *mut IpsAction),
        Some(|act: *mut IpsAction| {
            unsafe { drop(Box::from_raw(act as *mut ReplaceAction)); }
        }),
    )
}
