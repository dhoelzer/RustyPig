// act_block - ported from actions/act_block.cc (132 L)
// Original: 132 lines, md5: 6d6dd3bc6e9a7d93e4b5b3e975a8f8cf @ fe29cbe7403a
//
// "block the current packet" IPS action (similar to drop but with different
// semantics for connection blocking).
//
// Deviations (documented):
// - ground uses THREAD_LOCAL BlockStats (act_block.cc:37-40); the Rust port
//   uses a thread-local static.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete BlockAction.
// - ground ActiveAction (packet_io/active_action.h) not ported; the block
//   action is a no-op with ground cite.

use std::cell::Cell;
use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::counts::{CountType, PegCount, PegInfo};

/// action_name - ground: act_block.cc:25
pub const ACTION_NAME: &str = "block";

/// action_help - ground: act_block.cc:26-27
pub const ACTION_HELP: &str = "block the current packet";

/// module_name - ground: act_block.cc:29
pub const MODULE_NAME: &str = "block";

/// module_help - ground: act_block.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the block action";

// block_stats - ground: act_block.cc:37-40
// static THREAD_LOCAL struct BlockStats { PegCount block; } block_stats;
thread_local! {
    static BLOCK_STATS: Cell<PegCount> = Cell::new(0);
}

/// Increment the block stats counter.
/// Ground: ++block_stats.block;
pub fn increment_block_stats() {
    BLOCK_STATS.with(|c| c.set(c.get() + 1));
}

/// Get the current block stats value.
pub fn get_block_stats() -> PegCount {
    BLOCK_STATS.with(|c| c.get())
}

/// Reset the block stats counter.
pub fn reset_block_stats() {
    BLOCK_STATS.with(|c| c.set(0));
}

/// block_pegs - ground: act_block.cc:42-47
/// const PegInfo block_pegs[] = { { CountType::SUM, "block", "number of packets that matched an IPS block rule" }, { CountType::END, nullptr, nullptr } };
pub static BLOCK_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "block", help: "number of packets that matched an IPS block rule" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// BlockAction - ground: act_block.cc:49-62
pub struct BlockAction {
    pub base: IpsAction,
}

impl BlockAction {
    /// ground: BlockAction() : IpsAction(action_name, nullptr) { }
    pub fn new() -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override (act_block.cc:54)
    /// Ground: act_block.cc:59-64
    ///   void BlockAction::exec(Packet* p, const ActInfo& ai)
    ///   {
    ///       p->active->block_session(p);
    ///       p->active->set_drop_reason("ips");
    ///       alert(p, ai);
    ///       ++block_stats.block;
    ///   }
    pub fn exec(&mut self, _pkt_data: Option<&[u8]>, _ai: &ActInfo) {
        // ground :60: p->active->block_session(p);
        // ground :61: p->active->set_drop_reason("ips");
        // ground :62: alert(p, ai);
        // ground :63: ++block_stats.block;
        //
        // Rust: p->active not yet wired; stats increment only with ground cite
        increment_block_stats();
    }

    /// ground: bool drops_traffic() override
    pub fn drops_traffic(&self) -> bool {
        true
    }
}

impl Default for BlockAction {
    fn default() -> Self {
        Self::new()
    }
}

/// BlockActionModule - ground: act_block.cc:70-88
pub struct BlockActionModule {
    pub base: Module,
}

impl BlockActionModule {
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

impl Default for BlockActionModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_block[] - ground: act_block.cc:110-124
pub fn act_block_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    ActionApi::new(
        base,
        IpsActionPriority::Block,
        None, None, None, None,
        Some(|_mod: &mut Module| Box::into_raw(Box::new(BlockAction::new())) as *mut IpsAction),
        Some(|act: *mut IpsAction| {
            unsafe { drop(Box::from_raw(act as *mut BlockAction)); }
        }),
    )
}
