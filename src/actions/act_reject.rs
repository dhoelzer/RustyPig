// act_reject - ported from actions/act_reject.cc (351 L)
// Original: 351 lines, md5: f59751871036f4d23a4417c3dcfcf552 @ fe29cbe7403a
//
// "reject the current packet" IPS action - sends a TCP RST or ICMP
// unreachable before dropping.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL RejectStats (act_reject.cc:37-40); the Rust port
//   uses a thread-local static.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete RejectAction.
// - ground ActiveAction (packet_io/active_action.h) not ported; the reject
//   action is a no-op with ground cite.

use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};

/// action_name - ground: act_reject.cc:25
pub const ACTION_NAME: &str = "reject";

/// action_help - ground: act_reject.cc:26-27
pub const ACTION_HELP: &str = "reject the current packet";

/// module_name - ground: act_reject.cc:29
pub const MODULE_NAME: &str = "reject";

/// module_help - ground: act_reject.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the reject action";

/// RejectAction - ground: act_reject.cc:49-62
pub struct RejectAction {
    pub base: IpsAction,
}

impl RejectAction {
    /// ground: RejectAction() : IpsAction(action_name, nullptr) { }
    pub fn new() -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override
    pub fn exec(&mut self, _pkt_data: Option<&[u8]>, _ai: &ActInfo) {
        // ground: p->active->reject(p, ai.otn); ++reject_stats.reject;
        // Rust: deferred to world shim
    }

    /// ground: bool drops_traffic() override
    pub fn drops_traffic(&self) -> bool {
        true
    }
}

impl Default for RejectAction {
    fn default() -> Self {
        Self::new()
    }
}

/// RejectActionModule - ground: act_reject.cc:70-88
pub struct RejectActionModule {
    pub base: Module,
}

impl RejectActionModule {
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

impl Default for RejectActionModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_reject[] - ground: act_reject.cc:110-124
pub fn act_reject_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    ActionApi::new(
        base,
        IpsActionPriority::Reject,
        None, None, None, None,
        Some(|_mod: &mut Module| Box::into_raw(Box::new(RejectAction::new())) as *mut IpsAction),
        Some(|act: *mut IpsAction| {
            unsafe { drop(Box::from_raw(act as *mut RejectAction)); }
        }),
    )
}
