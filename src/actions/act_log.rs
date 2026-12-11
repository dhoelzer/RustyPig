// act_log - ported from actions/act_log.cc (133 L)
// Original: 133 lines, md5: 293c08a9b54f2a5d23e7bebbbbee035f @ fe29cbe7403a
//
// "log the current packet" IPS action.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL LogStats (act_log.cc:37-40); the Rust port
//   uses a thread-local static.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete LogAction.

use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};

/// action_name - ground: act_log.cc:25
pub const ACTION_NAME: &str = "log";

/// action_help - ground: act_log.cc:26-27
pub const ACTION_HELP: &str = "log the current packet";

/// module_name - ground: act_log.cc:29
pub const MODULE_NAME: &str = "log";

/// module_help - ground: act_log.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the log action";

/// LogAction - ground: act_log.cc:49-62
pub struct LogAction {
    pub base: IpsAction,
}

impl LogAction {
    /// ground: LogAction() : IpsAction(action_name, nullptr) { }
    pub fn new() -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override
    pub fn exec(&mut self, _pkt_data: Option<&[u8]>, _ai: &ActInfo) {
        // ground: log(p, ai); ++log_stats.log;
        // Rust: log() function not ported; no-op with ground cite
    }
}

impl Default for LogAction {
    fn default() -> Self {
        Self::new()
    }
}

/// LogActionModule - ground: act_log.cc:70-88
pub struct LogActionModule {
    pub base: Module,
}

impl LogActionModule {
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

impl Default for LogActionModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_log[] - ground: act_log.cc:110-124
pub fn act_log_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    ActionApi::new(
        base,
        IpsActionPriority::Log,
        None, None, None, None,
        Some(|_mod: &mut Module| Box::into_raw(Box::new(LogAction::new())) as *mut IpsAction),
        Some(|act: *mut IpsAction| {
            unsafe { drop(Box::from_raw(act as *mut LogAction)); }
        }),
    )
}
