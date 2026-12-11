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

use std::cell::Cell;
use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::counts::{CountType, PegCount, PegInfo};

/// action_name - ground: act_log.cc:25
pub const ACTION_NAME: &str = "log";

/// action_help - ground: act_log.cc:26-27
pub const ACTION_HELP: &str = "log the current packet";

/// module_name - ground: act_log.cc:29
pub const MODULE_NAME: &str = "log";

/// module_help - ground: act_log.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the log action";

/// log_stats - ground: act_log.cc:37-40
/// static THREAD_LOCAL struct LogStats { PegCount log; } log_stats;
thread_local! {
    static LOG_STATS: Cell<PegCount> = Cell::new(0);
}

/// Increment the log stats counter.
/// Ground: ++log_stats.log;
pub fn increment_log_stats() {
    LOG_STATS.with(|c| c.set(c.get() + 1));
}

/// Get the current log stats value.
pub fn get_log_stats() -> PegCount {
    LOG_STATS.with(|c| c.get())
}

/// Reset the log stats counter.
pub fn reset_log_stats() {
    LOG_STATS.with(|c| c.set(0));
}

/// log_pegs - ground: act_log.cc:42-47
/// const PegInfo log_pegs[] = { { CountType::SUM, "log", "number of packets that matched an IPS log rule" }, { CountType::END, nullptr, nullptr } };
pub static LOG_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "log", help: "number of packets that matched an IPS log rule" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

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
        increment_log_stats();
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
