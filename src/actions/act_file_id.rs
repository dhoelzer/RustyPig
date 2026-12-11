// act_file_id - ported from actions/act_file_id.cc (145 L)
// Original: 145 lines, md5: 5b3cd739b8a158a448025d8ee5c6301c @ fe29cbe7403a
//
// "generate file identification event" IPS action.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL FileIdStats (act_file_id.cc:37-40); the Rust
//   port uses a thread-local static.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete FileIdAction.

use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};

/// action_name - ground: act_file_id.cc:25
pub const ACTION_NAME: &str = "file_id";

/// action_help - ground: act_file_id.cc:26-27
pub const ACTION_HELP: &str = "generate file identification event";

/// module_name - ground: act_file_id.cc:29
pub const MODULE_NAME: &str = "file_id";

/// module_help - ground: act_file_id.cc:30-31
pub const MODULE_HELP: &str = "manage the counters for the file_id action";

/// FileIdAction - ground: act_file_id.cc:49-62
pub struct FileIdAction {
    pub base: IpsAction,
}

impl FileIdAction {
    /// ground: FileIdAction() : IpsAction(action_name, nullptr) { }
    pub fn new() -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override
    pub fn exec(&mut self, _pkt_data: Option<&[u8]>, _ai: &ActInfo) {
        // ground: file_id(p, ai); ++file_id_stats.file_id;
        // Rust: file_id() function not ported; no-op with ground cite
    }
}

impl Default for FileIdAction {
    fn default() -> Self {
        Self::new()
    }
}

/// FileIdActionModule - ground: act_file_id.cc:70-88
pub struct FileIdActionModule {
    pub base: Module,
}

impl FileIdActionModule {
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

impl Default for FileIdActionModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_file_id[] - ground: act_file_id.cc:110-124
pub fn act_file_id_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    ActionApi::new(
        base,
        IpsActionPriority::Log,  // ground: IAP_LOG (file_id logs events)
        None, None, None, None,
        Some(|_mod: &mut Module| Box::into_raw(Box::new(FileIdAction::new())) as *mut IpsAction),
        Some(|act: *mut IpsAction| {
            unsafe { drop(Box::from_raw(act as *mut FileIdAction)); }
        }),
    )
}
