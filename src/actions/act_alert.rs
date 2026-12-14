// act_alert - ported from actions/act_alert.cc (127 L)
// Original: 127 lines, md5: dcd3f16d39c804511b32361cd5e9e057 @ fe29cbe7403a
//
// "generate alert on the current packet" IPS action.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL AlertStats (act_alert.cc:37-40); the Rust port
//   uses a thread-local static.
// - ground PegInfo/PegCount (framework/module.h) not ported; the stats
//   structure is a stub.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete AlertAction.
// - ground register_action_pegs (act_alert.cc:72) not ported; no-op with
//   ground cite.

use std::cell::Cell;
use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::counts::{CountType, PegCount, PegInfo};

/// action_name - ground: act_alert.cc:25 `#define action_name "alert"`
pub const ACTION_NAME: &str = "alert";

/// action_help - ground: act_alert.cc:26-27 `#define action_help "generate alert on the current packet"`
pub const ACTION_HELP: &str = "generate alert on the current packet";

/// module_name - ground: act_alert.cc:29 `#define module_name "alert"`
pub const MODULE_NAME: &str = "alert";

/// module_help - ground: act_alert.cc:30-31 `#define module_help "manage the counters for the alert action"`
pub const MODULE_HELP: &str = "manage the counters for the alert action";

// alert_stats - ground: act_alert.cc:37-40
// static THREAD_LOCAL struct AlertStats { PegCount alert; } alert_stats;
thread_local! {
    static ALERT_STATS: Cell<PegCount> = Cell::new(0);
}

/// Increment the alert stats counter.
/// Ground: ++alert_stats.alert;
pub fn increment_alert_stats() {
    ALERT_STATS.with(|c| c.set(c.get() + 1));
}

/// Get the current alert stats value.
pub fn get_alert_stats() -> PegCount {
    ALERT_STATS.with(|c| c.get())
}

/// Reset the alert stats counter.
pub fn reset_alert_stats() {
    ALERT_STATS.with(|c| c.set(0));
}

/// alert_pegs - ground: act_alert.cc:42-47
/// const PegInfo alert_pegs[] = { { CountType::SUM, "alert", "number of packets that matched an IPS alert rule" }, { CountType::END, nullptr, nullptr } };
pub static ALERT_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "alert", help: "number of packets that matched an IPS alert rule" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// AlertAction - ground: act_alert.cc:49-57 (class AlertAction : public IpsAction)
pub struct AlertAction {
    /// The IpsAction base
    pub base: IpsAction,
}

impl AlertAction {
    /// ground: AlertAction() : IpsAction(action_name, nullptr) { } (act_alert.cc:52)
    pub fn new() -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override (act_alert.cc:54)
    /// Ground: act_alert.cc:59-62
    ///   void AlertAction::exec(Packet* p, const ActInfo& ai)
    ///   {
    ///       alert(p, ai);
    ///       ++alert_stats.alert;
    ///   }
    pub fn exec(&mut self, pkt_data: Option<&[u8]>, ai: &ActInfo) {
        // ground :60: alert(p, ai);
        // The base.alert() method handles the actual alert logging
        self.base.alert(pkt_data, ai);
        // ground :61: ++alert_stats.alert;
        increment_alert_stats();
    }
}

impl Default for AlertAction {
    fn default() -> Self {
        Self::new()
    }
}

/// AlertActionModule - ground: act_alert.cc:65-83 (class AlertActionModule : public Module)
pub struct AlertActionModule {
    /// The Module base
    pub base: Module,
}

impl AlertActionModule {
    /// ground: AlertActionModule() : Module(module_name, module_help)
    ///   { register_action_pegs(module_name, alert_pegs); } (act_alert.cc:67-69)
    pub fn new() -> Self {
        Self {
            base: Module::new(MODULE_NAME, MODULE_HELP),
        }
    }

    /// ground: bool stats_are_aggregated() const override (act_alert.cc:71-72)
    pub fn stats_are_aggregated(&self) -> bool {
        true  // ground :72: return true;
    }

    /// ground: void show_stats() override (act_alert.cc:74)
    pub fn show_stats(&self) {
        // ground :74: { } (empty)
    }
}

impl Default for AlertActionModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_alert[] - ground: act_alert.cc:105-114 (static IpsAction* alert_ctor/dtor + alert_api)
pub fn act_alert_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    // ground :108-116: PT_IPS_ACTION, sizeof(ActionApi), ACTAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, action_name, action_help, mod_ctor, mod_dtor
    ActionApi::new(
        base,
        IpsActionPriority::Alert,  // ground :118: IAP_ALERT
        None,  // pinit
        None,  // pterm
        None,  // tinit
        None,  // tterm
        Some(|_mod: &mut Module| Box::into_raw(Box::new(AlertAction::new())) as *mut IpsAction),  // ctor
        Some(|act: *mut IpsAction| {  // dtor
            unsafe { drop(Box::from_raw(act as *mut AlertAction)); }
        }),
    )
}
