// act_drop - ported from actions/act_drop.cc (133 L)
// Original: 133 lines, md5: d2a028be6cc12813069ccb2d718b5ac7 @ fe29cbe7403a
//
// "drop the current packet" IPS action.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL DropStats (act_drop.cc:37-40); the Rust port
//   uses a thread-local static.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete DropAction.
// - ground ActiveAction (packet_io/active_action.h) not ported; the drop
//   action is a no-op with ground cite.
// - ground register_action_pegs (act_drop.cc:72) not ported.

use std::cell::Cell;
use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::counts::{CountType, PegCount, PegInfo};

/// action_name - ground: act_drop.cc:25 `#define action_name "drop"`
pub const ACTION_NAME: &str = "drop";

/// action_help - ground: act_drop.cc:26-27 `#define action_help "drop the current packet"`
pub const ACTION_HELP: &str = "drop the current packet";

/// module_name - ground: act_drop.cc:29 `#define module_name "drop"`
pub const MODULE_NAME: &str = "drop";

/// module_help - ground: act_drop.cc:30-31 `#define module_help "manage the counters for the drop action"`
pub const MODULE_HELP: &str = "manage the counters for the drop action";

// drop_stats - ground: act_drop.cc:37-40
// static THREAD_LOCAL struct DropStats { PegCount drop; } drop_stats;
thread_local! {
    static DROP_STATS: Cell<PegCount> = Cell::new(0);
}

/// Increment the drop stats counter.
/// Ground: ++drop_stats.drop;
pub fn increment_drop_stats() {
    DROP_STATS.with(|c| c.set(c.get() + 1));
}

/// Get the current drop stats value.
pub fn get_drop_stats() -> PegCount {
    DROP_STATS.with(|c| c.get())
}

/// Reset the drop stats counter.
pub fn reset_drop_stats() {
    DROP_STATS.with(|c| c.set(0));
}

/// drop_pegs - ground: act_drop.cc:42-47
/// const PegInfo drop_pegs[] = { { CountType::SUM, "drop", "number of packets that matched an IPS drop rule" }, { CountType::END, nullptr, nullptr } };
pub static DROP_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "drop", help: "number of packets that matched an IPS drop rule" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// DropAction - ground: act_drop.cc:49-62 (class DropAction : public IpsAction)
pub struct DropAction {
    /// The IpsAction base
    pub base: IpsAction,
}

impl DropAction {
    /// ground: DropAction() : IpsAction(action_name, nullptr) { } (act_drop.cc:52)
    pub fn new() -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override (act_drop.cc:54)
    /// Ground: act_drop.cc:59-63
    ///   void DropAction::exec(Packet* p, const ActInfo& ai)
    ///   {
    ///       p->active->drop_packet(p);
    ///       p->active->set_drop_reason("ips");
    ///       alert(p, ai);
    ///       ++drop_stats.drop;
    ///   }
    pub fn exec(&mut self, _pkt_data: Option<&[u8]>, _ai: &ActInfo) {
        // ground :60: p->active->drop_packet(p);
        // ground :61: p->active->set_drop_reason("ips");
        // ground :62: alert(p, ai);
        // ground :63: ++drop_stats.drop;
        //
        // Rust: p->active not yet wired; stats increment only with ground cite
        increment_drop_stats();
    }

    /// ground: bool drops_traffic() override (act_drop.cc:65-66)
    pub fn drops_traffic(&self) -> bool {
        true  // ground :66: return true;
    }
}

impl Default for DropAction {
    fn default() -> Self {
        Self::new()
    }
}

/// DropActionModule - ground: act_drop.cc:70-88 (class DropActionModule : public Module)
pub struct DropActionModule {
    /// The Module base
    pub base: Module,
}

impl DropActionModule {
    /// ground: DropActionModule() : Module(module_name, module_help)
    ///   { register_action_pegs(module_name, drop_pegs); } (act_drop.cc:72-74)
    pub fn new() -> Self {
        Self {
            base: Module::new(MODULE_NAME, MODULE_HELP),
        }
    }

    /// ground: bool stats_are_aggregated() const override (act_drop.cc:76-77)
    pub fn stats_are_aggregated(&self) -> bool {
        true  // ground :77: return true;
    }

    /// ground: void show_stats() override (act_drop.cc:79)
    pub fn show_stats(&self) {
        // ground :79: { } (empty)
    }
}

impl Default for DropActionModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_drop[] - ground: act_drop.cc:110-124 (static IpsAction* drop_ctor/dtor + drop_api)
pub fn act_drop_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    // ground :113-121: PT_IPS_ACTION, sizeof(ActionApi), ACTAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, action_name, action_help, mod_ctor, mod_dtor
    ActionApi::new(
        base,
        IpsActionPriority::Drop,  // ground :123: IAP_DROP
        None,  // pinit
        None,  // pterm
        None,  // tinit
        None,  // tterm
        Some(|_mod: &mut Module| Box::into_raw(Box::new(DropAction::new())) as *mut IpsAction),  // ctor
        Some(|act: *mut IpsAction| {  // dtor
            unsafe { drop(Box::from_raw(act as *mut DropAction)); }
        }),
    )
}
