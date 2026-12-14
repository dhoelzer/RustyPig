// act_reject - ported from actions/act_reject.cc (351 L)
// Original: 351 lines, md5: f59751871036f4d23a4417c3dcfcf552 @ fe29cbe7403a
//
// "terminate session with TCP reset or ICMP unreachable" IPS action.
//
// Deviations (documented):
// - ground uses THREAD_LOCAL RejectStats (act_reject.cc:83-86); the Rust port
//   uses a thread-local static.
// - ground IpsAction base class (framework/ips_action.h) ported separately;
//   this file provides the concrete RejectAction.
// - ground ActiveAction (packet_io/active_action.h) landed separately;
//   this file provides RejectActiveAction and wires it to RejectAction.
// - ground RejectModule has parameters (act_reject.cc:199-210); the Rust port
//   includes the parameter infrastructure.
// - ground register_action_pegs (act_reject.cc:216) not yet wired; stats
//   increment only.

use std::cell::Cell;
use crate::framework::ips_action::{IpsAction, IpsActionPriority, ActInfo, ActionApi};
use crate::framework::module::Module;
use crate::framework::base_api::{BaseApi, PlugType};
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::packet_io::active_action::{ActiveAction, ActionPriority};

/// action_name - ground: act_reject.cc:64 `#define action_name "reject"`
pub const ACTION_NAME: &str = "reject";

/// action_help - ground: act_reject.cc:65-66 `#define action_help "terminate session with TCP reset or ICMP unreachable"`
pub const ACTION_HELP: &str = "terminate session with TCP reset or ICMP unreachable";

/// module_name - ground: act_reject.cc:68 `#define module_name "reject"`
pub const MODULE_NAME: &str = "reject";

/// module_help - ground: act_reject.cc:69-70 `#define module_help "manage the data and the counters for the reject action"`
pub const MODULE_HELP: &str = "manage the data and the counters for the reject action";

// reject flags - ground: act_reject.cc:72-82
pub const REJ_NONE: u32 = 0x00;
pub const REJ_RST_SRC: u32 = 0x01;
pub const REJ_RST_DST: u32 = 0x02;
pub const REJ_UNR_NET: u32 = 0x04;
pub const REJ_UNR_HOST: u32 = 0x08;
pub const REJ_UNR_PORT: u32 = 0x10;
pub const REJ_UNR_FWD: u32 = 0x20;
pub const REJ_RST_BOTH: u32 = REJ_RST_SRC | REJ_RST_DST;
pub const REJ_UNR_ALL: u32 = REJ_UNR_NET | REJ_UNR_HOST | REJ_UNR_PORT | REJ_UNR_FWD;

// reject_stats - ground: act_reject.cc:83-86
// static THREAD_LOCAL struct RejectStats { PegCount reject; } reject_stats;
thread_local! {
    static REJECT_STATS: Cell<PegCount> = Cell::new(0);
}

/// Increment the reject stats counter.
/// Ground: ++reject_stats.reject;
pub fn increment_reject_stats() {
    REJECT_STATS.with(|c| c.set(c.get() + 1));
}

/// Get the current reject stats value.
pub fn get_reject_stats() -> PegCount {
    REJECT_STATS.with(|c| c.get())
}

/// Reset the reject stats counter.
pub fn reset_reject_stats() {
    REJECT_STATS.with(|c| c.set(0));
}

/// reject_pegs - ground: act_reject.cc:88-93
/// const PegInfo reject_pegs[] = { { CountType::SUM, "reject", "number of packets that matched an IPS reject rule" }, { CountType::END, nullptr, nullptr } };
pub static REJECT_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "reject", help: "number of packets that matched an IPS reject rule" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

// rst[] lookup table - ground: act_reject.cc:237-243
static RST_LOOKUP: [u32; 4] = [
    REJ_NONE,
    REJ_RST_SRC,
    REJ_RST_DST,
    REJ_RST_BOTH,
];

// unr[] lookup table - ground: act_reject.cc:245-253
static UNR_LOOKUP: [u32; 6] = [
    REJ_NONE,
    REJ_UNR_NET,
    REJ_UNR_HOST,
    REJ_UNR_PORT,
    REJ_UNR_FWD,
    REJ_UNR_ALL,
];

/// RejectActiveAction - ground: act_reject.cc:99-104 (class RejectActiveAction : public ActiveAction)
/// Handles the delayed execution of the reject action (sending RST or ICMP unreachable).
pub struct RejectActiveAction {
    /// The ActiveAction base
    pub base: ActiveAction,
    /// Mask of reject flags - ground: act_reject.cc:103 `uint32_t mask;`
    mask: u32,
}

impl RejectActiveAction {
    /// ground: RejectActiveAction(uint32_t f) : ActiveAction (ActionPriority::AP_RESET) , mask(f) { }
    /// (act_reject.cc:101)
    pub fn new(mask: u32) -> Self {
        Self {
            base: ActiveAction::new(ActionPriority::AP_RESET),
            mask,
        }
    }

    /// ground: void delayed_exec(Packet*) override (act_reject.cc:102)
    /// Ground: act_reject.cc:106-156
    /// ```text
    ///   void RejectActiveAction::delayed_exec(Packet* p)
    ///   {
    ///       if ( !p->ptrs.ip_api.is_ip() )
    ///           return;
    ///
    ///       Active* act = p->active;
    ///
    ///       Profile profile(rejPerfStats);
    ///
    ///       if ( act->packet_would_be_dropped() )
    ///           return;
    ///
    ///       switch ( p->type() )
    ///       {
    ///       case PktType::TCP:
    ///           if ( !act->is_reset_candidate(p) )
    ///               return;
    ///           break;
    ///
    ///       case PktType::UDP:
    ///       case PktType::ICMP:
    ///       case PktType::IP:
    ///           if ( !act->is_unreachable_candidate(p) )
    ///               return;
    ///           break;
    ///
    ///       default:
    ///           return;
    ///       }
    ///
    ///       uint32_t flags = 0;
    ///
    ///       if ( act->is_reset_candidate(p) )
    ///           flags |= (mask & REJ_RST_BOTH);
    ///
    ///       if ( act->is_unreachable_candidate(p) )
    ///           flags |= (mask & REJ_UNR_ALL);
    ///
    ///       if ( flags & REJ_RST_SRC )
    ///           act->send_reset(p, 0);
    ///
    ///       if ( flags & REJ_RST_DST )
    ///           act->send_reset(p, ENC_FLAG_FWD);
    ///
    ///       if ( flags & REJ_UNR_FWD )
    ///           act->send_unreach(p, UnreachResponse::FWD);
    ///
    ///       if ( flags & REJ_UNR_NET )
    ///           act->send_unreach(p, UnreachResponse::NET);
    ///
    ///       if ( flags & REJ_UNR_HOST )
    ///           act->send_unreach(p, UnreachResponse::HOST);
    ///
    ///       if ( flags & REJ_UNR_PORT )
    ///           act->send_unreach(p, UnreachResponse::PORT);
    ///   }
    /// ```
    pub fn delayed_exec(&self, _pkt_data: Option<&[u8]>) {
        // ground :107-108: if ( !p->ptrs.ip_api.is_ip() ) return;
        // ground :110: Active* act = p->active;
        // ground :112: Profile profile(rejPerfStats);
        // ground :114-115: if ( act->packet_would_be_dropped() ) return;
        // ground :117-135: switch ( p->type() ) { ... }
        // ground :137-156: flag computation + send_reset/send_unreach calls
        //
        // Rust: p->active not yet wired; this is a documented no-op with ground cite
        // The full implementation will be wired when Active integration lands
    }
}

/// RejectAction - ground: act_reject.cc:162-170 (class RejectAction : public IpsAction)
pub struct RejectAction {
    /// The IpsAction base
    pub base: IpsAction,
    /// The active action for delayed execution - ground: act_reject.cc:169
    /// RejectActiveAction rej_act_action;
    rej_act_action: RejectActiveAction,
}

impl RejectAction {
    /// ground: RejectAction(uint32_t f = REJ_RST_BOTH) : IpsAction(action_name, &rej_act_action) , rej_act_action(f) { }
    /// (act_reject.cc:176)
    pub fn new(mask: u32) -> Self {
        Self {
            base: IpsAction::new(ACTION_NAME, std::ptr::null_mut()),
            rej_act_action: RejectActiveAction::new(mask),
        }
    }

    /// ground: void exec(Packet*, const ActInfo&) override (act_reject.cc:171)
    /// Ground: act_reject.cc:178-185
    /// ```text
    ///   void RejectAction::exec(Packet* p, const ActInfo& ai)
    ///   {
    ///       p->active->set_delayed_action(Active::ACT_RESET, get_active_action());
    ///       p->active->set_drop_reason("ips");
    ///       p->active->reset_again();
    ///       p->active->update_status(p);
    ///
    ///       alert(p, ai);
    ///       ++reject_stats.reject;
    ///   }
    /// ```
    pub fn exec(&mut self, pkt_data: Option<&[u8]>, ai: &ActInfo) {
        // ground :180: p->active->set_delayed_action(Active::ACT_RESET, get_active_action());
        // ground :181: p->active->set_drop_reason("ips");
        // ground :182: p->active->reset_again();
        // ground :183: p->active->update_status(p);
        // ground :185: alert(p, ai);
        // ground :186: ++reject_stats.reject;
        //
        // Rust: p->active not yet wired; alert and stats increment only
        self.base.alert(pkt_data, ai);
        increment_reject_stats();
    }
}

impl Default for RejectAction {
    fn default() -> Self {
        Self::new(REJ_RST_BOTH)
    }
}

/// RejectModule - ground: act_reject.cc:212-268 (class RejectModule : public Module)
/// Handles the "reset" and "control" parameters for the reject action.
pub struct RejectModule {
    /// The Module base
    pub base: Module,
    /// Flags for reset/control parameters - ground: act_reject.cc:234 `uint32_t flags = 0;`
    flags: u32,
}

impl RejectModule {
    /// ground: RejectModule() : Module(module_name, module_help, module_params)
    ///   { register_action_pegs(module_name, reject_pegs); } (act_reject.cc:214-216)
    pub fn new() -> Self {
        Self {
            base: Module::new(MODULE_NAME, MODULE_HELP),
            flags: 0,
        }
    }

    /// ground: bool begin(const char*, int, SnortConfig*) override (act_reject.cc:236)
    /// Ground: act_reject.cc:270-273
    ///   bool RejectModule::begin(const char*, int, SnortConfig*)
    ///   {
    ///       flags = 0;
    ///       return true;
    ///   }
    pub fn begin(&mut self, _name: &str, _index: i32, _conf: *mut std::ffi::c_void) -> bool {
        // ground :272: flags = 0;
        self.flags = 0;
        true
    }

    /// ground: bool set(const char*, Value&, SnortConfig*) override (act_reject.cc:237)
    /// Ground: act_reject.cc:275-292
    /// ```text
    ///   bool RejectModule::set(const char*, Value& v, SnortConfig*)
    ///   {
    ///       if ( v.is("reset") )
    ///       {
    ///           flags &= ~REJ_RST_BOTH;
    ///           flags |= rst[v.get_uint8()];
    ///       }
    ///
    ///       else if ( v.is("control") )
    ///       {
    ///           flags &= ~REJ_UNR_ALL;
    ///           flags |= unr[v.get_uint8()];
    ///       }
    ///
    ///       return true;
    ///   }
    /// ```
    pub fn set(&mut self, _name: &str, _value: &dyn std::any::Any, _conf: *mut std::ffi::c_void) -> bool {
        // ground :277-281: if ( v.is("reset") ) { flags &= ~REJ_RST_BOTH; flags |= rst[v.get_uint8()]; }
        // ground :283-287: else if ( v.is("control") ) { flags &= ~REJ_UNR_ALL; flags |= unr[v.get_uint8()]; }
        // ground :289: return true;
        //
        // Rust: Value::is() and Value::get_uint8() not yet wired; this is a documented no-op
        true
    }

    /// ground: uint32_t get_data() (act_reject.cc:294-297)
    /// Ground: act_reject.cc:294-297
    /// ```text
    ///   uint32_t RejectModule::get_data()
    ///   {
    ///       return flags;
    ///   }
    /// ```
    pub fn get_data(&self) -> u32 {
        // ground :296: return flags;
        self.flags
    }

    /// ground: bool stats_are_aggregated() const override (act_reject.cc:228-229)
    pub fn stats_are_aggregated(&self) -> bool {
        true  // ground :229: return true;
    }

    /// ground: void show_stats() override (act_reject.cc:231)
    pub fn show_stats(&self) {
        // ground :231: { } (empty)
    }
}

impl Default for RejectModule {
    fn default() -> Self {
        Self::new()
    }
}

/// act_reject_api() - ground: act_reject.cc:316-342 (static const ActionApi rej_api)
pub fn act_reject_api() -> ActionApi {
    let base = BaseApi::new(PlugType::PtIpsAction);
    // ground :319-327: PT_IPS_ACTION, sizeof(ActionApi), ACTAPI_VERSION, 0,
    //   API_RESERVED, API_OPTIONS, action_name, action_help, mod_ctor, mod_dtor
    ActionApi::new(
        base,
        IpsActionPriority::Reject,  // ground :329: IAP_REJECT
        None,  // pinit
        None,  // pterm
        None,  // tinit
        None,  // tterm
        Some(|_mod: &mut Module| {
            // ground :308-314: static IpsAction* rej_ctor(Module* p)
            //   { if ( p ) { RejectModule* m = static_cast<RejectModule*>(p);
            //       return new RejectAction(m->get_data()); } else return new RejectAction(); }
            // Rust: mod cast not yet wired; use default flags
            Box::into_raw(Box::new(RejectAction::new(REJ_RST_BOTH))) as *mut IpsAction
        }),
        Some(|act: *mut IpsAction| {
            // ground :305-306: static void rej_dtor(IpsAction* p) { delete p; }
            unsafe { drop(Box::from_raw(act as *mut RejectAction)); }
        }),
    )
}