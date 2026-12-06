//! Port of snort3 src/ips_options/ips_priority.cc (123 L, md5
//! 6270047c517507ad532ab23ecb788737) — the SEVENTH body of the
//! ips_options fleet campaign (rows 19q/19r/19s/19t/19u/19v landed the
//! first six: rem, gid, rev, sid, target, msg). priority_ctor (cc:83-:88)
//! casts the module and calls IpsOption::set_priority(info, m->priority)
//! (framework/ips_option.cc :77-:78), which writes info.otn->sigInfo.
//! priority = pri (a numeric u32 seat, signature.h :109 `uint32_t
//! priority = 0;`). This body shares the tie-body RECORD SHAPE (max_per_
//! rule 1, OPT_TYPE_META, ctor=true) with 19r/19s/19t/19u but differs at
//! the param type (PT_INT, cc:39) and the read face (v.get_int32(),
//! cc:64 — an i32 read into a u32 seat).
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:115-:119) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:118-:123), the same posture as rows 19q-19v.
//!
//! DEVIATIONS (row 19w):
//! * the set() ladder (cc:61-:66) rides the inherent set(&mut self) face
//!   (the 19r posture — the ModuleVirt::set trait &self CANNOT carry a
//!   mutable write, sfdaq_module.rs :204 law; cd_mpls.rs :266 precedent)
//!   with the ground assert(v.is("~")) as a debug_assert (the
//!   cd_geneve.rs :585 C-assert posture) — the release face is an
//!   unconditional write;
//! * the cc:64 read `priority = v.get_int32();` assigns an i32 (the
//!   landed get_int32 face, value.rs :231) into the u32 seat — the landed
//!   ride casts `as u32` (the ground std::uint32_t = uint32_t assignment
//!   is a two's-complement reinterpret);
//! * the s_params[] row (cc:39-:40, "relative severity level; 1 is
//!   highest priority") is a GROUND 5-field row whose range ("1:max31")
//!   + help slots the landed Parameter (16c) does not carry (name/
//!     ptype/deflt only) — the same deferred-row posture as 19q-19v; the
//!     PT_INT type DOES ride the landed Type enum (parameter.rs :15);
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives
//!   THERE, one-home law).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IpsApiRecord, IpsApiTable, IpsOption, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, PT_IPS_OPTION,
    RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

/// cc:31 `#define s_name "priority"` — the module/option name identity.
pub const PRIORITY_S_NAME: &str = "priority";

/// cc:45-:46 `#define s_help "rule option for prioritizing events"`.
pub const PRIORITY_S_HELP: &str = "rule option for prioritizing events";

/// cc:37-:43 `static const Parameter s_params[]` — the positional-only
/// `~` INT parameter (cc:39, ground range "1:max31") over the PT_MAX
/// sentinel. The ground rows are 5-field (name/type/range/default/help);
/// the landed Parameter face (framework/parameter.rs, 16c) carries
/// name/ptype/deflt only — the range+help slots stay deferred (deviation
/// row 19w). The PT_INT type rides the landed Type enum (parameter.rs
/// :15). The sentinel row matches module.rs NULL_PARAMS (name None,
/// ptype PtMax, deflt None).
pub static PRIORITY_S_PARAMS: [Parameter; 2] = [
    // cc:39-:40 `{ "~", Parameter::PT_INT, "1:max31", nullptr, "relative severity level; 1 is highest priority" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtInt,
        deflt: None, // cc:39 `nullptr` (default) — range + help deferred
    },
    // cc:42 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:48-:59 `class PriorityModule : public Module` — the embedded-base
/// face (the post-19a posture): the ground `PriorityModule() :
/// Module(s_name, s_help, s_params)` rides Module::new_params, the set()
/// ladder rides the inherent set(&mut self), and the cc:58
/// `uint32_t priority = 0;` member is the module's write seat the ctor
/// reads. (No derive(Debug): the ground Module base does not carry a
/// Debug face; the priority seat is twin-pinned.)
pub struct PriorityModule {
    base: Module,
    /// cc:58 `uint32_t priority = 0;` — the set() write seat / ctor read
    /// seat (the u32 priority the set_priority static consumes).
    pub priority: u32,
}

impl PriorityModule {
    /// cc:51 `PriorityModule() : Module(s_name, s_help, s_params) { }` —
    /// the ground ctor over the three statics; cc:58 `priority` inits 0.
    pub fn new() -> PriorityModule {
        PriorityModule {
            base: Module::new_params(PRIORITY_S_NAME, PRIORITY_S_HELP, Some(&PRIORITY_S_PARAMS), false),
            priority: 0, // cc:58
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:61-:66 `bool PriorityModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~")); priority = v.get_int32();
    /// return true; }` — the param-bind write face. The ground const char*
    /// arg is UNREAD (the is()~ binding face); the SnortConfig* param
    /// UNNAMED (never-read posture). The assert rides debug_assert (the
    /// cd_geneve.rs :585 C-assert posture). The cc:64 read rides the
    /// landed get_int32 i32 face (value.rs :231) cast `as u32` into the
    /// seat (the ground uint32_t = int32 assignment is a reinterpret).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~"), "ips_priority.cc:63 C assert(v.is(\"~\"))");
        self.priority = v.get_int32() as u32; // cc:64
        true // cc:65
    }
}

/// clippy new_without_default: the cc:51 ctor has no arguments, so the
/// Default impl IS the ctor (ground `PriorityModule() : Module(...)`).
impl Default for PriorityModule {
    fn default() -> PriorityModule {
        PriorityModule::new()
    }
}

impl ModuleVirt for PriorityModule {
    /// cc:54-:55 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
    // cc:52 `bool set(const char*, Value&, SnortConfig*) override;` does
    // NOT ride the ModuleVirt trait face: the ground set() MUTATES the
    // cc:58 `priority` member, and the landed ModuleVirt::set is a &self
    // face that CANNOT carry a mutable write (sfdaq_module.rs :204 law).
    // The write seat rides the INHERENT set(&mut self) above (the
    // cd_mpls.rs :266 precedent) — the trait default is never reached by
    // the priority write path.
}

/// cc:72-:75 `static Module* mod_ctor() { return new PriorityModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> PriorityModule {
    PriorityModule::new()
}

/// cc:77-:80 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: PriorityModule) {}

/// cc:83-:88 `static IpsOption* priority_ctor(Module* p, IpsInfo& info)` —
/// the IpsInfo-CONSUMING ctor (the 19r gid_ctor / 19s rev_ctor / 19t
/// sid_ctor / 19u target_ctor / 19v msg_ctor twin). The ground body casts
/// p to PriorityModule*, calls IpsOption::set_priority(info,
/// m->priority) (framework/ips_option.cc :77-:78), THEN returns nullptr
/// (the option instance is absent — priority is a META rule-body writer,
/// not a packet option). The landed face rides the real set_priority
/// static over the IpsInfo carrier; the twin pins the write through a
/// constructed OtnHandle.
pub fn priority_ctor(p: &PriorityModule, info: &IpsInfo) -> Option<IpsOption> {
    IpsOption::set_priority(info, p.priority); // cc:86 `set_priority(info, m->priority);`
    None // cc:87 `return nullptr;` — the option-instance face
}

// ============================================================================
// cc:90-:113 `static const IpsApi priority_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:97 the only feature bit the
/// priority record sets (0x1 per the 18c codec posture; the 19q-19v
/// per-file declaration precedent, ips_rem.rs :140 / ips_gid.rs :169 /
/// ips_rev.rs :180 / ips_sid.rs :173 / ips_target.rs / ips_msg.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:90-:113 the priority_api record — the SEVENTH IpsApiRecord instance.
/// The record slots match the 19r/19s/19t/19u records EXACTLY (max_per_
/// rule 1, cc:105 `1, PROTO_BIT__NONE,` — one priority per rule; ctor=true
/// with a REAL write body, priority_ctor). opt_type rides
/// RuleOptType::OptTypeMeta (the ground OPT_TYPE_META=*** arm).
pub static PRIORITY_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,              // cc:93 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,       // cc:94 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,       // cc:95 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                        // cc:96 `0,`
    features: PLUGIN_SO_RELOAD,        // cc:97 `PLUGIN_SO_RELOAD,`
    options: 0,                        // cc:98 `API_OPTIONS,` = 0 (codec.rs :433)
    name: PRIORITY_S_NAME,             // cc:99 `s_name,`
    help: PRIORITY_S_HELP,             // cc:100 `s_help,`
    mod_ctor: true,                    // cc:101 `mod_ctor,`
    mod_dtor: true,                    // cc:102 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:104 `OPT_TYPE_META,` = 2
    max_per_rule: 1,                   // cc:105 `1,` — one priority per rule
    protos: PROTO_BIT__NONE,           // cc:105 `PROTO_BIT__NONE,` = 0
    pinit: false,                      // cc:106-:109 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                        // cc:110 `priority_ctor,` (the real write face)
    dtor: false,                       // cc:111-:112 two nullptrs
    verify: false,
};

/// cc:115-:123 the export table — the BUILDING_SO arm (cc:115-:116
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm
/// (cc:117-:118 `const BaseApi* ips_priority[]`) BOTH fold to the same
/// ground-shape face: the 19p IpsApiTable deviation — the trailing nullptr
/// terminator rides the slice length (the 18c CodecTable posture, codec.rs
/// :470; the PluginManager walk is not in this row). The ground row is
/// `&priority_api.base` (the BaseApi head); the Rust face carries the
/// whole record (the seam flattened the head, 19p). Declared in the
/// codec-instance shape (cd_default.rs :96).
pub const IPS_PRIORITY_API_TABLE: IpsApiTable = &[&PRIORITY_API];