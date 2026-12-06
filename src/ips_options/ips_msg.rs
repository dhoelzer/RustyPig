//! Port of snort3 src/ips_options/ips_msg.cc (123 L, md5
//! 6d236b0f1442ed97648a36387a06c05f) — the SIXTH body of the ips_options
//! fleet campaign (rows 19q/19r/19s/19t/19u landed the first five: rem,
//! gid, rev, sid, target). msg_ctor (cc:83-:88) casts the module and
//! calls IpsOption::set_message(info, m->msg.c_str()) (framework/
//! ips_option.cc :149-:150), which writes info.otn->sigInfo.message = msg
//! (a std::string seat, signature.h :96). THIS is the campaign's FIRST
//! STRING-seat body: the module field is a std::string (cc:58), the set()
//! read face is v.get_string() (cc:64), and the param is a PT_STRING
//! (cc:39) — not the numeric PT_INT/PT_ENUM faces of the first five.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:115-:119) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:118-:123), the same posture as rows 19q-19u.
//!
//! DEVIATIONS (row 19v):
//! * the set() ladder (cc:61-:66) rides the inherent set(&mut self) face
//!   (the 19r posture — the ModuleVirt::set trait &self CANNOT carry a
//!   mutable write, sfdaq_module.rs :204 law; cd_mpls.rs :266 precedent)
//!   with the ground assert(v.is("~")) as a debug_assert (the
//!   cd_geneve.rs :585 C-assert posture) — the release face is an
//!   unconditional write;
//! * the cc:64 read `msg = v.get_string();` rides as
//!   `String::from_utf8_lossy(v.get_string()).into_owned()` — the landed
//!   get_string() face (value.rs :265) returns &[u8], and the ground
//!   std::string assignment is a lossy UTF-8 copy (the landed String
//!   seat at detection/treenodes.rs :52);
//! * the s_params[] row (cc:39-:40, "message describing rule") is a GROUND
//!   5-field row whose range/help slots the landed Parameter (16c) does
//!   not carry (name/ptype/deflt only) — the same deferred-row posture as
//!   19q-19u; the PT_STRING type DOES ride the landed Type enum
//!   (parameter.rs :18);
//! * the cc:27 `utils/util.h` include rides NO landed face (the string
//!   write path does not reach it);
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

/// cc:31 `#define s_name "msg"` — the module/option name identity.
pub const MSG_S_NAME: &str = "msg";

/// cc:45-:46 `#define s_help "rule option summarizing rule purpose output
/// with events"`.
pub const MSG_S_HELP: &str = "rule option summarizing rule purpose output with events";

/// cc:37-:43 `static const Parameter s_params[]` — the positional-only
/// `~` STRING parameter (cc:39) over the PT_MAX sentinel. The ground rows
/// are 5-field (name/type/range/default/help); the landed Parameter face
/// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the
/// range+help slots stay deferred (deviation row 19v). The PT_STRING type
/// rides the landed Type enum (parameter.rs :18). The sentinel row matches
/// module.rs NULL_PARAMS (name None, ptype PtMax, deflt None).
pub static MSG_S_PARAMS: [Parameter; 2] = [
    // cc:39-:40 `{ "~", Parameter::PT_STRING, nullptr, nullptr, "message describing rule" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtString,
        deflt: None, // cc:39 `nullptr` (default) — help deferred
    },
    // cc:42 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:48-:59 `class MsgModule : public Module` — the embedded-base face
/// (the post-19a posture): the ground `MsgModule() : Module(s_name,
/// s_help, s_params)` rides Module::new_params, the set() ladder rides
/// the inherent set(&mut self), and the cc:58 `std::string msg;` member
/// is the module's write seat the ctor reads. (No derive(Debug): the
/// ground Module base does not carry a Debug face; the msg seat is
/// twin-pinned.)
pub struct MsgModule {
    base: Module,
    /// cc:58 `std::string msg;` — the set() write seat / ctor read seat
    /// (the message String the set_message static consumes).
    pub msg: String,
}

impl MsgModule {
    /// cc:51 `MsgModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:58 `msg` default-constructs
    /// to the empty string.
    pub fn new() -> MsgModule {
        MsgModule {
            base: Module::new_params(MSG_S_NAME, MSG_S_HELP, Some(&MSG_S_PARAMS), false),
            msg: String::new(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:61-:66 `bool MsgModule::set(const char*, Value& v, SnortConfig*)
    /// { assert(v.is("~")); msg = v.get_string(); return true; }` — the
    /// param-bind write face. The ground const char* arg is UNREAD (the
    /// is()~ binding face); the SnortConfig* param UNNAMED (never-read
    /// posture). The assert rides debug_assert (the cd_geneve.rs :585
    /// C-assert posture). The cc:64 read rides String::from_utf8_lossy
    /// over the landed get_string() &[u8] face (value.rs :265) — the
    /// ground std::string assignment is a lossy UTF-8 copy.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~"), "ips_msg.cc:63 C assert(v.is(\"~\"))");
        self.msg = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:64
        true // cc:65
    }
}

/// clippy new_without_default: the cc:51 ctor has no arguments, so the
/// Default impl IS the ctor (ground `MsgModule() : Module(...)`).
impl Default for MsgModule {
    fn default() -> MsgModule {
        MsgModule::new()
    }
}

impl ModuleVirt for MsgModule {
    /// cc:54-:55 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
    // cc:52 `bool set(const char*, Value&, SnortConfig*) override;` does
    // NOT ride the ModuleVirt trait face: the ground set() MUTATES the
    // cc:58 `msg` member, and the landed ModuleVirt::set is a &self
    // face that CANNOT carry a mutable write (sfdaq_module.rs :204 law).
    // The write seat rides the INHERENT set(&mut self) above (the
    // cd_mpls.rs :266 precedent) — the trait default is never reached by
    // the msg write path.
}

/// cc:72-:75 `static Module* mod_ctor() { return new MsgModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> MsgModule {
    MsgModule::new()
}

/// cc:77-:80 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: MsgModule) {}

/// cc:83-:88 `static IpsOption* msg_ctor(Module* p, IpsInfo& info)` —
/// the IpsInfo-CONSUMING ctor (the 19r gid_ctor / 19s rev_ctor / 19t
/// sid_ctor / 19u target_ctor twin). The ground body casts p to
/// MsgModule*, calls IpsOption::set_message(info, m->msg.c_str())
/// (framework/ips_option.cc :149-:150), THEN returns nullptr (the option
/// instance is absent — msg is a META rule-body writer, not a packet
/// option). The landed face rides the real set_message static over the
/// IpsInfo carrier; the twin pins the write through a constructed
/// OtnHandle. The ground c_str() face rides the landed &str face (the
/// String seat copies via to_string).
pub fn msg_ctor(p: &MsgModule, info: &IpsInfo) -> Option<IpsOption> {
    IpsOption::set_message(info, &p.msg); // cc:86 `set_message(info, m->msg.c_str());`
    None // cc:87 `return nullptr;` — the option-instance face
}

// ============================================================================
// cc:90-:113 `static const IpsApi msg_api` — the record over the 19p
// seam (framework/ips_option.rs :117-:187). Base-head slots ride the
// landed constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe
// pin 136 (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:97 the only feature bit the
/// msg record sets (0x1 per the 18c codec posture; the 19q-19u per-file
/// declaration precedent, ips_rem.rs :140 / ips_gid.rs :169 / ips_rev.rs
/// :180 / ips_sid.rs :173 / ips_target.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:90-:113 the msg_api record — the SIXTH IpsApiRecord instance. The
/// record slots match the 19r/19s/19t/19u records EXACTLY (max_per_rule 1,
/// cc:105 `1, PROTO_BIT__NONE,` — one msg per rule; ctor=true with a REAL
/// write body, msg_ctor). opt_type rides RuleOptType::OptTypeMeta (the
/// ground OPT_TYPE_META=*** arm).
pub static MSG_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,              // cc:93 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,       // cc:94 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,       // cc:95 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                        // cc:96 `0,`
    features: PLUGIN_SO_RELOAD,        // cc:97 `PLUGIN_SO_RELOAD,`
    options: 0,                        // cc:98 `API_OPTIONS,` = 0 (codec.rs :433)
    name: MSG_S_NAME,                  // cc:99 `s_name,`
    help: MSG_S_HELP,                  // cc:100 `s_help,`
    mod_ctor: true,                    // cc:101 `mod_ctor,`
    mod_dtor: true,                    // cc:102 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:104 `OPT_TYPE_META,` = 2
    max_per_rule: 1,                   // cc:105 `1,` — one msg per rule
    protos: PROTO_BIT__NONE,           // cc:105 `PROTO_BIT__NONE,` = 0
    pinit: false,                      // cc:106-:109 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                        // cc:110 `msg_ctor,` (the real write face)
    dtor: false,                       // cc:111-:112 two nullptrs
    verify: false,
};

/// cc:115-:123 the export table — the BUILDING_SO arm (cc:115-:116
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm
/// (cc:117-:118 `const BaseApi* ips_msg[]`) BOTH fold to the same
/// ground-shape face: the 19p IpsApiTable deviation — the trailing
/// nullptr terminator rides the slice length (the 18c CodecTable posture,
/// codec.rs :470; the PluginManager walk is not in this row). The
/// ground row is `&msg_api.base` (the BaseApi head); the Rust face
/// carries the whole record (the seam flattened the head, 19p). Declared
/// in the codec-instance shape (cd_default.rs :96).
pub const IPS_MSG_API_TABLE: IpsApiTable = &[&MSG_API];