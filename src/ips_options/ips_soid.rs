//! Port of snort3 src/ips_options/ips_soid.cc (123 L, md5
//! a386ba42e0ff41f9aa4485a28c8e288c) — the EIGHTH body of the
//! ips_options fleet campaign (rows 19q-19w landed the first seven: rem,
//! gid, rev, sid, target, msg, priority). soid_ctor (cc:82-:87) casts the
//! module and calls IpsOption::set_soid(info, m->soid.c_str()) (framework/
//! ips_option.cc :169-:170), which writes info.otn->soid = snort_strdup(s)
//! — the SECOND STRING-seat body and the campaign's FIRST NON-SigInfo
//! seat: the ground OptTreeNode::soid is `char* soid = nullptr;`
//! (detection/treenodes.h :182), NOT a SigInfo field, so the write lands
//! on the otn-level Option<String> seat (detection/treenodes.rs :285,
//! default None at :336) with the strdup semantics carried by Some(
//! s.to_string()) (the Option seat owns the String; the snort_strdup/free
//! face defers with the allocator — freed at signature.cc :156-:157 on
//! the ground side).
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:115-:119) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:117-:122), the same posture as rows 19q-19w.
//!
//! DEVIATIONS (row 19x):
//! * the set() ladder (cc:61-:66) rides the inherent set(&mut self) face
//!   (the 19r posture — the ModuleVirt::set trait &self CANNOT carry a
//!   mutable write, sfdaq_module.rs :204 law; cd_mpls.rs :266 precedent)
//!   with the ground assert(v.is("~")) as a debug_assert (the
//!   cd_geneve.rs :585 C-assert posture) — the release face is an
//!   unconditional write;
//! * the cc:64 read `soid = v.get_string();` rides as
//!   `String::from_utf8_lossy(v.get_string()).into_owned()` — the landed
//!   get_string() face (value.rs :265) returns &[u8], and the ground
//!   std::string assignment is a lossy UTF-8 copy (the 19v posture; the
//!   cc:58 soid member is a std::string);
//! * the s_params[] row (cc:39-:40, "SO rule ID is unique key, eg
//!   <gid>_<sid>_<rev> like 3_45678_9") is a GROUND 5-field row whose
//!   range/help slots the landed Parameter (16c) does not carry (name/
//!   ptype/deflt only) — the same deferred-row posture as 19q-19v; the
//!   PT_STRING type DOES ride the landed Type enum (parameter.rs :18);
//! * the cc:27 `utils/util.h` include rides NO landed face (the string
//!   write path does not reach it);
//! * the cc:85 `m->soid.c_str()` face rides the landed &str face (the
//!   set_soid static copies via to_string — the ground snort_strdup seat
//!   becomes the Option<String> Some face);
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

/// cc:31 `#define s_name "soid"` — the module/option name identity.
pub const SOID_S_NAME: &str = "soid";

/// cc:45-:46 `#define s_help "rule option to specify a shared object rule
/// ID"`.
pub const SOID_S_HELP: &str = "rule option to specify a shared object rule ID";

/// cc:37-:43 `static const Parameter s_params[]` — the positional-only
/// `~` STRING parameter (cc:39) over the PT_MAX sentinel. The ground rows
/// are 5-field (name/type/range/default/help); the landed Parameter face
/// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the
/// range+help slots stay deferred (deviation row 19x). The PT_STRING type
/// rides the landed Type enum (parameter.rs :18). The sentinel row matches
/// module.rs NULL_PARAMS (name None, ptype PtMax, deflt None).
pub static SOID_S_PARAMS: [Parameter; 2] = [
    // cc:39-:40 `{ "~", Parameter::PT_STRING, nullptr, nullptr, "SO rule ID is unique key, eg <gid>_<sid>_<rev> like 3_45678_9" }`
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

/// cc:48-:59 `class SoidModule : public Module` — the embedded-base face
/// (the post-19a posture): the ground `SoidModule() : Module(s_name,
/// s_help, s_params)` rides Module::new_params, the set() ladder rides
/// the inherent set(&mut self), and the cc:58 `std::string soid;` member
/// is the module's write seat the ctor reads. (No derive(Debug): the
/// ground Module base does not carry a Debug face; the soid seat is
/// twin-pinned.)
pub struct SoidModule {
    base: Module,
    /// cc:58 `std::string soid;` — the set() write seat / ctor read seat
    /// (the SO rule ID String the set_soid static consumes).
    pub soid: String,
}

impl SoidModule {
    /// cc:51 `SoidModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:58 `soid` default-constructs
    /// to the empty string.
    pub fn new() -> SoidModule {
        SoidModule {
            base: Module::new_params(SOID_S_NAME, SOID_S_HELP, Some(&SOID_S_PARAMS), false),
            soid: String::new(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:61-:66 `bool SoidModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~")); soid = v.get_string(); return
    /// true; }` — the param-bind write face. The ground const char* arg is
    /// UNREAD (the is()~ binding face); the SnortConfig* param UNNAMED
    /// (never-read posture). The assert rides debug_assert (the
    /// cd_geneve.rs :585 C-assert posture). The cc:64 read rides
    /// String::from_utf8_lossy over the landed get_string() &[u8] face
    /// (value.rs :265) — the ground std::string assignment is a lossy
    /// UTF-8 copy.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~"), "ips_soid.cc:63 C assert(v.is(\"~\"))");
        self.soid = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:64
        true // cc:65
    }
}

/// clippy new_without_default: the cc:51 ctor has no arguments, so the
/// Default impl IS the ctor (ground `SoidModule() : Module(...)`).
impl Default for SoidModule {
    fn default() -> SoidModule {
        SoidModule::new()
    }
}

impl ModuleVirt for SoidModule {
    /// cc:54-:55 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
    // cc:52 `bool set(const char*, Value&, SnortConfig*) override;` does
    // NOT ride the ModuleVirt trait face: the ground set() MUTATES the
    // cc:58 `soid` member, and the landed ModuleVirt::set is a &self
    // face that CANNOT carry a mutable write (sfdaq_module.rs :204 law).
    // The write seat rides the INHERENT set(&mut self) above (the
    // cd_mpls.rs :266 precedent) — the trait default is never reached by
    // the soid write path.
}

/// cc:72-:75 `static Module* mod_ctor() { return new SoidModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> SoidModule {
    SoidModule::new()
}

/// cc:77-:80 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: SoidModule) {}

/// cc:82-:87 `static IpsOption* soid_ctor(Module* p, IpsInfo& info)` —
/// the IpsInfo-CONSUMING ctor (the 19r-19w twins). The ground body casts
/// p to SoidModule*, calls IpsOption::set_soid(info, m->soid.c_str())
/// (framework/ips_option.cc :169-:170), THEN returns nullptr (the option
/// instance is absent — soid is a META rule-body writer, not a packet
/// option). The landed face rides the real set_soid static over the
/// IpsInfo carrier; the twin pins the write through a constructed
/// OtnHandle. The ground c_str() face rides the landed &str face (the
/// Option<String> seat copies via to_string).
pub fn soid_ctor(p: &SoidModule, info: &IpsInfo) -> Option<IpsOption> {
    IpsOption::set_soid(info, &p.soid); // cc:85 `set_soid(info, m->soid.c_str());`
    None // cc:86 `return nullptr;` — the option-instance face
}

// ============================================================================
// cc:89-:112 `static const IpsApi soid_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:96 the only feature bit the
/// soid record sets (0x1 per the 18c codec posture; the 19q-19w per-file
/// declaration precedent, ips_rem.rs :140 / ips_gid.rs :169 / ips_rev.rs
/// :180 / ips_sid.rs :173 / ips_target.rs / ips_msg.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:89-:112 the soid_api record — the EIGHTH IpsApiRecord instance. The
/// record slots match the 19r-19w records EXACTLY (max_per_rule 1, cc:104
/// `1, PROTO_BIT__NONE,` — one soid per rule; ctor=true with a REAL
/// write body, soid_ctor). opt_type rides RuleOptType::OptTypeMeta (the
/// ground OPT_TYPE_META=*** arm).
pub static SOID_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,              // cc:92 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,       // cc:93 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,       // cc:94 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                        // cc:95 `0,`
    features: PLUGIN_SO_RELOAD,        // cc:96 `PLUGIN_SO_RELOAD,`
    options: 0,                        // cc:97 `API_OPTIONS,` = 0 (codec.rs :433)
    name: SOID_S_NAME,                 // cc:98 `s_name,`
    help: SOID_S_HELP,                 // cc:99 `s_help,`
    mod_ctor: true,                    // cc:100 `mod_ctor,`
    mod_dtor: true,                    // cc:101 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:103 `OPT_TYPE_META,` = 2
    max_per_rule: 1,                   // cc:104 `1,` — one soid per rule
    protos: PROTO_BIT__NONE,           // cc:104 `PROTO_BIT__NONE,` = 0
    pinit: false,                      // cc:105-:108 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                        // cc:109 `soid_ctor,` (the real write face)
    dtor: false,                       // cc:110-:111 two nullptrs
    verify: false,
};

/// cc:114-:122 the export table — the BUILDING_SO arm (cc:114-:115
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm
/// (cc:116-:117 `const BaseApi* ips_soid[]`) BOTH fold to the same
/// ground-shape face: the 19p IpsApiTable deviation — the trailing nullptr
/// terminator rides the slice length (the 18c CodecTable posture, codec.rs
/// :470; the PluginManager walk is not in this row). The ground row is
/// `&soid_api.base` (the BaseApi head); the Rust face carries the whole
/// record (the seam flattened the head, 19p). Declared in the
/// codec-instance shape (cd_default.rs :96).
pub const IPS_SOID_API_TABLE: IpsApiTable = &[&SOID_API];