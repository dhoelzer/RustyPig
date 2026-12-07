//! Port of snort3 src/ips_options/ips_classtype.cc (125 L, md5
//! 80a6ee63b3f1cdb57fb62adda78cf610) — the NINTH body of the ips_options
//! fleet campaign (rows 19q-19x landed the first eight: rem, gid, rev,
//! sid, target, msg, priority, soid). classtype_ctor (cc:84-:89) casts
//! the module and calls IpsOption::set_classtype(info, m->classtype.c_str())
//! (framework/ips_option.cc :80-:97), the campaign's FIRST REGISTRY-READING
//! and FIRST MULTI-WRITE instantiator static: it reads the classification
//! registry (get_classification(info.sc, type), :82), auto-adds the record
//! on a MISS gated by info.sc->dump_rule_info() (:84-:88 — add_classification
//! info.sc, type, type, 1), then writes THREE SigInfo seats off the resolved
//! record: class_type (:90), class_id (:94) and priority (:95). This is the
//! first body whose write face depends on the SnortConfig registry rather
//! than a plain scalar/str param.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:116-:120) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:119-:124), the same posture as rows 19q-19x.
//!
//! DEVIATIONS (row 19y):
//! * the set() ladder (cc:63-:68) rides the inherent set(&mut self) face
//!   (the 19r posture — the ModuleVirt::set trait &self CANNOT carry a
//!   mutable write, sfdaq_module.rs :204 law; cd_mpls.rs :266 precedent)
//!   with the ground assert(v.is("~")) as a debug_assert (the
//!   cd_geneve.rs :585 C-assert posture) — the release face is an
//!   unconditional write;
//! * the cc:66 read `classtype = v.get_string();` rides as
//!   `String::from_utf8_lossy(v.get_string()).into_owned()` — the landed
//!   get_string() face (value.rs :265) returns &[u8], and the ground
//!   std::string assignment is a lossy UTF-8 copy (the 19v posture; the
//!   cc:60 classtype member is a std::string);
//! * the s_params[] row (cc:41-:42, "classification for this rule") is a
//!   GROUND 5-field row whose range/help slots the landed Parameter (16c)
//!   does not carry (name/ptype/deflt only) — the same deferred-row posture
//!   as 19q-19x; the PT_STRING type DOES ride the landed Type enum
//!   (parameter.rs :18);
//! * the cc:29 `main/snort_config.h` include rides the landed
//!   snort_configp.rs face (the registry statics live there);
//! * the cc:87 `m->classtype.c_str()` face rides the landed &str face (the
//!   set_classtype static reads the registry and writes the SigInfo seats);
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

/// cc:33 `#define s_name "classtype"` — the module/option name identity.
pub const CLASSTYPE_S_NAME: &str = "classtype";

/// cc:47-:48 `#define s_help "general rule option for rule
/// classification"`.
pub const CLASSTYPE_S_HELP: &str = "general rule option for rule classification";

/// cc:39-:45 `static const Parameter s_params[]` — the positional-only
/// `~` STRING parameter (cc:41) over the PT_MAX sentinel. The ground rows
/// are 5-field (name/type/range/default/help); the landed Parameter face
/// (framework/parameter.rs, 16c) carries name/ptype/deflt only — the
/// range+help slots stay deferred (deviation row 19y). The PT_STRING type
/// rides the landed Type enum (parameter.rs :18). The sentinel row matches
/// module.rs NULL_PARAMS (name None, ptype PtMax, deflt None).
pub static CLASSTYPE_S_PARAMS: [Parameter; 2] = [
    // cc:41-:42 `{ "~", Parameter::PT_STRING, nullptr, nullptr, "classification for this rule" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtString,
        deflt: None, // cc:41 `nullptr` (default) — help deferred
    },
    // cc:44 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:50-:61 `class ClassTypeModule : public Module` — the embedded-base
/// face (the post-19a posture): the ground `ClassTypeModule() :
/// Module(s_name, s_help, s_params)` rides Module::new_params, the set()
/// ladder rides the inherent set(&mut self), and the cc:60
/// `std::string classtype;` member is the module's write seat the ctor
/// reads. (No derive(Debug): the ground Module base does not carry a Debug
/// face; the classtype seat is twin-pinned.)
pub struct ClassTypeModule {
    base: Module,
    /// cc:60 `std::string classtype;` — the set() write seat / ctor read
    /// seat (the classification name String the set_classtype static
    /// resolves against the registry).
    pub classtype: String,
}

impl ClassTypeModule {
    /// cc:53 `ClassTypeModule() : Module(s_name, s_help, s_params) { }` —
    /// the ground ctor over the three statics; cc:60 `classtype`
    /// default-constructs to the empty string.
    pub fn new() -> ClassTypeModule {
        ClassTypeModule {
            base: Module::new_params(CLASSTYPE_S_NAME, CLASSTYPE_S_HELP, Some(&CLASSTYPE_S_PARAMS), false),
            classtype: String::new(),
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:63-:68 `bool ClassTypeModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~")); classtype = v.get_string();
    /// return true; }` — the param-bind write face. The ground const char*
    /// arg is UNREAD (the is()~ binding face); the SnortConfig* param
    /// UNNAMED (never-read posture). The assert rides debug_assert (the
    /// cd_geneve.rs :585 C-assert posture). The cc:66 read rides
    /// String::from_utf8_lossy over the landed get_string() &[u8] face
    /// (value.rs :265) — the ground std::string assignment is a lossy
    /// UTF-8 copy.
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~"), "ips_classtype.cc:65 C assert(v.is(\"~\"))");
        self.classtype = String::from_utf8_lossy(v.get_string()).into_owned(); // cc:66
        true // cc:67
    }
}

/// clippy new_without_default: the cc:53 ctor has no arguments, so the
/// Default impl IS the ctor (ground `ClassTypeModule() : Module(...)`).
impl Default for ClassTypeModule {
    fn default() -> ClassTypeModule {
        ClassTypeModule::new()
    }
}

impl ModuleVirt for ClassTypeModule {
    /// cc:56-:57 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
    // cc:54 `bool set(const char*, Value&, SnortConfig*) override;` does
    // NOT ride the ModuleVirt trait face: the ground set() MUTATES the
    // cc:60 `classtype` member, and the landed ModuleVirt::set is a &self
    // face that CANNOT carry a mutable write (sfdaq_module.rs :204 law).
    // The write seat rides the INHERENT set(&mut self) above (the
    // cd_mpls.rs :266 precedent) — the trait default is never reached by
    // the classtype write path.
}

/// cc:74-:77 `static Module* mod_ctor() { return new ClassTypeModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> ClassTypeModule {
    ClassTypeModule::new()
}

/// cc:79-:82 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: ClassTypeModule) {}

/// cc:84-:89 `static IpsOption* classtype_ctor(Module* p, IpsInfo& info)` —
/// the IpsInfo-CONSUMING ctor (the 19r-19x twins). The ground body casts
/// p to ClassTypeModule*, calls IpsOption::set_classtype(info,
/// m->classtype.c_str()) (framework/ips_option.cc :80-:97 — the
/// registry-reading, multi-write static), THEN returns nullptr (the option
/// instance is absent — classtype is a META rule-body writer, not a packet
/// option). The landed face rides the real set_classtype static over the
/// IpsInfo carrier; the twin pins the registry read + the three SigInfo
/// writes through a constructed IpsInfo with an owned SnortConfig. The
/// ground c_str() face rides the landed &str face.
pub fn classtype_ctor(p: &ClassTypeModule, info: &mut IpsInfo) -> Option<IpsOption> {
    IpsOption::set_classtype(info, &p.classtype); // cc:87 `set_classtype(info, m->classtype.c_str());`
    None // cc:88 `return nullptr;` — the option-instance face
}

// ============================================================================
// cc:91-:114 `static const IpsApi classtype_api` — the record over the 19p
// seam (framework/ips_option.rs). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin 136
// (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:98 the only feature bit the
/// classtype record sets (0x1 per the 18c codec posture; the 19q-19x
/// per-file declaration precedent, ips_rem.rs :140 / ips_gid.rs :169 /
/// ips_rev.rs :180 / ips_sid.rs :173 / ips_target.rs / ips_msg.rs /
/// ips_priority.rs / ips_soid.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:91-:114 the classtype_api record — the NINTH IpsApiRecord instance.
/// The record slots match the 19r-19x records EXACTLY (max_per_rule 1, cc:106
/// `1, PROTO_BIT__NONE,` — one classtype per rule; ctor=true with a REAL
/// registry-reading write body, classtype_ctor). opt_type rides
/// RuleOptType::OptTypeMeta (the ground OPT_TYPE_META=*** arm).
pub static CLASSTYPE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,              // cc:94 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,       // cc:95 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,       // cc:96 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                        // cc:97 `0,`
    features: PLUGIN_SO_RELOAD,        // cc:98 `PLUGIN_SO_RELOAD,`
    options: 0,                        // cc:99 `API_OPTIONS,` = 0 (codec.rs :433)
    name: CLASSTYPE_S_NAME,            // cc:100 `s_name,`
    help: CLASSTYPE_S_HELP,            // cc:101 `s_help,`
    mod_ctor: true,                    // cc:102 `mod_ctor,`
    mod_dtor: true,                    // cc:103 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:105 `OPT_TYPE_META,` = 2
    max_per_rule: 1,                   // cc:106 `1,` — one classtype per rule
    protos: PROTO_BIT__NONE,           // cc:106 `PROTO_BIT__NONE,` = 0
    pinit: false,                      // cc:107-:110 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                        // cc:111 `classtype_ctor,` (the real registry write face)
    dtor: false,                       // cc:112-:113 two nullptrs
    verify: false,
};

/// cc:116-:124 the export table — the BUILDING_SO arm (cc:116-:117
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm
/// (cc:118-:119 `const BaseApi* ips_classtype[]`) BOTH fold to the same
/// ground-shape face: the 19p IpsApiTable deviation — the trailing nullptr
/// terminator rides the slice length (the 18c CodecTable posture, codec.rs
/// :470; the PluginManager walk is not in this row). The ground row is
/// `&classtype_api.base` (the BaseApi head); the Rust face carries the whole
/// record (the seam flattened the head, 19p). Declared in the
/// codec-instance shape (cd_default.rs :96).
pub const IPS_CLASSTYPE_API_TABLE: IpsApiTable = &[&CLASSTYPE_API];