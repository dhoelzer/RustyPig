//! Port of snort3 src/ips_options/ips_sid.cc (122 L, md5
//! ca7628199c77987a80ab1b4a1ebe6f56) — the FOURTH body of the ips_options
//! fleet campaign and the third of the four-way 122-L tie (gid/rev/sid/
//! target). sid_ctor (cc:82-:87) casts the module and calls
//! IpsOption::set_sid(info, sid), which writes info.otn->sigInfo.sid
//! (framework/ips_option.cc :143-:144). Row 19s landed the set_rev twin;
//! THIS row clones the same posture for sid — the set_sid static joins
//! the set_gid/set_rev twins in framework/ips_option.rs, and the sid_ctor
//! write is twin-pinned through a constructed OtnHandle exactly as 19r/19s
//! pinned the gid/rev writes.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:114-:118) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:117-:122), the same posture as rows 19q/19r/19s.
//!
//! DEVIATIONS (row 19t):
//! * the set() ladder (cc:60-:65) rides the inherent set(&mut self) face
//!   (the 19r posture — the ModuleVirt::set trait &self CANNOT carry a
//!   mutable write, sfdaq_module.rs :204 law; cd_mpls.rs :266 precedent)
//!   with the ground assert(v.is("~")) as a debug_assert (the
//!   cd_geneve.rs :585 C-assert posture) — the release face is an
//!   unconditional write;
//! * the s_params[] range seat ("1:max32", cc:38) is a GROUND 5-field row
//!   whose range/help slots the landed Parameter (16c) does not carry
//!   (name/ptype/deflt only) — the same deferred-row posture as
//!   19q/19r/19s;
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

/// cc:30 `#define s_name "sid"` — the module/option name identity.
pub const SID_S_NAME: &str = "sid";

/// cc:44-:45 `#define s_help "rule option to indicate signature number"`.
pub const SID_S_HELP: &str = "rule option to indicate signature number";

/// cc:36-:42 `static const Parameter s_params[]` — the positional-only
/// `~` INT parameter (range "1:max32", cc:38) over the PT_MAX sentinel.
/// The ground rows are 5-field (name/type/range/default/help); the landed
/// Parameter face (framework/parameter.rs, 16c) carries name/ptype/deflt
/// only — the range+help slots stay deferred (deviation row 19t). The
/// sentinel row matches module.rs NULL_PARAMS (name None, ptype PtMax,
/// deflt None).
pub static SID_S_PARAMS: [Parameter; 2] = [
    // cc:38-:39 `{ "~", Parameter::PT_INT, "1:max32", nullptr, "signature id" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtInt,
        deflt: None, // cc:38 `nullptr` (default) — help deferred
    },
    // cc:41 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:47-:58 `class SidModule : public Module` — the embedded-base face
/// (the post-19a posture): the ground `SidModule() : Module(s_name,
/// s_help, s_params)` rides Module::new_params, the set() ladder rides
/// the inherent set(&mut self), and the cc:57 `uint32_t sid = 0;` member
/// is the module's write seat the ctor reads. (No derive(Debug): the
/// ground Module base does not carry a Debug face; the sid seat is
/// twin-pinned.)
pub struct SidModule {
    base: Module,
    /// cc:57 `uint32_t sid = 0;` — the set() write seat / ctor read seat.
    pub sid: u32,
}

impl SidModule {
    /// cc:50 `SidModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:57 `sid = 0` default.
    pub fn new() -> SidModule {
        SidModule {
            base: Module::new_params(SID_S_NAME, SID_S_HELP, Some(&SID_S_PARAMS), false),
            sid: 0,
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:60-:65 `bool SidModule::set(const char*, Value& v, SnortConfig*)
    /// { assert(v.is("~")); sid = v.get_uint32(); return true; }` — the
    /// param-bind write face. The ground const char* arg is UNREAD (the
    /// is()~ binding face); the SnortConfig* param UNNAMED (never-read
    /// posture). The assert rides debug_assert (the cd_geneve.rs :585
    /// C-assert posture).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~"), "ips_sid.cc:62 C assert(v.is(\"~\"))");
        self.sid = v.get_uint32(); // cc:63
        true // cc:64
    }
}

/// clippy new_without_default: the cc:50 ctor has no arguments, so the
/// Default impl IS the ctor (ground `SidModule() : Module(...)`).
impl Default for SidModule {
    fn default() -> SidModule {
        SidModule::new()
    }
}

impl ModuleVirt for SidModule {
    /// cc:53-:54 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
    // cc:51 `bool set(const char*, Value&, SnortConfig*) override;` does
    // NOT ride the ModuleVirt trait face: the ground set() MUTATES the
    // cc:57 `sid` member, and the landed ModuleVirt::set is a &self face
    // that CANNOT carry a mutable write (sfdaq_module.rs :204 law). The
    // write seat rides the INHERENT set(&mut self) above (the cd_mpls.rs
    // :266 precedent) — the trait default is never reached by the sid
    // write path.
}

/// cc:71-:74 `static Module* mod_ctor() { return new SidModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> SidModule {
    SidModule::new()
}

/// cc:76-:79 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: SidModule) {}

/// cc:82-:87 `static IpsOption* sid_ctor(Module* p, IpsInfo& info)` —
/// the IpsInfo-CONSUMING ctor (the 19r gid_ctor / 19s rev_ctor twin).
/// The ground body casts p to SidModule* and calls
/// IpsOption::set_sid(info, m->sid) (framework/ips_option.cc :143-:144),
/// THEN returns nullptr (the option instance is absent — sid is a META
/// rule-body writer, not a packet option). The landed face rides the real
/// set_sid static over the IpsInfo carrier; the twin pins the write
/// through a constructed OtnHandle.
pub fn sid_ctor(p: &SidModule, info: &IpsInfo) -> Option<IpsOption> {
    IpsOption::set_sid(info, p.sid); // cc:85
    None // cc:86 `return nullptr;` — the option-instance face
}

// ============================================================================
// cc:89-:112 `static const IpsApi sid_api` — the record over the 19p seam
// (framework/ips_option.rs :117-:187). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin
// 136 (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:96 the only feature bit the
/// sid record sets (0x1 per the 18c codec posture; the 19q/19r/19s
/// per-file declaration precedent, ips_rem.rs :140 / ips_gid.rs :169 /
/// ips_rev.rs :180).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:89-:112 the sid_api record — the FOURTH IpsApiRecord instance. The
/// record slots match the 19r/19s records EXACTLY (max_per_rule 1, cc:104
/// `1, PROTO_BIT__NONE,` — one sid per rule; ctor=true with a REAL write
/// body, sid_ctor). opt_type rides RuleOptType::OptTypeMeta (the ground
/// OPT_TYPE_META=*** arm).
pub static SID_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,              // cc:92 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,       // cc:93 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,       // cc:94 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                        // cc:95 `0,`
    features: PLUGIN_SO_RELOAD,        // cc:96 `PLUGIN_SO_RELOAD,`
    options: 0,                        // cc:97 `API_OPTIONS,` = 0 (codec.rs :433)
    name: SID_S_NAME,                  // cc:98 `s_name,`
    help: SID_S_HELP,                  // cc:99 `s_help,`
    mod_ctor: true,                    // cc:100 `mod_ctor,`
    mod_dtor: true,                    // cc:101 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:103 `OPT_TYPE_META,` = 2
    max_per_rule: 1,                   // cc:104 `1,` — one sid per rule
    protos: PROTO_BIT__NONE,           // cc:104 `PROTO_BIT__NONE,` = 0
    pinit: false,                      // cc:105-:108 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                        // cc:109 `sid_ctor,` (the real write face)
    dtor: false,                       // cc:110-:111 two nullptrs
    verify: false,
};

/// cc:114-:122 the export table — the BUILDING_SO arm (cc:114-:115
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm
/// (cc:116-:118 `const BaseApi* ips_sid[]`) BOTH fold to the same
/// ground-shape face: the 19p IpsApiTable deviation — the trailing
/// nullptr terminator rides the slice length (the 18c CodecTable posture,
/// codec.rs :470; the PluginManager walk is not in this row). The
/// ground row is `&sid_api.base` (the BaseApi head); the Rust face
/// carries the whole record (the seam flattened the head, 19p). Declared
/// in the codec-instance shape (cd_default.rs :96).
pub const IPS_SID_API_TABLE: IpsApiTable = &[&SID_API];