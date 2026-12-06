//! Port of snort3 src/ips_options/ips_gid.cc (122 L, md5
//! 6298885eb09913eb35091688318fd987) — the SECOND body of the ips_options
//! fleet campaign and the FIRST body that CONSUMES IpsInfo: gid_ctor
//! (cc:82-:87) casts the module and calls IpsOption::set_gid(info, gid),
//! which writes info.otn->sigInfo.gid (framework/ips_option.cc :140-:141).
//! Row 19q's rem ctor was the nullptr-return face (dereferences NOTHING);
//! THIS row is the first body whose ctor actually writes through the otn
//! seat, so row 19r lands the IpsInfo carrier (framework/ips_info.rs) and
//! the set_gid instantiator static (framework/ips_option.rs) alongside it.
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:114-:118) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:117-:122), the same posture as row 19q.
//!
//! DEVIATIONS (row 19r):
//! * the set() ladder (cc:60-:65) rides the ModuleVirt::set face with the
//!   ground assert(v.is("~")) as a debug_assert (the cd_geneve.rs :585
//!   C-assert posture) — the release face is an unconditional write;
//! * the s_params[] range seat ("1:8129", cc:38) is a GROUND 5-field row
//!   whose range/help slots the landed Parameter (16c) does not carry
//!   (name/ptype/deflt only) — the same deferred-row posture as 19q;
//! * the gid_ctor fn-pointer slot rides a REAL landed face now (set_gid
//!   is a real static over the IpsInfo carrier), so the ctor seat is the
//!   write itself, twin-pinned through a constructed OtnHandle;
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

/// cc:30 `#define s_name "gid"` — the module/option name identity.
pub const GID_S_NAME: &str = "gid";

/// cc:44-:45 `#define s_help "rule option specifying rule generator"`.
pub const GID_S_HELP: &str = "rule option specifying rule generator";

/// cc:36-:42 `static const Parameter s_params[]` — the positional-only
/// `~` INT parameter (range "1:8129", cc:38) over the PT_MAX sentinel.
/// The ground rows are 5-field (name/type/range/default/help); the landed
/// Parameter face (framework/parameter.rs, 16c) carries name/ptype/deflt
/// only — the range+help slots stay deferred (deviation row 19r). The
/// sentinel row matches module.rs NULL_PARAMS (name None, ptype PtMax,
/// deflt None).
pub static GID_S_PARAMS: [Parameter; 2] = [
    // cc:38-:39 `{ "~", Parameter::PT_INT, "1:8129", nullptr, "generator id" }`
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

/// cc:47-:58 `class GidModule : public Module` — the embedded-base face
/// (the post-19a posture): the ground `GidModule() : Module(s_name,
/// s_help, s_params)` rides Module::new_params, the set() ladder rides
/// the ModuleVirt::set face, and the cc:57 `uint32_t gid = 0;` member is
/// the module's write seat the ctor reads. (No derive(Debug): the ground
/// Module base does not carry a Debug face; the gid seat is twin-pinned.)
pub struct GidModule {
    base: Module,
    /// cc:57 `uint32_t gid = 0;` — the set() write seat / ctor read seat.
    pub gid: u32,
}

impl GidModule {
    /// cc:50 `GidModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground ctor over the three statics; cc:57 `gid = 0` default.
    pub fn new() -> GidModule {
        GidModule {
            base: Module::new_params(GID_S_NAME, GID_S_HELP, Some(&GID_S_PARAMS), false),
            gid: 0,
        }
    }

    /// the 19a embedded-base read face (module.rs get_name / get_help /
    /// get_parameters) — the twin pins the params ctor through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:60-:65 `bool GidModule::set(const char*, Value& v, SnortConfig*)
    /// { assert(v.is("~")); gid = v.get_uint32(); return true; }` — the
    /// param-bind write face. The ground const char* arg is UNREAD (the
    /// is()~ binding face); the SnortConfig* param UNNAMED (never-read
    /// posture). The assert rides debug_assert (the cd_geneve.rs :585
    /// C-assert posture).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(v.is("~"), "ips_gid.cc:62 C assert(v.is(\"~\"))");
        self.gid = v.get_uint32(); // cc:63
        true // cc:64
    }
}

/// clippy new_without_default: the cc:50 ctor has no arguments, so the
/// Default impl IS the ctor (ground `GidModule() : Module(...)`).
impl Default for GidModule {
    fn default() -> GidModule {
        GidModule::new()
    }
}

impl ModuleVirt for GidModule {
    /// cc:53-:54 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
    // cc:51 `bool set(const char*, Value&, SnortConfig*) override;` does
    // NOT ride the ModuleVirt trait face: the ground set() MUTATES the
    // cc:57 `gid` member, and the landed ModuleVirt::set is a &self face
    // that CANNOT carry a mutable write (sfdaq_module.rs :204 law). The
    // write seat rides the INHERENT set(&mut self) above (the cd_mpls.rs
    // :266 precedent) — the trait default is never reached by the gid
    // write path.
}

/// cc:71-:74 `static Module* mod_ctor() { return new GidModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> GidModule {
    GidModule::new()
}

/// cc:76-:79 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: GidModule) {}

/// cc:82-:87 `static IpsOption* gid_ctor(Module* p, IpsInfo& info)` —
/// THE FIRST IpsInfo-CONSUMING ctor of the campaign. The ground body
/// casts p to GidModule* and calls IpsOption::set_gid(info, m->gid)
/// (framework/ips_option.cc :140-:141), THEN returns nullptr (the option
/// instance is absent — gid is a META rule-body writer, not a packet
/// option). The landed face rides the real set_gid static over the
/// IpsInfo carrier; the twin pins the write through a constructed
/// OtnHandle.
pub fn gid_ctor(p: &GidModule, info: &IpsInfo) -> Option<IpsOption> {
    IpsOption::set_gid(info, p.gid); // cc:85
    None // cc:86 `return nullptr;` — the option-instance face
}

// ============================================================================
// cc:89-:112 `static const IpsApi gid_api` — the record over the 19p seam
// (framework/ips_option.rs :117-:187). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin
// 136 (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION=***
// (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:96 the only feature bit the
/// gid record sets (0x1 per the 18c codec posture; the 19q per-file
/// declaration precedent, ips_rem.rs :140).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:89-:112 the gid_api record — the SECOND IpsApiRecord instance. The
/// ONLY record-slot differences from rem (19q): max_per_rule 1 (cc:104
/// `1, PROTO_BIT__NONE,` — one gid per rule; rem's is 0) and ctor=true
/// with a REAL write body (gid_ctor). opt_type rides
/// RuleOptType::OptTypeMeta (the ground OPT_TYPE_META=*** arm).
pub static GID_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,              // cc:92 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,       // cc:93 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,       // cc:94 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                        // cc:95 `0,`
    features: PLUGIN_SO_RELOAD,        // cc:96 `PLUGIN_SO_RELOAD,`
    options: 0,                        // cc:97 `API_OPTIONS,` = 0 (codec.rs :433)
    name: GID_S_NAME,                  // cc:98 `s_name,`
    help: GID_S_HELP,                  // cc:99 `s_help,`
    mod_ctor: true,                    // cc:100 `mod_ctor,`
    mod_dtor: true,                    // cc:101 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:103 `OPT_TYPE_META,` = 2
    max_per_rule: 1,                   // cc:104 `1,` — one gid per rule
    protos: PROTO_BIT__NONE,           // cc:104 `PROTO_BIT__NONE,` = 0
    pinit: false,                      // cc:105-:108 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                        // cc:109 `gid_ctor,` (the real write face)
    dtor: false,                       // cc:110-:111 two nullptrs
    verify: false,
};

/// cc:114-:122 the export table — the BUILDING_SO arm (cc:114-:115
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm
/// (cc:116-:118 `const BaseApi* ips_gid[]`) BOTH fold to the same
/// ground-shape face: the 19p IpsApiTable deviation — the trailing
/// nullptr terminator rides the slice length (the 18c CodecTable posture,
/// codec.rs :470; the PluginManager walk is not in this row). The
/// ground row is `&gid_api.base` (the BaseApi head); the Rust face
/// carries the whole record (the seam flattened the head, 19p). Declared
/// in the codec-instance shape (cd_default.rs :96).
pub const IPS_GID_API_TABLE: IpsApiTable = &[&GID_API];