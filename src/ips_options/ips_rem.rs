//! Port of snort3 src/ips_options/ips_rem.cc (109 L, md5
//! 2ee058245d2bb6815e61cc40aa331d62) — THE FIRST BODY of the ips_options
//! fleet campaign (61 ground .cc files; row 19p opened the campaign with
//! the IpsApi record seam, this row lands its first record instance).
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and
//! #ifdef BUILDING_SO (cc:100-:104) — both carry as DEVIATIONS (the Rust
//! tree has no config.h and no SO build face; the export table rides the
//! #else arm shape, cc:102-:108).
//!
//! The ground record (cc:75-:98) is the EXACT face the row-19p twin pinned:
//! PT_IPS_OPTION=*** sizeof probe pin 136, IPSAPI_VERSION=*** 0,
//! PLUGIN_SO_RELOAD=0x1, API_OPTIONS=*** s_name "rem", s_help,
//! mod_ctor/mod_dtor present, OPT_TYPE_META=*** 0,
//! PROTO_BIT__NONE=0, ctor present (rem_ctor), everything else absent.
//!
//! DEVIATIONS (row 19q):
//! * the rem_ctor fn-pointer slot rides a PRESENCE bool per the 19p seam
//!   posture (the ground body `return nullptr;` at cc:70-:73 dereferences
//!   NOTHING — the never-call-into-a-never-land rule: no IpsInfo carrier is
//!   landed, so the ctor face is the nullptr-return itself, twin-pinned);
//! * the s_params[] rows (cc:36-:42) are 5-field ground rows (name/type/
//!   range/default/help); the landed framework Parameter (16c) carries
//!   name/ptype/deflt ONLY (range+help deferred) — the sentinel row rides
//!   PT_MAX exactly (the NULL_PARAMS posture, module.rs);
//! * Usage::DETECT rides the 18d landed const (codec_module.rs
//!   C_USAGE_DETECT=3), NEVER re-authored (the module.h:216 cite lives
//!   THERE, one-home law).

use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::ips_option::{
    IpsApiTable, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, PT_IPS_OPTION, RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};

/// cc:30 `#define s_name "rem"` — the module/option name identity.
pub const REM_S_NAME: &str = "rem";

/// cc:44-:45 `#define s_help "rule option to convey an arbitrary comment
/// in the rule body"`.
pub const REM_S_HELP: &str = "rule option to convey an arbitrary comment in the rule body";

/// cc:36-:42 `static const Parameter s_params[]` — the positional-only
/// `~` string parameter over the PT_MAX sentinel. The ground rows are
/// 5-field (name/type/range/default/help); the landed Parameter face
/// (framework/parameter.rs :36-:42, 16c) carries name/ptype/deflt only —
/// the range+help slots stay deferred (deviation row 19q). The sentinel
/// row matches module.rs NULL_PARAMS (name None, ptype PtMax, deflt None).
pub static REM_S_PARAMS: [Parameter; 2] = [
    // cc:38-:39 `{ "~", Parameter::PT_STRING, nullptr, nullptr, "comment" }`
    Parameter {
        name: Some("~"),
        ptype: PtType::PtString,
        deflt: None, // cc:39 `nullptr, nullptr` (default, help) — help deferred
    },
    // cc:41 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:47-:54 `class RemModule : public Module` — the params ctor
/// `Module(s_name, s_help, s_params)` (cc:49) rides the landed 19a
/// Module::new_params face (module.rs :318-:326, is_list=false); the
/// `get_usage() -> DETECT` override (cc:51-:52) rides the ModuleVirt
/// default arm (module.rs :261-:263) with the 18d const — h:216
/// `enum Usage { GLOBAL, CONTEXT, INSPECT, DETECT }`, DETECT=3 pinned at
/// codec_module.rs :278 (one-home law; NEVER re-authored here).
pub struct RemModule {
    base: Module,
}

impl RemModule {
    /// cc:49 `RemModule() : Module(s_name, s_help, s_params) { }`
    pub fn new() -> RemModule {
        RemModule {
            base: Module::new_params(REM_S_NAME, REM_S_HELP, Some(&REM_S_PARAMS), false),
        }
    }

    /// the 19a embedded-base read face (module.rs :352 get_name / :383
    /// get_help / :388 get_parameters) — the twin pins the params ctor
    /// through this seat.
    pub fn base(&self) -> &Module {
        &self.base
    }
}

/// clippy new_without_default: the cc:49 ctor has no arguments, so the
/// Default impl IS the ctor (ground `RemModule() : Module(...)`).
impl Default for RemModule {
    fn default() -> RemModule {
        RemModule::new()
    }
}

impl ModuleVirt for RemModule {
    /// cc:51-:52 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
}

/// cc:60-:63 `static Module* mod_ctor() { return new RemModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> RemModule {
    RemModule::new()
}

/// cc:65-:68 `static void mod_dtor(Module* m) { delete m; }` — the
/// delete face; rides the record's mod_dtor=true presence slot.
pub fn mod_dtor(_m: RemModule) {}

/// cc:70-:73 `static IpsOption* rem_ctor(Module*, IpsInfo&) { return
/// nullptr; }` — THE nullptr-return face: the ground body dereferences
/// NOTHING (no otn, no sc read), so the option instance is absent and
/// the IpsInfo carrier (framework/ips_info.h :33-:44, unported) stays
/// deferred with the first body that actually consumes it. The record
/// slot rides ctor=true (the fn EXISTS); the twin pins the nullptr face.
pub fn rem_ctor_present() -> bool {
    true // cc:70-:73 `return nullptr;` — presence face only
}

// ============================================================================
// cc:75-:98 `static const IpsApi rem_api` — the record over the 19p seam
// (framework/ips_option.rs :117-:187). Base-head slots ride the landed
// constants: PT_IPS_OPTION=*** (ips_option.rs), the sizeof probe pin
// 136 (IPSAPI_SIZEOF_IPS_API, NEVER Rust size_of), IPSAPI_VERSION
// =*** (29<<16)|4, version 0, features PLUGIN_SO_RELOAD=0x1, options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:80 the only feature bit the
/// rem record sets (0x1 per the 18c codec posture).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:75-:98 the rem_api record — the FIRST IpsApiRecord instance of the
/// ips_options campaign. opt_type rides RuleOptType::OptTypeMeta (the
/// ground OPT_TYPE_META=*** arm); max_per_rule 0 (cc:88 `0,` — no limit);
/// protos PROTO_BIT__NONE (cc:88, landed rtn_checks.rs :24, REUSE-cited —
/// the codec.rs :478-:484 proto-bit cite posture); ctor=true
/// (rem_ctor present), everything else absent.
pub static REM_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,              // cc:77 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,       // cc:78 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,       // cc:79 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                        // cc:80 `0,`
    features: PLUGIN_SO_RELOAD,        // cc:80 `PLUGIN_SO_RELOAD,`
    options: 0,                        // cc:81 `API_OPTIONS,` = 0 (codec.rs :433)
    name: REM_S_NAME,                  // cc:82 `s_name,`
    help: REM_S_HELP,                  // cc:83 `s_help,`
    mod_ctor: true,                    // cc:84 `mod_ctor,`
    mod_dtor: true,                    // cc:85 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:86 `OPT_TYPE_META,` = 2
    max_per_rule: 0,                   // cc:87 `0,`
    protos: PROTO_BIT__NONE,           // cc:87 `PROTO_BIT__NONE,` = 0
    pinit: false,                      // cc:88-:91 four nullptrs
    pterm: false,
    tinit: false,
    tterm: false,
    ctor: true,                       // cc:93 `rem_ctor,` (the nullptr-return face rides rem_ctor_present)
    dtor: false,                       // cc:94-:95 two nullptrs
    verify: false,
};

/// cc:100-:108 the export table — the BUILDING_SO arm (cc:100-:101
/// `SO_PUBLIC const BaseApi* snort_plugins[]`) and the #else arm
/// (cc:102-:104 `const BaseApi* ips_rem[]`) BOTH fold to the same
/// ground-shape face: the 19p IpsApiTable deviation — the trailing
/// nullptr terminator rides the slice length (the 18c CodecTable posture,
/// codec.rs :470; the PluginManager walk is not in this row). The
/// ground row is `&rem_api.base` (the BaseApi head); the Rust face carries
/// the whole record (the seam flattened the head, 19p). Declared in the
/// codec-instance shape (cd_default.rs :96 `pub const CD_DEFAULT:
/// CodecTable = &[&CD_DEFAULT_API];`).
pub const IPS_REM_API_TABLE: IpsApiTable = &[&REM_API];