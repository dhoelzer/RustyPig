//! Port of snort3 src/ips_options/ips_reference.cc (141 L, md5
//! a7241126c81e69d9cf8e13dffd9a106b) — the FOURTEENTH body of the
//! ips_options fleet campaign (rows 19q-20d landed the first THIRTEEN: rem,
//! gid, rev, sid, target, msg, priority, soid, classtype, js_data, enable,
//! pkt_data, metadata, detection_filter). The reference body rides the 20a
//! enable / 19y classtype META-record shape (opt_type OPT_TYPE_META cc:121,
//! ctor present, dtor nullptr cc:128-:129) and the 19v msg PT_STRING param
//! shape, and diverges from ALL THIRTEEN in FOUR seats:
//!
//! * the FIRST set() of the fleet that returns FALSE on a malformed operand
//!   (cc:77-:78 `if ( !sep or !strlen(sep + 1) ) return false;` — every
//!   prior body's set() was unconditional-true; `git grep 'return false' --
//!   src/ips_options/` measured EMPTY pre-landing);
//! * the FIRST two-member std::string clear in begin() (cc:65-:66
//!   `scheme.clear(); id.clear();` — the 20a enable begin cleared ONE enum
//!   member and the 20c metadata begin cleared ONE bool member; this is the
//!   first TWO-member clear);
//! * the FIRST Vec push into the SigInfo.refs seat (ground signature.cc :94
//!   `otn->sigInfo.refs.push_back(node);` — `git grep 'refs.push' -- src/`
//!   measured EMPTY pre-landing; the refs seat is the landed `Vec<()>`
//!   carrier, treenodes.rs :55);
//! * the FIRST config-side reference-registry write (ground signature.cc :60
//!   `sc->references[sys->name] = sys;` + :88-:91 lookup/add-on-miss — the
//!   landed `references: BTreeMap<String, ReferenceSystemFace>` seat,
//!   snort_configp.rs :487, had NO writer pre-landing).
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) — a DEVIATION
//! (the Rust tree has no config.h; the 19q-20d posture). The BUILDING_SO
//! arm (cc:132-:140 `SO_PUBLIC const BaseApi* snort_plugins[]` / `#else const
//! BaseApi* ips_reference[]`) folds to the single export-table face per the
//! 20c ips_metadata.rs :284-:292 convention (the table is declared ONCE, the
//! alternation rides as prose).
//!
//! DEVIATIONS (row 20e):
//! * the cc:55-:56 `Usage get_usage() const override { return DETECT; }`
//!   rides the 18d landed const (codec_module.rs C_USAGE_DETECT=3), NEVER
//!   re-authored (the module.h:216 cite lives THERE, one-home law). The
//!   ground body carries NO get_profile override, so the base nullptr face
//!   rides: the landed ModuleVirt::get_profile default (module.rs :218
//!   FALSE==nullptr) is inherited UNCHANGED — NOT the 20d TRUE posture.
//! * the ground ReferenceSystem (signature.h :42-:44, members name+url) is
//!   landed as the ReferenceSystemFace unit struct (snort_configp.rs :750,
//!   `#[derive(Clone, Debug, Default)]`): the reference-system NAME rides
//!   the references-map KEY (signature.cc :60 `sc->references[sys->name]`),
//!   and the url member (signature.h :44, defaulted "" at the :91 call site)
//!   has NO landed owner — cite-only, NEVER invented.
//! * the ground ReferenceNode (signature.h :53-:56, members system+id) is
//!   landed as the SigInfo.refs `Vec<()>` seat (treenodes.rs :55, "Reference
//!   Node* (classification layer, deferred)"): the node's system/id members
//!   have NO landed owner, so the cc:94 push_back rides the unit `()` face —
//!   the FIRST push of the fleet into that seat.
//! * the cc:72 `assert(v.is("~ref"))` rides the module-side debug_assert
//!   house posture (ips_msg.rs :120 / ips_classtype.rs :127 precedent —
//!   framework/ips_option.rs carries ZERO asserts), and the signature.cc :83
//!   `assert(sc and otn and !system.empty() and !id.empty())` rides with its
//!   sc leg on the landed IpsInfo.sc Option carrier (a None sc early-outs,
//!   the 19y set_classtype never-null-at-this-call-site posture) and its two
//!   !empty legs on a debug_assert.
//! * the cc:100-:105 reference_ctor returns nullptr (cc:104) — the
//!   20a/20c/20d nullptr-ctor posture (NO option instance); the write rides
//!   the landed IpsOption::add_reference static (ips_option.rs), the FIRST
//!   add_* static of the fleet (ground ips_option.cc :162-:163 ->
//!   signature.cc :79-:94).
//!
//! The set()/begin() write seats ride the INHERENT (&mut self) faces (the
//! landed ModuleVirt::set/begin are &self trait defaults that CANNOT carry a
//! mutable write — module.rs :141/:142 law; the cd_mpls.rs :266 precedent),
//! so the twin calls them in UFCS form (the 19r method-resolution lesson).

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

/// cc:31 `#define s_name "reference"` — the module name.
pub const REFERENCE_S_NAME: &str = "reference";

/// cc:45-:46 `#define s_help "rule option to indicate relevant attack
/// identification system"` — the module help text.
pub const REFERENCE_S_HELP: &str = "rule option to indicate relevant attack identification system";

/// cc:37-:43 `static const Parameter s_params[]` — the TWO-entry param table
/// (the "~ref" PT_STRING operand + the PT_MAX sentinel). The ground's fifth
/// field (the "reference: <scheme>,<id>" help string, cc:40) is DEFERRED with
/// the option-validating layer (the landed Parameter struct carries name /
/// ptype / deflt only — the 20d params posture). The sentinel row matches
/// module.rs NULL_PARAMS (name None, ptype PtMax, deflt None).
pub static REFERENCE_S_PARAMS: [Parameter; 2] = [
    // cc:39-:41 `{ "~ref", Parameter::PT_STRING, nullptr, nullptr,
    //        "reference: <scheme>,<id>" }` — the POSITIONAL (~) PT_STRING
    //        operand (the 19v msg / 20a enable ~ posture).
    Parameter {
        name: Some("~ref"),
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

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:114 the only feature bit the
/// reference record sets (0x1). Declared LOCALLY per the 19q-20d house
/// posture (every body declares its own PLUGIN_SO_RELOAD; none imports the
/// codec.rs :428 home). 20d rode API_RESERVED (0); 20e RETURNS to 0x1.
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:48-:61 `class ReferenceModule : public Module` — the embedded-base
/// face (post-19a posture): the ground ctor is the THREE-arg face
/// (s_name, s_help, s_params) over Module::new_params (ips_target.rs :97
/// precedent); the set()/begin() write faces are INHERENT (&mut self); the
/// cc:59-:60 members `std::string scheme; std::string id;` are the module's
/// write seats (set() writes them cc:80-:81, begin() clears them cc:65-:66,
/// reference_ctor reads them cc:103). (No derive(Debug): the ground Module
/// base does not carry a Debug face — the no-Debug-derive law.)
pub struct ReferenceModule {
    base: Module,
    /// cc:59 `std::string scheme;` — the reference-scheme write seat (the
    /// ground raw std::string rides the owned String face).
    pub scheme: String,
    /// cc:60 `std::string id;` — the reference-id write seat.
    pub id: String,
}

impl ReferenceModule {
    /// cc:51 `ReferenceModule() : Module(s_name, s_help, s_params) { }` —
    /// the ground three-arg ctor; the cc:59-:60 members default-empty.
    pub fn new() -> ReferenceModule {
        ReferenceModule {
            base: Module::new_params(
                REFERENCE_S_NAME,
                REFERENCE_S_HELP,
                Some(&REFERENCE_S_PARAMS),
                false,
            ),
            scheme: String::new(), // cc:59 default-empty std::string
            id: String::new(),     // cc:60 default-empty std::string
        }
    }

    /// the embedded-base read face (the 19q-20d base() posture — the twin
    /// reads name/params through it).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:63-:68 `bool ReferenceModule::begin(const char*, int,
    /// SnortConfig*) { scheme.clear(); id.clear(); return true; }` — the
    /// FIRST TWO-member std::string clear of the fleet (the 20a enable begin
    /// cleared ONE enum member, the 20c metadata begin cleared ONE bool
    /// member). The ground ignores the fqn (the `_fqn` underscore seat) and
    /// the index (the `_idx` underscore seat) and the SnortConfig (the third
    /// arg is unnamed — NO config read here). This begin() MUTATES the cc:59-
    /// :60 members, so it rides the inherent (&mut self) face — the landed
    /// ModuleVirt::begin is a &self trait default that CANNOT carry a mutable
    /// write (module.rs :141 law; the cd_mpls.rs :266 precedent).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.scheme.clear(); // cc:65 `scheme.clear();`
        self.id.clear();     // cc:66 `id.clear();`
        true                 // cc:67 `return true;`
    }

    /// cc:70-:84 `bool ReferenceModule::set(const char*, Value& v,
    /// SnortConfig*)` — the FIRST set() of the fleet that returns FALSE on a
    /// malformed operand (cc:77-:78). The ground asserts the ~ref param
    /// (cc:72, riding the module-side debug_assert house posture), reads the
    /// operand string (cc:74 `v.get_string()` — the landed `-> &[u8]` seat,
    /// value.rs :265, read through the 19v/19y String::from_utf8_lossy
    /// posture), splits on the FIRST comma with strchr (cc:75), and rejects a
    /// missing separator OR an empty tail (cc:77 `!sep or !strlen(sep + 1)`
    /// -> cc:78 `return false;`). On success it assigns scheme = the bytes
    /// before the comma (cc:80 `scheme.assign(ref, sep - ref)`) and id = the
    /// bytes after it (cc:81 `id = sep + 1`), then returns true (cc:83). The
    /// strchr/comma-split seat rides the 19v/19y house posture — there is NO
    /// landed split_once / find(',') / strchr anywhere in src/ pre-landing,
    /// so the split is authored fresh over String::split_once. This set()
    /// MUTATES the cc:59-:60 members, so it rides the inherent (&mut self)
    /// face — the landed ModuleVirt::set is a &self trait default that
    /// CANNOT carry a mutable write (module.rs :142 law; cd_mpls.rs :266).
    pub fn set(&mut self, _fqn: &str, v: &mut Value) -> bool {
        // cc:72 `assert(v.is("~ref"));` — the module-side debug_assert
        // house posture (ips_msg.rs :120 / ips_classtype.rs :127 precedent).
        debug_assert!(v.is("~ref"), "ips_reference.cc:72 C assert(v.is(\"~ref\"))");
        // cc:74 `const char* ref = v.get_string();` — the landed &[u8] seat
        // read through the 19v/19y String::from_utf8_lossy posture.
        let s = String::from_utf8_lossy(v.get_string());
        // cc:75 `const char* sep = strchr(ref, ',');` + cc:77-:78
        // `if ( !sep or !strlen(sep + 1) ) return false;` — the FIRST
        // false-returning set() of the fleet. split_once finds the FIRST
        // comma (the strchr face); a missing separator rides the let-else
        // (edition-2024; the cd_vlan.rs :286 / dtn.rs :423 precedent), and
        // the empty tail (strlen(sep + 1) == 0) rides the second guard.
        let Some((scheme, id)) = s.split_once(',') else {
            return false; // cc:78 `return false;` (the !sep leg)
        };
        if id.is_empty() {
            return false; // cc:78 `return false;` (the !strlen(sep + 1) leg)
        }
        // cc:80 `scheme.assign(ref, sep - ref);` — the bytes before the comma.
        self.scheme = scheme.to_string();
        // cc:81 `id = sep + 1;` — the bytes after the FIRST comma.
        self.id = id.to_string();
        true // cc:83 `return true;`
    }
}

/// clippy new_without_default: the cc:51 ctor has no arguments, so the
/// Default impl IS the ctor (ground `ReferenceModule() : Module(...)`).
impl Default for ReferenceModule {
    fn default() -> ReferenceModule {
        ReferenceModule::new()
    }
}

impl ModuleVirt for ReferenceModule {
    /// cc:55-:56 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
    // NO get_profile override: the ground ReferenceModule carries NO
    // get_profile() override (cc:48-:61 declares only set/begin/get_usage),
    // so the base nullptr face rides — the landed ModuleVirt::get_profile
    // default (module.rs :218 FALSE==nullptr) is inherited UNCHANGED (NOT
    // the 20d TRUE posture).
}

/// cc:90-:93 `static Module* mod_ctor() { return new ReferenceModule; }`
/// — lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> ReferenceModule {
    ReferenceModule::new()
}

/// cc:95-:98 `static void mod_dtor(Module* m) { delete m; }` — the drop
/// face (the Rust drop owns it; the record's mod_dtor=true slot).
pub fn mod_dtor(_m: ReferenceModule) {}

/// cc:100-:105 `static IpsOption* reference_ctor(Module* p, IpsInfo& info)
/// { ReferenceModule* m = static_cast<ReferenceModule*>(p);
/// IpsOption::add_reference(info, m->scheme.c_str(), m->id.c_str()); return
/// nullptr; }` — the FIRST add_* instantiator of the fleet. Casts p to
/// ReferenceModule*, passes the two cc:59-:60 members to the landed
/// IpsOption::add_reference static, returns nullptr (cc:104 — NO option
/// instance; the 20a/20c/20d nullptr-ctor posture).
pub fn reference_ctor(p: &ReferenceModule, info: &mut IpsInfo) -> Option<IpsOption> {
    // cc:103 `IpsOption::add_reference(info, m->scheme.c_str(), m->id.c_str());`
    IpsOption::add_reference(info, &p.scheme, &p.id);
    None // cc:104 `return nullptr;`
}

// ============================================================================
// cc:107-:130 `static const IpsApi reference_api` — the record over the
// 19p seam. Base-head slots ride the landed constants: PT_IPS_OPTION=***
// (ips_option.rs), the sizeof probe pin 136 (IPSAPI_SIZEOF_IPS_API, NEVER
// Rust size_of), IPSAPI_VERSION=*** ((29<<16)|4), version 0, features
// PLUGIN_SO_RELOAD=0x1 (cc:114 — 20d rode API_RESERVED 0; 20e RETURNS to
// 0x1), options API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// cc:107-:130 the reference_api record — the FIFTH IpsApiRecord META
/// instance (after 20a enable, 19y classtype, 20c metadata, 20d
/// detection_filter). It rides the 19q rem META shape (opt_type
/// RuleOptType::OptTypeMeta cc:121, max_per_rule 0 cc:122, ctor=true cc:127,
/// dtor=nullptr cc:128) and diverges in the features seat: PLUGIN_SO_RELOAD
/// 0x1 (cc:114 — the 19q-20c posture 20d broke with API_RESERVED 0). The
/// protos seat rides PROTO_BIT__NONE (cc:122, landed rtn_checks.rs :24,
/// REUSE-cited — the codec.rs :478-:484 proto-bit cite posture).
pub static REFERENCE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,              // cc:110 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,       // cc:111 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,       // cc:112 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                        // cc:113 `0,`
    features: PLUGIN_SO_RELOAD,        // cc:114 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0,                        // cc:115 `API_OPTIONS,` = 0 (codec.rs :433)
    name: REFERENCE_S_NAME,            // cc:116 `s_name,`
    help: REFERENCE_S_HELP,            // cc:117 `s_help,`
    mod_ctor: true,                    // cc:118 `mod_ctor,`
    mod_dtor: true,                    // cc:119 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:121 `OPT_TYPE_META,` = 2
    max_per_rule: 0,                   // cc:122 `0,` (the 19q rem posture)
    protos: PROTO_BIT__NONE,           // cc:122 `PROTO_BIT__NONE,` = 0
    pinit: false,                      // cc:123 nullptr
    pterm: false,                      // cc:124 nullptr
    tinit: false,                      // cc:125 nullptr
    tterm: false,                      // cc:126 nullptr
    ctor: true,                        // cc:127 `reference_ctor,` (add_reference write)
    dtor: false,                       // cc:128 nullptr
    verify: false,                     // cc:129 nullptr
};

/// cc:132-:140 the export table — the BUILDING_SO arm (cc:132-:133 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:135 `const
/// BaseApi* ips_reference[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator rides the slice
/// length (the 18c CodecTable posture, codec.rs :470; the 20c
/// ips_metadata.rs :284-:292 convention; the PluginManager walk is not in
/// this row). The ground row is `&reference_api.base` (the BaseApi head); the
/// Rust face carries the whole record (the seam flattened the head, 19p).
/// Declared in the codec-instance shape (cd_default.rs :96).
pub const IPS_REFERENCE_API_TABLE: IpsApiTable = &[&REFERENCE_API];