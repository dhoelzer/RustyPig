//! Port of snort3 src/ips_options/ips_metadata.cc (136 L, md5
//! d0ff8b2485aa9600fcec3de52e7848cb) — the TWELFTH body of the ips_options
//! fleet campaign (rows 19q-20b landed the first ELEVEN: rem, gid, rev, sid,
//! target, msg, priority, soid, classtype, js_data, enable, pkt_data). The
//! metadata body rides the 20a enable META-record shape (opt_type
//! OPT_TYPE_META cc:117, ctor=true, dtor=nullptr cc:124) and the 19v msg
//! PT_STRING param shape, and diverges from BOTH in FIVE seats:
//!
//! * the FIRST wildcard "*" parameter of the fleet (cc:40 `{"*",
//!   Parameter::PT_STRING, nullptr, nullptr, ...}` — every earlier param
//!   rode a "~"-prefixed or named param; the landed Parameter::is_wild_card
//!   (parameter.rs :49-:51) recognizes the "*" seat, but NO landed body
//!   shipped one before this row);
//! * the FIRST config-READ inside a set() callback (cc:73-:74
//!   `!sc->metadata_filter.empty()` + `strstr(v.get_string(),
//!   sc->metadata_filter.c_str())` — snort_config.h :331 `std::string
//!   metadata_filter;`); the landed ModuleVirt::set is a &self face that
//!   carries NO SnortConfig, so the config face rides the inherent
//!   set() seat's OWN filter parameter (the 20a begin/set inherent
//!   (&mut self) precedent, cd_mpls.rs :266 law) — the filter string
//!   IS the config seat, the SnortConfig OWNER never rides the module;
//! * the FIRST conditional otn write (cc:97-:98 `if ( m->match )
//!   IpsOption::set_metadata_match(info);` — 20a's enable_ctor wrote
//!   UNCONDITIONALLY; metadata writes ONLY when a set() leg matched the
//!   filter);
//! * the FIRST set_metadata_match static of the fleet (ground ips_option.cc
//!   :152-:153 `void IpsOption::set_metadata_match(IpsInfo& info) {
//!   info.otn->set_metadata_match(); }` — a ONE-LINER over the otn handle;
//!   landed in ips_option.rs as the first set_* static that writes a FLAG
//!   rather than a SigInfo seat, and allocates NOTHING);
//! * the FIRST `bool match = false;` module member written by begin() and
//!   READ by the option ctor (cc:60/cc:65/cc:97 — the ground member is a
//!   bare bool; the landed face keeps the bare bool, no wrapper type).
//!
//! Ground dialect gates: #ifdef HAVE_CONFIG_H (cc:20-:22) and #ifdef
//! BUILDING_SO (cc:128-:132) — both carry as DEVIATIONS (the Rust tree has
//! no config.h and no SO build face; the export table rides the #else arm
//! shape, cc:131-:136), the same posture as rows 19q-20b.
//!
//! DEVIATIONS (row 20c):
//! * the cc:71 `assert(v.is("*"))` rides the debug_assert face (the 19y/
//!   19u/20a precedent — C asserts are not reproducible in a release
//!   build);
//! * the cc:73-:74 config leg `!match and !sc->metadata_filter.empty()` +
//!   `strstr(...)` rides the inherent set()'s filter parameter: the landed
//!   ModuleVirt::set(&self, _fqn, _v) face (module.rs :142) CANNOT carry
//!   either the member write or the config read (the sfdaq_module.rs :204
//!   mutable-write law + the ModuleVirt no-SnortConfig law), so the
//!   write seat AND the config seat both ride the inherent set() above;
//!   the ground strstr is a SUBSTRING test — the landed face reads the
//!   &[u8] value via the 19v/19y String::from_utf8_lossy house posture,
//!   then rides &str::contains (same semantics);
//! * the cc:27 `#include "main/snort_config.h"` has NO landed owner on
//!   this seat (SnortConfig::metadata_filter IS landed at snort_configp.rs
//!   :473, but the set() leg takes the filter STRING directly — the
//!   config-owner posture of the 20a begin/set legs);
//! * the cc:93-:101 metadata_ctor returns nullptr (cc:100) — the 20a
//!   nullptr-ctor posture (NO option instance); the conditional set_
//!   metadata_match write rides the landed IpsOption::set_metadata_match
//!   static (ips_option.rs);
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

/// cc:32 `#define s_name "metadata"` — the module/option name identity.
pub const METADATA_S_NAME: &str = "metadata";

/// cc:46-:47 `#define s_help "rule option for conveying arbitrary
/// comma-separated name, value data within the rule text"`.
pub const METADATA_S_HELP: &str =
    "rule option for conveying arbitrary comma-separated name, value data within the rule text";

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:110 the only feature bit the
/// metadata record sets (0x1 per the 18c codec posture; the 19q-20b per-file
/// declaration precedent, ips_rem.rs / ips_gid.rs / ... / ips_pkt_data.rs).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:38-:44 `static const Parameter s_params[]` — the FIRST WILDCARD "*"
/// parameter of the fleet (cc:40 `{"*", Parameter::PT_STRING, nullptr,
/// nullptr, "comma-separated list of arbitrary name value pairs"}`). The
/// range + help slots stay deferred with the 19v-20b posture (parameter.rs
/// :40-:41); the PT_STRING type rides the landed Type enum (parameter.rs
/// :19). The sentinel row matches module.rs NULL_PARAMS (name None, ptype
/// PtMax, deflt None).
pub static METADATA_S_PARAMS: [Parameter; 2] = [
    // cc:40-:41 `{ "*", Parameter::PT_STRING, nullptr, nullptr,
    //        "comma-separated list of arbitrary name value pairs" }`
    Parameter {
        name: Some("*"), // cc:40 the FIRST wildcard "*" param of the fleet
        ptype: PtType::PtString,
        deflt: None, // cc:40 `nullptr` (default) — help deferred
    },
    // cc:43 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:49-:61 `class MetadataModule : public Module` — the embedded-base
/// face (post-19a posture): the ground ctor is the THREE-arg face
/// (s_name, s_help, s_params) over Module::new_params (ips_target.rs :97
/// precedent); the begin/set ladders ride the inherent faces; the cc:60
/// `bool match = false;` member is the module's write seat (begin() forces
/// it FALSE cc:65, set() writes it cc:74, metadata_ctor reads it cc:97).
/// (No derive(Debug): the ground Module base does not carry a Debug face —
/// the no-Debug-derive law.)
pub struct MetadataModule {
    base: Module,
    /// cc:60 `bool match = false;` — the module write seat. The ground
    /// member is a bare bool; the landed face keeps the bare bool (no
    /// wrapper type — this row's own fifth divergence seat).
    pub matched: bool,
}

impl MetadataModule {
    /// cc:52 `MetadataModule() : Module(s_name, s_help, s_params) { }` —
    /// the ground three-arg ctor; the cc:60 member default is false.
    pub fn new() -> MetadataModule {
        MetadataModule {
            base: Module::new_params(METADATA_S_NAME, METADATA_S_HELP, Some(&METADATA_S_PARAMS), false),
            matched: false, // cc:60 `= false`
        }
    }

    /// the embedded-base read face (the 19q-20b base() posture — the twin
    /// reads name/params through it).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:63-:67 `bool MetadataModule::begin(const char*, int,
    /// SnortConfig*) { match = false; return true; }` — the SECOND begin()
    /// override of the fleet (after 20a's enable): a no-arg-value begin
    /// that FORCES the member to FALSE. The ground ignores all three args;
    /// the landed face ignores them too (the _fqn/_idx underscore seats).
    /// Unlike 20a's begin (which FORCED enable=YES over a "yes" default),
    /// this begin RE-ASSERTS the cc:60 `= false` default.
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.matched = false; // cc:65 `match = false;`
        true // cc:66 `return true;`
    }

    /// cc:69-:77 `bool MetadataModule::set(const char*, Value& v,
    /// SnortConfig* sc)` — the FIRST config-READ inside a set() callback
    /// of the fleet: the ground reads `sc->metadata_filter` (snort_config.h
    /// :331) and substring-tests it against the param value. The landed
    /// ModuleVirt::set is a &self face that carries NO SnortConfig and
    /// CANNOT carry the member write (module.rs :142 law), so the write
    /// seat AND the config seat ride THIS inherent face: the filter rides
    /// as the `filter` parameter (the 20a begin/set inherent (&mut self)
    /// precedent, cd_mpls.rs :266 law — the config OWNER never rides the
    /// module; the filter STRING is the config seat). The cc:71 assert
    /// rides the debug_assert face; the cc:73 ground compound
    /// `!match and !sc->metadata_filter.empty()` rides as a single
    /// let-chain (edition 2024); the cc:74 strstr rides String::contains
    /// (the Rust substring face, same semantics).
    pub fn set(&mut self, _name: &str, v: &mut Value, filter: &str) -> bool {
        debug_assert!(v.is("*"), "ips_metadata.cc:71 C assert(v.is(\"*\"))");
        // cc:73-:74 `if ( !match and !sc->metadata_filter.empty() )
        //        match = strstr(v.get_string(), sc->metadata_filter.c_str()) != nullptr;`
        // The ground `!match and !filter.empty()` let-chain (edition 2024):
        // !self.matched first (matching the ground order), then the filter
        // emptiness gate, then the substring write.
        if !self.matched && !filter.is_empty() {
            // cc:74 strstr leg: the landed get_string() face (value.rs
            // :265) returns &[u8]; the 19v/19y house posture reads it via
            // String::from_utf8_lossy, then the substring test rides the
            // &str::contains face (the ground strstr != nullptr).
            let text = String::from_utf8_lossy(v.get_string());
            self.matched = text.contains(filter);
        }
        true // cc:76 `return true;`
    }
}

/// clippy new_without_default: the cc:52 ctor has no arguments, so the
/// Default impl IS the ctor (ground `MetadataModule() : Module(...)`).
impl Default for MetadataModule {
    fn default() -> MetadataModule {
        MetadataModule::new()
    }
}

impl ModuleVirt for MetadataModule {
    /// cc:54-:55 `bool begin(const char*, int, SnortConfig*) override;` and
    /// `bool set(const char*, Value&, SnortConfig*) override;` do NOT ride
    /// the ModuleVirt trait faces: BOTH mutate the cc:60 `match` member, and
    /// the landed ModuleVirt::begin/set are &self faces that CANNOT carry a
    /// mutable write (sfdaq_module.rs :204 law; the set additionally reads
    /// the config filter face, which the &self trait face never carries).
    /// The write seats ride the INHERENT begin/set(&mut self) above (the
    /// cd_mpls.rs :266 precedent) — the trait defaults are never reached
    /// by the metadata write path.
    /// cc:57-:58 `Usage get_usage() const override { return DETECT; }` —
    /// rides the 18d landed const, NEVER re-authored.
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
}

/// cc:83-:86 `static Module* mod_ctor() { return new MetadataModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls through
/// a fn pointer in the Rust tree; the ctor face is the record's mod_ctor=
/// true slot).
pub fn mod_ctor() -> MetadataModule {
    MetadataModule::new()
}

/// cc:88-:91 `static void mod_dtor(Module* m) { delete m; }` — the drop
/// face (the Rust drop owns it; the record's mod_dtor=true slot).
pub fn mod_dtor(_m: MetadataModule) {}

/// cc:93-:101 `static IpsOption* metadata_ctor(Module* p, IpsInfo& info) {
/// const MetadataModule* m = static_cast<MetadataModule*>(p); if ( m->match )
/// IpsOption::set_metadata_match(info); return nullptr; }` — the FIRST
/// set_metadata_match instantiator AND the FIRST CONDITIONAL otn write of
/// the fleet: casts p to MetadataModule*, writes the otn META_MATCH flag
/// ONLY when the cc:60 `match` member is true (20a's enable_ctor wrote
/// UNCONDITIONALLY), returns nullptr (cc:100 — NO option instance; the 20a
/// nullptr-ctor posture). The set_metadata_match static allocates NOTHING
/// and touches NO SigInfo seat (the purest otn write of the fleet).
pub fn metadata_ctor(p: &MetadataModule, info: &mut IpsInfo) -> Option<IpsOption> {
    if p.matched {
        // cc:98 `IpsOption::set_metadata_match(info);` — the otn META_MATCH
        // flag write (ips_option.cc :152-:153; landed in ips_option.rs).
        IpsOption::set_metadata_match(info);
    }
    None // cc:100 `return nullptr;`
}

// ============================================================================
// cc:103-:126 `static const IpsApi metadata_api` — the record over the 19p
// seam. Base-head slots ride the landed constants: PT_IPS_OPTION=***
// (ips_option.rs), the sizeof probe pin 136 (IPSAPI_SIZEOF_IPS_API, NEVER
// Rust size_of), IPSAPI_VERSION=*** ((29<<16)|4), version 0, features
// PLUGIN_SO_RELOAD=0x1 (cc:110), options API_OPTIONS=*** (codec.rs :433
// one-home).
// ============================================================================

/// cc:103-:126 the metadata_api record — the THIRTEENTH IpsApiRecord
/// instance and the SECOND META record after 20a. It rides the 20a enable
/// META shape (opt_type OPT_TYPE_META cc:117, ctor=true cc:123, dtor=
/// nullptr cc:124) and diverges in TWO seats: max_per_rule 0 (cc:118 `0,`
/// — 20a rode 1) and the conditional-ctor write seat (metadata_ctor writes
/// META_MATCH only when match). The protos seat rides PROTO_BIT__NONE
/// (cc:118 `PROTO_BIT__NONE` spelled out — the ground names the constant
/// instead of writing 0).
pub static METADATA_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION, // cc:106 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API, // cc:107 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION, // cc:108 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                 // cc:109 `0,`
    features: PLUGIN_SO_RELOAD, // cc:110 `PLUGIN_SO_RELOAD,`
    options: 0,                 // cc:111 `API_OPTIONS,` = 0 (codec.rs :433)
    name: METADATA_S_NAME,      // cc:112 `s_name,`
    help: METADATA_S_HELP,      // cc:113 `s_help,`
    mod_ctor: true,             // cc:114 `mod_ctor,`
    mod_dtor: true,             // cc:115 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:117 `OPT_TYPE_META,` = 2
    max_per_rule: 0,                                // cc:118 `0,` (20a rode 1)
    protos: PROTO_BIT__NONE,                        // cc:118 `PROTO_BIT__NONE,`
    pinit: false, // cc:119 nullptr
    pterm: false, // cc:120 nullptr
    tinit: false, // cc:121 nullptr
    tterm: false, // cc:122 nullptr
    ctor: true,   // cc:123 `metadata_ctor,` (conditional META_MATCH write)
    dtor: false,  // cc:124 nullptr
    verify: false, // cc:125 nullptr
};

/// cc:128-:136 the export table — the BUILDING_SO arm (cc:128-:129 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:131 `const
/// BaseApi* ips_metadata[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator rides the slice
/// length (the 18c CodecTable posture, codec.rs :470; the PluginManager walk
/// is not in this row). The ground row is `&metadata_api.base` (the BaseApi
/// head); the Rust face carries the whole record (the seam flattened the
/// head, 19p). Declared in the codec-instance shape (cd_default.rs :96).
pub const IPS_METADATA_API_TABLE: IpsApiTable = &[&METADATA_API];