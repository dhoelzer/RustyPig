//! ROW 20A — snort3 `src/ips_options/ips_enable.cc` (129 L ground, md5
//! 40d25ec7eac766638cdb65d2abcd9482) → `src/ips_options/ips_enable.rs`.
//!
//! The ELEVENTH body of the i-ps-op-ti-ons fl-eet (60 bodies; 19p-19z = the
//! first ten, 19q-19y the first nine option bodies + 19p the IpsApi seam).
//! Row 20a is the FIRST META body of the campaign after the 19q-19y META
//! run — and it lands FIVE campaign firsts, all measured against the ground
//! authority `/opt/data/snort3-src @ fe29cbe7403a`:
//!
//! (a) THE FIRST WRITE INTO IpsInfo.otn (NOT SigInfo): the ground
//!     `IpsOption::set_enabled` (framework/ips_option.cc :109-:122) is the
//!     FIRST set_* static that touches the otn node's OWN enable seat
//!     (`info.otn->set_enabled(e)`, detection/treenodes.h :225-:226
//!     `enable = e; flags |= RULE_STATE;`) — 19q-19y all wrote SigInfo
//!     SEATS (gid/rev/sid/target/message/priority/soid/classtype), never
//!     the otn node's own enable field.
//! (b) THE FIRST set_* static THAT ALLOCATES: ground :110-:111
//!     `if ( !info.sc->rule_states ) info.sc->rule_states = new
//!     RuleStateMap;` — the 19q-19y statics were pure writers; set_enabled
//!     is the FIRST to (re)build a config-side face before writing.
//! (c) THE FIRST IpsOption::Enable enum face: ground ips_option.h :123
//!     `enum Enable { NO, YES, INHERIT };` — NO=0, YES=1, INHERIT=2, a
//!     DIFFERENT enum from the ground IpsPolicy::Enable { DISABLED,
//!     ENABLED, INHERIT_ENABLE } the otn seat carries; the ground set_
//!     enabled (:113-:120) maps NO→DISABLED, INHERIT→INHERIT_ENABLE,
//!     default→ENABLED (a switch whose default arm swallows YES). The
//!     landed EnableOption face mirrors the ground tri-state; the mapping
//!     rides the static.
//! (d) THE FIRST begin() override among the landed bodies: ground :62-:66
//!     `EnableModule::begin(...) { enable = IpsOption::YES; return true; }`
//!     — a NO-ARG-VALUE begin that FORCES the member to YES (the ~enable
//!     default "yes" at cc:39 is re-asserted at begin). No landed ips_
//!     options body carried a begin() face before 20a (measured: grep
//!     `fn begin` over src/ips_options/*.rs = 0 pre-20a).
//! (e) THE FIRST tilde-parameter whose name is NOT the bare "~": ground
//!     cc:39 `{ "~enable", Parameter::PT_ENUM, "no | yes | inherit",
//!     "yes", ... }` — 19q-19y tilde params were all the bare "~"
//!     (cidr/depth/dsize/dcount/...). The "~enable" face rides the
//!     landed Parameter name seat as Some("~enable"); the cc:70
//!     `assert(v.is("~enable"))` rides the debug_assert face (the 19y/19u
//!     precedent, cd_geneve.rs :585 law).
//!
//! THE GROUND BODY (md5 40d25ec7eac766638cdb65d2abcd9482, 129 L):
//!   cc:31   `#define s_name "enable"`
//!   cc:37-43 `static const Parameter s_params[]` — "~enable" PT_ENUM
//!           default "yes" range "no | yes | inherit"; PT_MAX sentinel
//!   cc:45-46 `s_help` = "stub rule option to enable or disable full rule"
//!   cc:48-60 `class EnableModule : public Module` — ctor cc:51
//!           `EnableModule() : Module(s_name, s_help, s_params)`; begin
//!           cc:52; set cc:53; get_usage cc:55-56 DETECT; member cc:59
//!           `IpsOption::Enable enable = IpsOption::NO;`
//!   cc:62-66 `begin` forces enable = YES
//!   cc:68-73 `set` — cc:70 assert(v.is("~enable")); cc:71
//!           `enable = IpsOption::Enable(v.get_uint8());`
//!   cc:79-82 `mod_ctor` → new EnableModule (FIRST REAL mod ctor after
//!           19z's js_data_ctor — a real option ctor; THIS module ctor is
//!           the real MODULE ctor)
//!   cc:84-87 `mod_dtor` → delete m
//!   cc:89-94 `enable_ctor` — casts p to EnableModule*, calls
//!           `IpsOption::set_enabled(info, m->enable)`, returns nullptr
//!           (the FIRST set_enabled instantiator; NO option instance)
//!   cc:96-119 the IpsApi record: PT_IPS_OPTION / sizeof(IpsApi) /
//!           IPSAPI_VERSION / 0 / PLUGIN_SO_RELOAD / API_OPTIONS / s_name
//!           / s_help / mod_ctor / mod_dtor; OPT_TYPE_META (cc:110);
//!           max_per_rule 1 (cc:111 `1,`); PROTO_BIT__NONE (cc:111);
//!           four nullptr (cc:112-:115); enable_ctor (cc:116); dtor
//!           nullptr (cc:117); verify nullptr (cc:118)
//!   cc:121-129 the export table `ips_enable[]` = { &enable_api.base,
//!           nullptr }
//!
//! DEVIATIONS (row 20a):
//! * the ground `IpsOption::Enable` tri-state { NO, YES, INHERIT } has NO
//!   landed repo enum of its own (measured: grep `Enable` over
//!   src/framework/ips_option.rs = 0 pre-20a); the module member rides
//!   the LANDED main::policy::Enable face (policy.rs :84-:89
//!   Disabled/Enabled/InheritEnable, Default = InheritEnable) as the
//!   otn-side target, and the ground cc:71 `IpsOption::Enable(v.get_uint8())`
//!   u8 cast rides a module-local EnableOption tri-state (No/Yes/Inherit)
//!   mapped to the landed Enable in the set() leg — the ground's own
//!   IpsOption::Enable→IpsPolicy::Enable map (cc:113-:120) rides the
//!   set_enabled static. NO new enum is invented in framework.
//! * the ground `new RuleStateMap` (cc:111) rides the landed
//!   RuleStateMapFace unit struct (snort_configp.rs :754 — a cited seam,
//!   the ground class body detection/rules.h :87-:102 stays deferred with
//!   the rule-state-map row); the alloc leg writes Some(RuleStateMapFace)
//!   into the pub sc.rule_states seat (snort_configp.rs :493).
//! * the ground `SnortConfig*` sc arg is unread in all four faces (the
//!   19q-19y posture); the landed sc seat is the Option<SnortConfig> the
//!   set_enabled static borrows for the rule_states alloc (info.sc.as_mut).
//! * the module ctor rides the post-19a embedded-base posture
//!   (Module::new_params, ips_target.rs :97 precedent) — the ground
//!   EnableModule ctor is the THREE-arg face (s_name, s_help, s_params).
//! * per the campaign law the landed module carries ZERO in-module
//!   #[test]; semantics ride tests/ips_enable_parity_test.rs. The
//!   PLUGIN_SO_RELOAD const re-declares per file (the 19q-19z posture).

use crate::framework::ips_info::IpsInfo;
use crate::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, IpsApiTable, IpsOption, PT_IPS_OPTION,
    RuleOptType,
};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::value::Value;
use crate::main::policy::Enable;

/// cc:31 `#define s_name "enable"`
pub const ENABLE_S_NAME: &str = "enable";
/// cc:45-:46 `s_help` = "stub rule option to enable or disable full rule"
pub const ENABLE_S_HELP: &str = "stub rule option to enable or disable full rule";
/// per-file re-declaration (the 19q-19z posture; the record features slot
/// cc:103 PLUGIN_SO_RELOAD)
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:37-:43 `static const Parameter s_params[]` — the FIRST "~enable"
/// PT_ENUM param of the fleet (cc:39 `"~enable", Parameter::PT_ENUM,
/// "no | yes | inherit", "yes", ...`). The range + help slots stay
/// deferred with the 19q-19u posture (parameter.rs :40-:41); the cc:39
/// default "yes" rides the landed deflt seat (the sfdaq_module.rs :117
/// Some("passive") precedent). The sentinel row matches module.rs
/// NULL_PARAMS (name None, ptype PtMax, deflt None).
pub static ENABLE_S_PARAMS: [Parameter; 2] = [
    // cc:39 `{ "~enable", Parameter::PT_ENUM, "no | yes | inherit", "yes",
    //        "enable or disable rule in current ips policy or use default
    //        defined by ips policy" }`
    Parameter {
        name: Some("~enable"),
        ptype: PtType::PtEnum,
        deflt: Some("yes"), // cc:39 default "yes"
    },
    // cc:42 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:123 `enum Enable { NO, YES, INHERIT };` — the ground IpsOption
/// tri-state (NO=0, YES=1, INHERIT=2). The landed module member + set()
/// cast ride THIS face; the mapping to the landed main::policy::Enable
/// rides the set_enabled static (ground cc:113-:120).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum EnableOption {
    /// cc:123 `NO` = 0
    #[default]
    No,
    /// cc:123 `YES` = 1
    Yes,
    /// cc:123 `INHERIT` = 2
    Inherit,
}

impl EnableOption {
    /// the ground u8 ordinal (cc:71 `IpsOption::Enable(v.get_uint8())`)
    pub fn code(self) -> u8 {
        match self {
            EnableOption::No => 0,
            EnableOption::Yes => 1,
            EnableOption::Inherit => 2,
        }
    }
    /// cc:113-:120 the ground `switch (ie)` map: NO→DISABLED, INHERIT→
    /// INHERIT_ENABLE, default (YES)→ENABLED — onto the landed
    /// main::policy::Enable face (policy.rs :84-:89).
    pub fn to_policy(self) -> Enable {
        match self {
            EnableOption::No => Enable::Disabled,
            EnableOption::Inherit => Enable::InheritEnable,
            EnableOption::Yes => Enable::Enabled,
        }
    }
}

/// cc:48-:60 `class EnableModule : public Module` — the embedded-base
/// face (post-19a posture): the ground ctor is the THREE-arg face
/// (s_name, s_help, s_params) over Module::new_params (ips_target.rs
/// :97 precedent); the begin/set ladders ride the inherent faces; the
/// cc:59 `IpsOption::Enable enable = IpsOption::NO;` member is the
/// module's write seat the begin()/set() legs write and the enable_ctor
/// reads. (No derive(Debug): the ground Module base does not carry a
/// Debug face — the no-Debug-derive law.)
pub struct EnableModule {
    base: Module,
    /// cc:59 `IpsOption::Enable enable = IpsOption::NO;` — the module
    /// write seat (the ground tri-state; begin() forces YES cc:64, set()
    /// writes the v.get_uint8() cast cc:71, enable_ctor reads it cc:92).
    pub enable: EnableOption,
}

impl EnableModule {
    /// cc:51 `EnableModule() : Module(s_name, s_help, s_params) { }` —
    /// the ground three-arg ctor; the cc:59 member default is IpsOption::
    /// NO (the EnableOption::No Default).
    pub fn new() -> EnableModule {
        EnableModule {
            base: Module::new_params(ENABLE_S_NAME, ENABLE_S_HELP, Some(&ENABLE_S_PARAMS), false),
            enable: EnableOption::No, // cc:59 `= IpsOption::NO;`
        }
    }

    /// the embedded-base read face (the 19q-19z precedent — the twin reads
    /// name/params through it).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:62-:66 `bool EnableModule::begin(const char*, int,
    /// SnortConfig*) { enable = IpsOption::YES; return true; }` — the
    /// FIRST begin() override among the landed bodies: a no-arg-value
    /// begin that FORCES the member to YES (re-asserting the cc:39
    /// "yes" default). The ground ignores all three args; the landed
    /// face ignores them too (the _fqn/_idx underscore seats).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        self.enable = EnableOption::Yes; // cc:64 `enable = IpsOption::YES;`
        true // cc:65 `return true;`
    }

    /// cc:68-:73 `bool EnableModule::set(const char*, Value& v,
    /// SnortConfig*) { assert(v.is("~enable")); enable =
    /// IpsOption::Enable(v.get_uint8()); return true; }` — the inherent
    /// write seat (the ModuleVirt::set &self face CANNOT carry the
    /// member write — sfdaq_module.rs :204 law; the cd_mpls.rs :266
    /// precedent). The cc:70 assert rides the debug_assert face (the
    /// 19y/19u precedent); the cc:71 u8 cast rides EnableOption's ground
    /// ordinal (No=0/Yes=1/Inherit=2), out-of-range rides No (the C
    /// enum has no UB guard — the landed face saturates).
    pub fn set(&mut self, _name: &str, v: &mut Value) -> bool {
        debug_assert!(
            v.is("~enable"),
            "ips_enable.cc:70 C assert(v.is(\"~enable\"))"
        );
        self.enable = match v.get_uint8() {
            0 => EnableOption::No,   // cc:123 NO
            1 => EnableOption::Yes,  // cc:123 YES
            2 => EnableOption::Inherit, // cc:123 INHERIT
            _ => EnableOption::No,   // the C u8 cast saturates (deviation rider)
        };
        true // cc:72 `return true;`
    }
}

/// clippy new_without_default: the cc:51 ctor has no arguments, so the
/// Default impl IS the ctor (ground `EnableModule() : Module(...)`).
impl Default for EnableModule {
    fn default() -> EnableModule {
        EnableModule::new()
    }
}

impl ModuleVirt for EnableModule {
    /// cc:55-:56 `Usage get_usage() const override { return DETECT; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_DETECT
    }
    // cc:52 `bool begin(const char*, int, SnortConfig*) override;` and
    // cc:53 `bool set(const char*, Value&, SnortConfig*) override;` do
    // NOT ride the ModuleVirt trait faces: BOTH mutate the cc:59
    // `enable` member, and the landed ModuleVirt::begin/set are &self
    // faces that CANNOT carry a mutable write (sfdaq_module.rs :204 law).
    // The write seats ride the INHERENT begin/set(&mut self) above (the
    // cd_mpls.rs :266 precedent) — the trait defaults are never reached
    // by the enable write path.
}

/// cc:79-:82 `static Module* mod_ctor() { return new EnableModule; }` —
/// lands as a presence face per the 19p seam posture (nothing calls
/// through a fn pointer in the Rust tree; the ctor face is the record's
/// mod_ctor=true slot).
pub fn mod_ctor() -> EnableModule {
    EnableModule::new()
}

/// cc:84-:87 `static void mod_dtor(Module* m) { delete m; }` — the drop
/// face (the Rust drop owns it; the record's mod_dtor=true slot).
pub fn mod_dtor_present() -> bool {
    true
}

/// cc:89-:94 `static IpsOption* enable_ctor(Module* p, IpsInfo& info)
/// { const EnableModule* m = static_cast<EnableModule*>(p);
/// IpsOption::set_enabled(info, m->enable); return nullptr; }` — the
/// FIRST set_enabled instantiator: casts p to EnableModule*, calls the
/// set_enabled static (which writes the otn enable seat + allocates
/// rule_states), returns nullptr (NO option instance — the 19q-19y
/// nullptr-ctor posture; the FIRST REAL module ctor of the campaign rides
/// mod_ctor above).
pub fn enable_ctor(p: &EnableModule, info: &mut IpsInfo) -> Option<IpsOption> {
    IpsOption::set_enabled(info, p.enable.to_policy()); // cc:92
    None // cc:93 `return nullptr;`
}

/// cc:96-:119 `static const IpsApi enable_api` — the registration record.
/// DIVERGENCES vs the 19q-19z fleet records: opt_type OPT_TYPE_META (cc:
/// 110 = 2, the 19q-19y META value — NOT 19z's DETECTION); max_per_rule
/// 1 (cc:111 `1,`); protos PROTO_BIT__NONE (cc:111); mod_ctor=true
/// (cc:107), mod_dtor=true (cc:108); ctor=true (cc:116 enable_ctor);
/// dtor=FALSE (cc:117 `nullptr,` — NOT 19z's non-null dtor); verify=
/// false (cc:118). The size/api_version/features slots ride the seam
/// constants (19p).
pub static ENABLE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,
    size: IPSAPI_SIZEOF_IPS_API,
    api_version: IPSAPI_VERSION,
    version: 0,
    features: PLUGIN_SO_RELOAD,
    options: 0, // cc:104 API_OPTIONS = 0 (codec.rs :433)
    name: ENABLE_S_NAME,
    help: ENABLE_S_HELP,
    mod_ctor: true, // cc:107 mod_ctor
    mod_dtor: true, // cc:108 mod_dtor
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:110 OPT_TYPE_META = 2
    max_per_rule: 1,                            // cc:111 `1,`
    protos: PROTO_BIT__NONE,                    // cc:111
    pinit: false, // cc:112 nullptr
    pterm: false, // cc:113 nullptr
    tinit: false, // cc:114 nullptr
    tterm: false, // cc:115 nullptr
    ctor: true,   // cc:116 enable_ctor
    dtor: false,  // cc:117 nullptr — the FIRST null dtor after 19z
    verify: false, // cc:118 nullptr
};

/// cc:121-:129 the export table `ips_enable[]` = { &enable_api.base,
/// nullptr } — the landed IpsApiTable face.
pub const IPS_ENABLE_API_TABLE: IpsApiTable = &[&ENABLE_API];

// -- the ground faces the record/ctor reference, re-declared per the
//    per-file posture (the codec.rs / rtn_checks.rs / parameter.rs
//    cites) -----------------------------------------------------------
use crate::codecs::codec_module::C_USAGE_DETECT;
use crate::detection::rtn_checks::PROTO_BIT__NONE;
use crate::framework::parameter::{Parameter, Type as PtType};