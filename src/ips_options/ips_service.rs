//! ips_service.cc — IpsApi service list (rule option to specify list of services
//! for grouping rules).
//!
//! ROW 21a — the SIXTEENTH landed fleet body (body 16/60), the first FIFTEEN
//! running ips_pkt_data (19h) through ips_reference (20e body 15/60). Ground:
//! src/ips_options/ips_service.cc, 142 lines, md5 cb15aec84e0fb3abf49bf4921eda89ae,
//! 3664 bytes, read verbatim from /opt/data/snort3-src @ fe29cbe7403a.
//!
//! ```text
//! cc:33   #define s_name "service"
//! cc:39-:45 static const Parameter s_params[] = {
//! cc:41-:42   { "*", Parameter::PT_STRING, nullptr, nullptr,
//!               "one or more comma-separated service names" },
//! cc:44     { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr } };
//! cc:47   #define s_help "rule option to specify list of services for grouping rules"
//! cc:50   class ServiceModule : public Module
//! cc:53     ServiceModule() : Module(s_name, s_help, s_params) { }
//! cc:55     bool set(const char*, Value&, SnortConfig*) override;
//! cc:56     bool begin(const char*, int, SnortConfig*) override;
//! cc:58-:59  Usage get_usage() const override { return DETECT; }
//! cc:62     vector<string> services;
//! cc:65-:69 bool ServiceModule::begin(const char*, int, SnortConfig*)
//!              { services.clear(); return true; }
//! cc:71-:83 bool ServiceModule::set(const char*, Value& v, SnortConfig*)
//! cc:73       assert(v.is("*"));
//! cc:74       std::string svc = v.get_string();
//! cc:76-:77   if (std::any_of(services.cbegin(), services.cend(),
//!               [&svc](const std::string&p){ return p == svc; }))
//! cc:78         ParseWarning(WARN_RULES, "repeated service '%s'", svc.c_str());
//! cc:79         return true;                       // the dedup arm still TRUE
//! cc:81       services.emplace_back(svc);
//! cc:82       return true;
//! cc:89-:92 static Module* mod_ctor()  { return new ServiceModule; }
//! cc:94-:97 static void mod_dtor(Module* m) { delete m; }
//! cc:99-:107 static IpsOption* service_ctor(Module* p, IpsInfo& info)
//!              { const ServiceModule* m = static_cast<ServiceModule*>(p);
//!                for (const auto& service : m->services)
//!                    IpsOption::add_service(info, service.c_str());
//!                return nullptr; }
//! cc:109-:132 static const IpsApi service_api = { ... OPT_TYPE_META, 0,
//!              PROTO_BIT__NONE, ... service_ctor, ... };
//! cc:134-:142 #ifdef BUILDING_SO ... #else const BaseApi* ips_service[] =
//!              { &service_api.base, nullptr }; #endif
//! ```
//!
//! Row-21a firsts / postures (all MEASURED against the landed fleet at 693faba):
//!
//! - FIRST fleet `vector<string>` member cleared in `begin()`. The 20e body's
//!   `begin()` clears TWO `std::string` members (ips_reference.rs :167-:168);
//!   the 19-series `Vec` members (ips_pkt_data.rs :92-:93 `data`/`alt_buf`) are
//!   never cleared in a `begin()`. A ONE-member `Vec` clear is NEW.
//! - FIRST fleet dedup-warn. Measured: the ONLY `.any(`/`.contains(` in
//!   src/ips_options/*.rs before 21a is ips_metadata.rs :183 (the substring
//!   match, NOT a dedup over a member), and ZERO landed module warns or carries
//!   a sink. The `ParseWarning(WARN_RULES, ...)` at cc:78 has NO landed owner
//!   reachable from a fleet module — it rides the 20e cite-never-carry posture
//!   (the seam NEVER invents a sink; the twin drives the dedup arm on the
//!   module's own return value + the un-grown list).
//! - FIRST fleet `.any()` over a member (the cc:76-:77 `std::any_of` rides
//!   `self.services.iter().any(...)`).
//! - FIRST fleet ctor looping a landed `IpsOption::add_*` static per member.
//!   The 20e `reference_ctor` calls `IpsOption::add_reference` ONCE
//!   (ips_reference.rs :258); the 21a `service_ctor` loops `m->services` and
//!   calls `IpsOption::add_service` per service (cc:103-:104).
//! - FIRST `add_service` static, and it is CITE-NEVER-CARRY. Ground
//!   `IpsOption::add_service` (ips_option.cc :165-:166) forwards to
//!   `add_service_to_otn(info.sc, info.otn, svc)` (parse_conf.cc :284-:301),
//!   which reaches `sc->proto_ref->add(svc_name)` + `otn->sigInfo.services` +
//!   `sc->service_extension` + a `BufferMap` + a `LogEngine`. The landed
//!   `add_service_to_otn` (fp_utils.rs :108) takes a `ServiceBridge` +
//!   `LogEngine` owned by `RuleCoreState` (parse_rule.rs :237-:243), and
//!   `IpsInfo.sc.proto_ref` is the UNIT `ProtocolReferenceFace`
//!   (snort_configp.rs :758) — the real registry is NOT reachable from
//!   `IpsInfo`. The static therefore records the call and NEVER invents the
//!   registry body (the modules.rs :902-:910 cite-never-carry posture); the
//!   twin drives the ctor loop on the module's own `services` list.
//! - The ground `assert(v.is("*"))` at cc:73 rides the module-side
//!   `debug_assert!` face — the landed `Value::is` (value.rs :181-:183) IS
//!   landed, so the ground assert is reproduced verbatim under debug.
//! - `get_usage` rides the landed `C_USAGE_DETECT`
//!   (codecs/codec_module.rs :278, = 3); the ground body has NO `get_profile`
//!   (measured: the ONLY virtual override in the 142-line body is `get_usage`
//!   at cc:58-:59), so `get_profile` rides the base default `false`
//!   (module.rs :215-:222) — NOT a declared face.
//! - The `PLUGIN_SO_RELOAD` face (cc:116, the base_api.h :74-:87 inherited
//!   bit — the ground body declares NO local #define) is a module-local
//!   `pub const` (the 19q-20e LOCAL-declared posture, codec.rs :428 home); NO
//!   `codecs::codec` import.
//! - The opt-type face rides `RuleOptType::OptTypeMeta as u32` = 2 (cc:123);
//!   this is the SIXTH META record (the five landed META records are
//!   ips_rem/ips_gid/ips_rev/ips_sid/ips_reference).
//!
//! Rust law: no `#[derive(Debug)]` on the module struct (the `Module` base
//! carries no `Debug` face, the No-Debug-derive law); the mutable-write faces
//! (`set`, `begin`) are INHERENT `(&mut self)` (the 20d/20e law) and the twin
//! calls them through UFCS (the UFCS call law — a plain `m.set(...)` would
//! resolve to the `ModuleVirt::set` trait default and silently NOT mutate);
//! zero bare `unsafe`; zero new `#[allow]`; the module owns its `services`
//! member directly (NO thread-local).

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

/// cc:33 `#define s_name "service"` — the module name.
pub const SERVICE_S_NAME: &str = "service";

/// cc:47-:48 `#define s_help "rule option to specify list of services for
/// grouping rules"` — the module help text.
pub const SERVICE_S_HELP: &str = "rule option to specify list of services for grouping rules";

/// base_api.h :74-:87 `PLUGIN_SO_RELOAD` — cc:116 the only feature bit the
/// service record sets (0x1). Declared LOCALLY per the 19q-20e house posture
/// (every body declares its own PLUGIN_SO_RELOAD; none imports the codec.rs
/// :428 home).
pub const PLUGIN_SO_RELOAD: u64 = 0x1;

/// cc:39-:45 `static const Parameter s_params[]` — the TWO-entry param table
/// (the `*` PT_STRING operand + the PT_MAX sentinel). The ONE positional
/// parameter is the WILDCARD `*` (`is_wild_card` true, the 20c wildcard-param
/// posture); the ground's fifth field (the "one or more comma-separated
/// service names" help string, cc:42) is DEFERRED with the option-validating
/// layer (the landed Parameter struct carries name / ptype / deflt only — the
/// 20d params posture). The sentinel row matches module.rs NULL_PARAMS.
pub static SERVICE_S_PARAMS: [Parameter; 2] = [
    // cc:41-:42 `{ "*", Parameter::PT_STRING, nullptr, nullptr,
    //        "one or more comma-separated service names" }` — the WILDCARD
    //        (*) PT_STRING operand.
    Parameter {
        name: Some("*"),
        ptype: PtType::PtString,
        deflt: None, // cc:42 `nullptr` (default) — help deferred
    },
    // cc:44 `{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }`
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc:50-:63 `class ServiceModule : public Module` — the embedded-base face
/// (post-19a posture): the ground ctor is the THREE-arg face (s_name, s_help,
/// s_params) over Module::new_params (ips_target.rs :97 precedent); the
/// set()/begin() write faces are INHERENT (&mut self); the cc:62 member
/// `vector<string> services;` is the FIRST fleet `Vec<String>` member
/// (measured: ZERO `Vec<String>` in src/ips_options/*.rs before 21a).
/// (No derive(Debug): the ground Module base does not carry a Debug face —
/// the no-Debug-derive law.)
pub struct ServiceModule {
    base: Module,
    /// cc:62 `vector<string> services;` — the service-list write seat (the
    /// ground raw vector<string> rides the owned Vec<String> face; set()
    /// pushes cc:81, begin() clears cc:67, service_ctor loops it cc:103).
    pub services: Vec<String>,
}

impl ServiceModule {
    /// cc:53 `ServiceModule() : Module(s_name, s_help, s_params) { }` — the
    /// ground three-arg ctor; the cc:62 member default-empty.
    pub fn new() -> ServiceModule {
        ServiceModule {
            base: Module::new_params(
                SERVICE_S_NAME,
                SERVICE_S_HELP,
                Some(&SERVICE_S_PARAMS),
                false,
            ),
            services: Vec::new(),
        }
    }

    /// the embedded-base accessor (the 20d ips_detection_filter.rs :170 /
    /// 20e ips_reference.rs :152 posture — the twin reads the Module face
    /// through this accessor).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// cc:65-:69 `bool ServiceModule::begin(const char*, int, SnortConfig*)`
    ///
    /// ```text
    /// cc:67   services.clear();
    /// cc:68   return true;
    /// ```
    ///
    /// The FIRST fleet ONE-member `Vec` clear in a `begin()` (the 20e `begin()`
    /// clears TWO `std::string` members; the 19-series `Vec` members are never
    /// cleared in a `begin()`).
    pub fn begin(&mut self, _fqn: &str, _idx: i32) -> bool {
        // cc:67 services.clear();
        self.services.clear();
        // cc:68 return true;
        true
    }

    /// cc:71-:83 `bool ServiceModule::set(const char*, Value& v, SnortConfig*)`
    ///
    /// ```text
    /// cc:73   assert(v.is("*"));
    /// cc:74   std::string svc = v.get_string();
    /// cc:76-:77 if (std::any_of(services.cbegin(), services.cend(),
    ///           [&svc](const std::string&p){ return p == svc; }))
    /// cc:78     ParseWarning(WARN_RULES, "repeated service '%s'", svc.c_str());
    /// cc:79     return true;
    /// cc:81   services.emplace_back(svc);
    /// cc:82   return true;
    /// ```
    ///
    /// The `ParseWarning` at cc:78 has NO landed owner reachable from a fleet
    /// module (the zero-sink measurement above), so it rides the
    /// cite-never-carry posture: the dedup arm is observed through the module's
    /// own return value (the twin asserts `true` on a repeated service AND that
    /// the list did NOT grow). The ground `assert` at cc:73 rides the
    /// module-side `debug_assert!` face — the landed `Value::is`
    /// (value.rs :181-:183) IS landed.
    pub fn set(&mut self, _fqn: &str, v: &mut Value) -> bool {
        // cc:73 `assert(v.is("*"));` — the module-side debug_assert (the
        // landed Value::is, value.rs :181).
        debug_assert!(v.is("*"), "ips_service.cc:73 C assert(v.is(\"*\"))");

        // cc:74 `std::string svc = v.get_string();` — the landed &[u8] seat
        // read through the 19v/19y String::from_utf8_lossy posture.
        let svc = String::from_utf8_lossy(v.get_string()).to_string();

        // cc:76-:77 the std::any_of dedup over the member (FIRST fleet .any()
        // over a member). The cc:78 ParseWarning rides cite-never-carry: the
        // dedup arm is observed through the return value + the un-grown list.
        if self.services.iter().any(|p| p == &svc) {
            // cc:79 `return true;`  (the dedup arm STILL returns true)
            return true;
        }

        // cc:81 `services.emplace_back(svc);`
        self.services.push(svc);

        // cc:82 `return true;`
        true
    }
}

/// clippy new_without_default: the cc:53 ctor has no arguments, so the
/// Default impl IS the ctor (ground `ServiceModule() : Module(...)`).
impl Default for ServiceModule {
    fn default() -> ServiceModule {
        ServiceModule::new()
    }
}

impl ModuleVirt for ServiceModule {
    fn get_usage(&self) -> u32 {
        // cc:58-:59 `Usage get_usage() const override { return DETECT; }`
        C_USAGE_DETECT
    }
    // get_profile rides the base default (module.rs :215-:222, = false) — the
    // ground body has NO get_profile (the ONLY virtual override is get_usage).
}

/// cc:89-:92 `static Module* mod_ctor() { return new ServiceModule; }` — the
/// module-factory face (the record's mod_ctor=true slot; the Rust face
/// returns the concrete module, the 20e ips_reference.rs :243 posture).
pub fn mod_ctor() -> ServiceModule {
    ServiceModule::new()
}

/// cc:94-:97 `static void mod_dtor(Module* m) { delete m; }` — the drop face
/// (the Rust drop owns it; the record's mod_dtor=true slot).
pub fn mod_dtor(_m: ServiceModule) {}

/// cc:99-:107 `static IpsOption* service_ctor(Module* p, IpsInfo& info)
/// { ServiceModule* m = static_cast<ServiceModule*>(p);
/// for (const auto& service : m->services)
///     IpsOption::add_service(info, service.c_str()); return nullptr; }` —
/// the FIRST add_service instantiator of the fleet. Casts p to ServiceModule*,
/// loops the cc:62 member, passes each service to the landed
/// IpsOption::add_service static, returns nullptr (cc:106 — NO option
/// instance; the 20a/20c/20d nullptr-ctor posture).
pub fn service_ctor(p: &ServiceModule, info: &mut IpsInfo) -> Option<IpsOption> {
    // cc:103-:104 `for (const auto& service : m->services)
    //     IpsOption::add_service(info, service.c_str());` — the FIRST fleet
    // ctor looping a landed add_* static per member.
    for service in &p.services {
        IpsOption::add_service(info, service);
    }
    None // cc:106 `return nullptr;`
}

// ============================================================================
// cc:109-:132 `static const IpsApi service_api` — the record over the
// 19p seam. Base-head slots ride the landed constants: PT_IPS_OPTION=***
// (ips_option.rs), the sizeof probe pin 136 (IPSAPI_SIZEOF_IPS_API, NEVER
// Rust size_of), IPSAPI_VERSION=*** ((29<<16)|4), version 0, features
// PLUGIN_SO_RELOAD=0x1 (cc:116 — the 19q-20c/20e posture), options
// API_OPTIONS=*** (codec.rs :433 one-home).
// ============================================================================

/// cc:109-:132 the service_api record. It rides the 19q rem META shape
/// (opt_type RuleOptType::OptTypeMeta cc:123 = 2, max_per_rule 0 cc:124,
/// ctor=true cc:129, dtor=nullptr cc:130) and the 20e features seat:
/// PLUGIN_SO_RELOAD 0x1 (cc:116). The protos seat rides PROTO_BIT__NONE
/// (cc:124, landed rtn_checks.rs :24, REUSE-cited — the codec.rs :478-:484
/// proto-bit cite posture).
pub static SERVICE_API: IpsApiRecord = IpsApiRecord {
    ptype: PT_IPS_OPTION,                // cc:112 `PT_IPS_OPTION,`
    size: IPSAPI_SIZEOF_IPS_API,         // cc:113 `sizeof(IpsApi),` — probe pin 136
    api_version: IPSAPI_VERSION,         // cc:114 `IPSAPI_VERSION,` — (29<<16)|4
    version: 0,                          // cc:115 `0,`
    features: PLUGIN_SO_RELOAD,          // cc:116 `PLUGIN_SO_RELOAD,` = 0x1
    options: 0,                          // cc:117 `API_OPTIONS,` = 0 (codec.rs :433)
    name: SERVICE_S_NAME,                // cc:118 `s_name,`
    help: SERVICE_S_HELP,                // cc:119 `s_help,`
    mod_ctor: true,                      // cc:120 `mod_ctor,`
    mod_dtor: true,                      // cc:121 `mod_dtor`
    opt_type: RuleOptType::OptTypeMeta as u32, // cc:123 `OPT_TYPE_META,` = 2
    max_per_rule: 0,                     // cc:124 `0,` (the 19q rem posture)
    protos: PROTO_BIT__NONE,             // cc:124 `PROTO_BIT__NONE,` = 0
    pinit: false,                        // cc:125 nullptr
    pterm: false,                        // cc:126 nullptr
    tinit: false,                        // cc:127 nullptr
    tterm: false,                        // cc:128 nullptr
    ctor: true,                          // cc:129 `service_ctor,` (add_service write)
    dtor: false,                         // cc:130 nullptr
    verify: false,                       // cc:131 nullptr
};

/// cc:134-:142 the export table — the BUILDING_SO arm (cc:134-:135 `SO_PUBLIC
/// const BaseApi* snort_plugins[]`) and the #else arm (cc:137 `const
/// BaseApi* ips_service[]`) BOTH fold to the same ground-shape face: the 19p
/// IpsApiTable deviation — the trailing nullptr terminator rides the slice
/// length (the 18c CodecTable posture, codec.rs :470; the 20c
/// ips_metadata.rs :284-:292 convention; the PluginManager walk is not in
/// this row). The ground row is `&service_api.base` (the BaseApi head); the
/// Rust face carries the whole record (the seam flattened the head, 19p).
/// Declared in the codec-instance shape (cd_default.rs :96).
pub const IPS_SERVICE_API_TABLE: IpsApiTable = &[&SERVICE_API];