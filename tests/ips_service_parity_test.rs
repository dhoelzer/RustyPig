//! ips_service.cc parity twin — row 21a.
//!
//! Row 21a (body 16/60) lands `ips_service.cc` — IpsApi service list (rule
//! option to specify list of services for grouping rules) — as
//! `src/ips_options/ips_service.rs` (142 ground lines, md5
//! cb15aec84e0fb3abf49bf4921eda89ae), plus the FIRST `add_service` static of
//! the fleet on `IpsOption` (`src/framework/ips_option.rs`, the
//! `IpsOption::add_service` face over the reachable seats).
//!
//! This twin REPLAYS the landed bodies' faces and replays the ground source
//! text. It drives the module faces the way the ground parser drives them:
//! `set()` is an INHERENT `(&mut self, &str, &mut Value)` face (the 20d/20e
//! mutable-write law; the 20e ips_reference.rs :189 arity), so every
//! `set`/`begin` call rides UFCS (`ServiceModule::set(&mut m, "", &mut v)`,
//! the UFCS call law — a plain `m.set(...)` would resolve to the
//! `ModuleVirt::set` trait default and silently NOT mutate).
//!
//! Ground paths are resolved at RUNTIME (the 20e twin's :60-:64 posture, the
//! a-c-m-d parity twin's house posture — NEVER a baked-in compile-time path),
//! so the twin works at any checkout. The module faces never reach the real
//! protocol-registry id allocator (`sc.proto_ref` is the UNIT
//! `ProtocolReferenceFace`, snort_configp.rs :758), so the add_service id
//! seat rides the UNIT `SnortProtocolId` and the twin drives the ctor loop +
//! the sigInfo.services push on the module's OWN services list (the reachable
//! seats).

use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{
    IpsOption, IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, PT_IPS_OPTION,
};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_service::{
    PLUGIN_SO_RELOAD, SERVICE_API, SERVICE_S_HELP, SERVICE_S_NAME, SERVICE_S_PARAMS,
    IPS_SERVICE_API_TABLE, ServiceModule, mod_ctor, mod_dtor, service_ctor,
};
use snort3::main::snort_configp::SnortConfig;
use snort3::target_based::snort_protocols::SnortProtocolId;
use std::cell::RefCell;
use std::rc::Rc;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn otn() -> OtnHandle {
    Rc::new(RefCell::new(OptTreeNode::new()))
}

/// a fresh IpsInfo over a fresh otn + a fresh SnortConfig (the 20e twin :183
/// posture — IpsInfo::new(otn, Some(sc)), the 2-arg ground ctor).
fn info() -> IpsInfo {
    IpsInfo::new(otn(), Some(SnortConfig::new(Some("r21a"))))
}

fn svc_value(name: &str) -> Value {
    let mut v = Value::from_str(name);
    v.set_param(&SERVICE_S_PARAMS[0]);
    v
}

/// the service-list seat (the FIRST fleet push into the SigInfo.services
/// seat — treenodes.rs :56).
fn svc_names(info: &IpsInfo) -> Vec<String> {
    info.otn
        .borrow()
        .sigInfo
        .services
        .iter()
        .map(|si| si.service.clone())
        .collect()
}

#[test]
fn r01_ground_source_text() {
    let s = read(&format!("{ROOT}/../snort3-src/src/ips_options/ips_service.cc"));
    assert!(s.contains("ips_service.cc author Russ Combs <rucombs@cisco.com>"), "cc:18");
    assert!(s.contains("#define s_name \"service\""), "cc:33");
    assert!(s.contains("#define s_help \\"), "cc:47");
    assert!(
        s.contains("\"rule option to specify list of services for grouping rules\""),
        "cc:47-:48"
    );
    assert!(s.contains("\"one or more comma-separated service names\""), "cc:42");
    assert!(s.contains("class ServiceModule : public Module"), "cc:50");
    assert!(s.contains("vector<string> services;"), "cc:62");
    assert!(s.contains("services.clear();"), "cc:67");
    assert!(s.contains("assert(v.is(\"*\"));"), "cc:73");
    assert!(s.contains("std::any_of"), "cc:76");
    assert!(s.contains("repeated service '%s'"), "cc:78");
    assert!(s.contains("services.emplace_back(svc);"), "cc:81");
    assert!(
        s.contains("IpsOption::add_service(info, service.c_str());"),
        "cc:104"
    );
    assert!(s.contains("static const IpsApi service_api ="), "cc:109");
    assert!(s.contains("OPT_TYPE_META,"), "cc:123");
    assert!(s.contains("service_ctor,"), "cc:129");
    assert!(s.contains("const BaseApi* ips_service[] ="), "cc:137");
}

#[test]
fn r02_ground_param_shape() {
    let s = read(&format!("{ROOT}/../snort3-src/src/ips_options/ips_service.cc"));
    let p = s
        .find("static const Parameter s_params[]")
        .expect("s_params");
    let seg = &s[p..p + 300];
    assert!(seg.contains("\"*\""), "the operand is the wildcard '*'");
    assert!(seg.contains("Parameter::PT_STRING"), "PT_STRING");
    assert!(seg.contains("Parameter::PT_MAX"), "PT_MAX sentinel");
}

#[test]
fn r03_ground_add_service_chain() {
    // the ground static chain: ips_option.cc :165-:166 -> parse_conf.cc :284-:301
    let io = read(&format!("{ROOT}/../snort3-src/src/framework/ips_option.cc"));
    assert!(
        io.contains("void IpsOption::add_service(IpsInfo& info, const char* svc)"),
        "ips_option.cc :165"
    );
    assert!(
        io.contains("add_service_to_otn(info.sc, info.otn, svc);"),
        "ips_option.cc :166"
    );
    let pc = read(&format!("{ROOT}/../snort3-src/src/parser/parse_conf.cc"));
    assert!(
        pc.contains("void add_service_to_otn(SnortConfig* sc, OptTreeNode* otn, const char* svc_name)"),
        "parse_conf.cc :284"
    );
    assert!(
        pc.contains("SnortProtocolId svc_id = sc->proto_ref->add(svc_name);"),
        "parse_conf.cc :274"
    );
    assert!(
        pc.contains("otn->sigInfo.services.emplace_back(si);"),
        "parse_conf.cc :281"
    );
    assert!(
        pc.contains("sc->service_extension.find(svc_name)"),
        "parse_conf.cc :295"
    );
}

#[test]
fn r04_module_faces() {
    let m = ServiceModule::new();
    assert_eq!(m.base().get_name().unwrap(), SERVICE_S_NAME);
    assert_eq!(m.base().get_help().unwrap(), SERVICE_S_HELP);
    assert_eq!(m.services.len(), 0, "cc:62 default-empty services");
    assert_eq!(
        ModuleVirt::get_usage(&m),
        snort3::codecs::codec_module::C_USAGE_DETECT,
        "cc:58-:59 DETECT"
    );
    assert!(!ModuleVirt::get_profile(&m), "no get_profile in the body");
    // the module-factory faces (the record's mod_ctor/mod_dtor slots)
    let m2 = mod_ctor();
    assert_eq!(m2.services.len(), 0);
    mod_dtor(m2); // cc:94-:97 the drop face (the Rust drop owns it)
}

#[test]
fn r05_param_table_shape() {
    assert_eq!(SERVICE_S_PARAMS[0].name, Some("*"));
    assert_eq!(SERVICE_S_PARAMS[0].ptype, PtType::PtString);
    assert_eq!(SERVICE_S_PARAMS[1].name, None);
    assert_eq!(SERVICE_S_PARAMS[1].ptype, PtType::PtMax);
}

#[test]
fn r06_set_pushes_service() {
    let mut m = ServiceModule::new();
    let mut v = svc_value("http");
    // the UFCS call law — the inherent (&mut self) face, the 20e arity
    assert!(ServiceModule::set(&mut m, "", &mut v), "cc:82 return true");
    assert_eq!(m.services, vec!["http".to_string()], "cc:81 emplace_back");
}

#[test]
fn r07_set_dedup_warns_and_still_true() {
    let mut m = ServiceModule::new();
    let mut v1 = svc_value("http");
    let mut v2 = svc_value("http");
    ServiceModule::set(&mut m, "", &mut v1);
    // the FIRST fleet dedup-warn (cc:76-:78): a repeated service is NOT
    // re-pushed, and the arm STILL returns true (the ParseWarning rides
    // cite-never-carry — observed through the return + the un-grown list).
    assert!(ServiceModule::set(&mut m, "", &mut v2), "cc:79 return true");
    assert_eq!(
        m.services,
        vec!["http".to_string()],
        "the dedup arm does NOT grow the list"
    );
}

#[test]
fn r08_begin_clears() {
    let mut m = ServiceModule::new();
    let mut v1 = svc_value("http");
    let mut v2 = svc_value("ftp");
    ServiceModule::set(&mut m, "", &mut v1);
    ServiceModule::set(&mut m, "", &mut v2);
    assert_eq!(m.services.len(), 2);
    // cc:67 services.clear(); — the FIRST fleet ONE-member Vec clear in begin()
    assert!(ServiceModule::begin(&mut m, "", 0), "cc:68 return true");
    assert_eq!(m.services.len(), 0, "cc:67 cleared");
}

#[test]
fn r09_record_shape() {
    assert_eq!(SERVICE_API.ptype, PT_IPS_OPTION);
    assert_eq!(SERVICE_API.size, IPSAPI_SIZEOF_IPS_API);
    assert_eq!(SERVICE_API.api_version, IPSAPI_VERSION);
    assert_eq!(SERVICE_API.version, 0);
    assert_eq!(SERVICE_API.features, PLUGIN_SO_RELOAD, "cc:116 features");
    assert_eq!(SERVICE_API.options, 0, "cc:117 API_OPTIONS = 0");
    assert_eq!(SERVICE_API.name, SERVICE_S_NAME, "cc:118");
    assert_eq!(SERVICE_API.help, SERVICE_S_HELP, "cc:119");
    assert!(SERVICE_API.mod_ctor);
    assert!(SERVICE_API.mod_dtor);
    assert_eq!(SERVICE_API.opt_type, 2, "cc:123 OPT_TYPE_META");
    assert_eq!(SERVICE_API.max_per_rule, 0, "cc:124 the 19q rem posture");
    assert_eq!(SERVICE_API.protos, 0, "cc:124 PROTO_BIT__NONE");
    assert!(!SERVICE_API.pinit);
    assert!(!SERVICE_API.pterm);
    assert!(!SERVICE_API.tinit);
    assert!(!SERVICE_API.tterm);
    assert!(SERVICE_API.ctor, "cc:129 service_ctor");
    assert!(!SERVICE_API.dtor, "cc:130 nullptr");
    assert!(!SERVICE_API.verify, "cc:131 nullptr");
}

#[test]
fn r10_export_table() {
    assert_eq!(IPS_SERVICE_API_TABLE.len(), 1);
    assert!(std::ptr::eq(
        IPS_SERVICE_API_TABLE[0] as *const snort3::framework::ips_option::IpsApiRecord,
        &SERVICE_API as *const snort3::framework::ips_option::IpsApiRecord
    ));
}

#[test]
fn r11_ctor_returns_none_empty_list() {
    // the module's own list is empty -> the ctor loop pushes nothing
    let m = ServiceModule::new();
    let mut info = info();
    assert!(service_ctor(&m, &mut info).is_none(), "cc:106 return nullptr");
    assert_eq!(svc_names(&info), Vec::<String>::new(), "empty list -> no push");
}

#[test]
fn r12_add_service_pushes_siginfo() {
    // the FIRST add_service instantiator: set two services on the module, run
    // the ctor, and observe the sigInfo.services seat (the reachable seat).
    // NOTE: the "http" name carries the seeded service_extension rows
    // ["http2", "http3"] (snort_configp.rs :606), so the parse_conf.cc :299
    // fan-out adds them too — the ctor pushes http, http2, http3, ftp.
    let mut m = ServiceModule::new();
    let mut v1 = svc_value("http");
    let mut v2 = svc_value("ftp");
    ServiceModule::set(&mut m, "", &mut v1);
    ServiceModule::set(&mut m, "", &mut v2);
    let mut info = info();
    assert!(service_ctor(&m, &mut info).is_none(), "cc:106 return nullptr");
    assert_eq!(
        svc_names(&info),
        vec![
            "http".to_string(),
            "http2".to_string(),
            "http3".to_string(),
            "ftp".to_string()
        ],
        "the ctor pushed both + the http extension fan-out"
    );
}

#[test]
fn r13_add_service_dedup() {
    // the parse_conf.cc :276-:278 dedup over the reachable sigInfo.services
    // seat: a repeated (name, id) is NOT re-pushed.
    let mut m = ServiceModule::new();
    let mut v = svc_value("ftp");
    ServiceModule::set(&mut m, "", &mut v);
    let mut info = info();
    service_ctor(&m, &mut info);
    // re-run the ctor over the SAME info -> the dedup arm
    service_ctor(&m, &mut info);
    assert_eq!(
        svc_names(&info),
        vec!["ftp".to_string()],
        "the dedup arm did NOT re-push"
    );
}

#[test]
fn r14_add_service_extension_fanout() {
    // parse_conf.cc :295-:300 the service_extension fan-out: the "http" name
    // carries the seeded extension row ["http2"] (snort_configp.rs :612), so
    // the ctor adds BOTH "http" and "http2" to the reachable seat.
    let mut m = ServiceModule::new();
    let mut v = svc_value("http");
    ServiceModule::set(&mut m, "", &mut v);
    let mut info = info();
    service_ctor(&m, &mut info);
    let names = svc_names(&info);
    assert!(names.contains(&"http".to_string()), "the primary service");
    assert!(names.contains(&"http2".to_string()), "the cc:299 extension fan-out");
}

#[test]
fn r15_add_service_id_rides_unit_seat() {
    // the cc:274 proto_ref->add id allocator is NOT reachable (the unit
    // ProtocolReferenceFace), so the id rides the UNIT SnortProtocolId —
    // the cite-never-carry posture. The twin pins that the seat IS a u16 and
    // that every pushed row carries it.
    let mut m = ServiceModule::new();
    let mut v = svc_value("ftp");
    ServiceModule::set(&mut m, "", &mut v);
    let mut info = info();
    service_ctor(&m, &mut info);
    let sid: SnortProtocolId = info.otn.borrow().sigInfo.services[0].snort_protocol_id;
    assert_eq!(sid, SnortProtocolId::default(), "the id rides the UNIT seat");
}

#[test]
fn r16_add_service_static_face() {
    // the landed IpsOption::add_service static is reachable + callable over
    // the reachable seats (the ground ips_option.cc :165-:166 face).
    let mut info = info();
    IpsOption::add_service(&mut info, "telnet");
    assert_eq!(
        svc_names(&info),
        vec!["telnet".to_string()],
        "the static pushed the service"
    );
}