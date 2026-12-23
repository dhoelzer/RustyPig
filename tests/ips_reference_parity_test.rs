//! Row 20e parity twin — the FIFTEENTH body of the ips_options fleet
//! campaign. Rows 19q-20d landed the first FOURTEEN bodies; this row lands
//! ground ips_options/ips_reference.cc (141 L, md5
//! a7241126c81e69d9cf8e13dffd9a106b) ported to src/ips_options/ips_reference
//! .rs — the REFERENCE_API record, the ReferenceModule ctor + set()/begin()
//! write seats, the s_params sentinel, the export table, AND the
//! add_reference instantiator static (src/framework/ips_option.rs, ground
//! framework/ips_option.cc :162-:163 -> detection/signature.cc :79-:94).
//!
//! THE CAMPAIGN'S HEADLINE DIFFERENCE of 20e: add_reference is the FIRST
//! add_* instantiator static of the fleet and the FIRST caller of the landed
//! alert_refs accessor (snort_configp.rs :2836). The ground body early-outs
//! on !sc->alert_refs() (signature.cc :85-:86), then looks up the reference
//! registry (reference_system_lookup, :88) and adds on a miss
//! (reference_system_add, :90-:91), then pushes a ReferenceNode onto
//! otn->sigInfo.refs (:93-:94). The row's headline pins (r07/r08) drive
//! BOTH the alert_refs-OFF early-out (NO registry write, NO refs push) and
//! the alert_refs-ON write path (registry insert + refs push) over a
//! constructed IpsInfo carrying an OWNED SnortConfig (the registry lives in
//! sc.references, snort_configp.rs :487) — the 19y set_classtype posture.
//!
//! The set() calls ride the INHERENT ReferenceModule::set UFCS form (the 19r
//! method-resolution lesson — a plain m.set(...) would resolve to the
//! &self ModuleVirt trait default and silently NOT mutate); same for begin()
//! (the FIRST two-member std::string clear of the fleet, cc:65-:66). The
//! string param binds via Value::from_str (the value.rs :115 VtStr face) +
//! a local static Parameter (the 19v msg twin posture). The firsts this row
//! pins: the FIRST set() of the fleet returning FALSE on a malformed operand
//! (cc:77-:78); the FIRST two-member begin() clear; the FIRST Vec push into
//! the SigInfo.refs seat; the FIRST config-side reference-registry write.
//!
//! The ground source faces are read at RUNTIME (the runtime-read law — the
//! ground tree lives OUTSIDE the cargo tree, so the faces are read through
//! the runtime reader helper, NEVER baked with include_str! at compile
//! time; the a-c-m-d parity twin's :62 posture).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::RuleOptType;
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_reference::{
    IPS_REFERENCE_API_TABLE, PLUGIN_SO_RELOAD, REFERENCE_API, REFERENCE_S_HELP, REFERENCE_S_NAME,
    REFERENCE_S_PARAMS, ReferenceModule, mod_ctor, mod_dtor, reference_ctor,
};
use snort3::main::snort_configp::{OUTPUT_FLAG__ALERT_REFS, SnortConfig};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_reference.cc", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/detection/signature.cc", ground_base())).as_str()
}
fn otn() -> OtnHandle {
    Rc::new(RefCell::new(OptTreeNode::new()))
}

/// the runtime ground-tree reader (the a-c-m-d parity twin's house
/// posture — the ground tree lives OUTSIDE the cargo tree, so the ground
/// source faces are read at RUNTIME, NEVER baked with include_str! at
/// compile time).
fn read(p: &str) -> String {
    std::fs::read_to_string(p).expect(p)
}

/// the cc:39-:41 "~ref" param (the local static rides the &'static
/// Parameter face set_param needs — the 19v/19u twin posture).
static TILDE_REF: Parameter = Parameter {
    name: Some("~ref"),
    ptype: PtType::PtString,
    deflt: None,
};

#[test]
fn r01_landed_names_match_ground() {
    assert_eq!(REFERENCE_S_NAME, "reference"); // cc:31
    assert_eq!(
        REFERENCE_S_HELP,
        "rule option to indicate relevant attack identification system"
    ); // cc:45-:46 s_help
    assert_eq!(PLUGIN_SO_RELOAD, 0x1); // cc:114 / codec.rs :428 PLUGIN_SO_RELOAD
}

#[test]
fn r02_landed_params_string_sentinel() {
    // cc:37-:43 s_params: the "~ref" PT_STRING operand + the PT_MAX sentinel.
    assert_eq!(REFERENCE_S_PARAMS.len(), 2);
    let tilde = &REFERENCE_S_PARAMS[0];
    assert_eq!(tilde.name, Some("~ref")); // cc:39 the POSITIONAL operand
    assert_eq!(tilde.ptype, PtType::PtString); // cc:39 PT_STRING
    assert!(tilde.is_positional()); // "~"-prefixed (the 19v/20a positional posture)
    assert!(!tilde.is_wild_card()); // NOT "*"-prefixed (20c was wildcard)
    // cc:42 the sentinel row: { nullptr, PT_MAX, nullptr, nullptr, nullptr }
    let sentinel = &REFERENCE_S_PARAMS[1];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
    assert_eq!(sentinel.deflt, None);
}

#[test]
fn r03_landed_module_ctor_three_arg_face() {
    // cc:51 `ReferenceModule() : Module(s_name, s_help, s_params) { }` —
    // the THREE-arg ctor; the cc:59-:60 members default-empty.
    let m = ReferenceModule::new();
    assert_eq!(m.base().get_name(), Some(REFERENCE_S_NAME));
    assert_eq!(m.base().get_help(), Some(REFERENCE_S_HELP));
    assert_eq!(
        m.base().get_parameters().map(|p| p.len()),
        Some(2)
    );
    assert!(m.scheme.is_empty()); // cc:59 default-empty std::string
    assert!(m.id.is_empty()); // cc:60 default-empty std::string
}

#[test]
fn r04_landed_set_split_writes_scheme_id() {
    // cc:70-:84 set(): the cc:75 strchr comma-split; cc:80 scheme.assign /
    // cc:81 id = sep + 1; cc:83 return true.
    let mut m = ReferenceModule::new();
    let mut v = Value::from_str("bugtraq,12345");
    v.set_param(&TILDE_REF);
    // UFCS: the inherent (&mut self) face, NOT the &self trait default
    // (the 19r method-resolution lesson).
    assert!(ReferenceModule::set(&mut m, "", &mut v));
    assert_eq!(m.scheme, "bugtraq"); // cc:80
    assert_eq!(m.id, "12345"); // cc:81
}

#[test]
fn r05_landed_set_first_false_return() {
    // cc:77-:78 `if ( !sep or !strlen(sep + 1) ) return false;` — the
    // FIRST set() of the fleet returning FALSE. TWO legs:
    let mut m = ReferenceModule::new();
    // LEG 1: the !sep leg — no comma at all.
    let mut v = Value::from_str("noseparator");
    v.set_param(&TILDE_REF);
    assert!(!ReferenceModule::set(&mut m, "", &mut v)); // cc:78 (!sep)
    assert!(m.scheme.is_empty() && m.id.is_empty()); // NOTHING written on the reject
    // LEG 2: the !strlen(sep + 1) leg — comma present, EMPTY tail.
    let mut v2 = Value::from_str("cisco,");
    v2.set_param(&TILDE_REF);
    assert!(!ReferenceModule::set(&mut m, "", &mut v2)); // cc:78 (empty tail)
    assert!(m.scheme.is_empty() && m.id.is_empty()); // NOTHING written on the reject
}

#[test]
fn r06_landed_set_multiple_commas_first_wins() {
    // cc:75 strchr finds the FIRST comma — a multi-comma operand splits at
    // the FIRST (scheme = before, id = everything after, commas included).
    let mut m = ReferenceModule::new();
    let mut v = Value::from_str("cisco,a,b,c");
    v.set_param(&TILDE_REF);
    assert!(ReferenceModule::set(&mut m, "", &mut v));
    assert_eq!(m.scheme, "cisco"); // the bytes BEFORE the first comma
    assert_eq!(m.id, "a,b,c"); // the bytes AFTER the first comma (commas ride)
}

#[test]
fn r07_landed_begin_two_member_clear() {
    // cc:63-:68 begin(): scheme.clear(); id.clear(); return true; — the
    // FIRST TWO-member std::string clear of the fleet.
    let mut m = ReferenceModule::new();
    let mut v = Value::from_str("cisco,12345");
    v.set_param(&TILDE_REF);
    assert!(ReferenceModule::set(&mut m, "", &mut v));
    assert_eq!(m.scheme, "cisco");
    assert_eq!(m.id, "12345");
    // UFCS begin: the inherent (&mut self) face clears BOTH members.
    assert!(ReferenceModule::begin(&mut m, "", 0));
    assert!(m.scheme.is_empty()); // cc:65
    assert!(m.id.is_empty()); // cc:66
}

#[test]
fn r08_landed_add_reference_static_alert_refs_off() {
    // signature.cc :85-:86 `if ( !sc->alert_refs() ) return;` — the
    // alert_refs-OFF early-out: NO registry write, NO refs push. The FIRST
    // caller of the landed alert_refs accessor rides this leg.
    let handle = otn();
    let sc = SnortConfig::new(Some("r08"));
    assert!(!sc.alert_refs()); // output_flags default 0 -> ALERT_REFS OFF
    let mut info = IpsInfo::new(handle.clone(), Some(sc));
    // cc:103 the ctor drives add_reference through the carrier — the module
    // carries a set() operand FIRST (the ground's signature.cc :83 assert
    // legs ride: an EMPTY scheme/id would abort the debug assert in a
    // debug build; the ground ctor reads whatever set() left in the members).
    let mut m = ReferenceModule::new();
    let mut v = Value::from_str("cisco,12345");
    v.set_param(&TILDE_REF);
    assert!(ReferenceModule::set(&mut m, "", &mut v));
    assert!(reference_ctor(&m, &mut info).is_none()); // cc:104 return nullptr
    // the early-out: the registry seat stays EMPTY and the refs seat stays EMPTY
    assert!(info.sc.as_ref().unwrap().references.is_empty()); // :88-:91 NOT reached
    assert!(handle.borrow().sigInfo.refs.is_empty()); // :94 NOT reached
}

#[test]
fn r09_landed_add_reference_static_alert_refs_on() {
    // signature.cc :88-:94 with alert_refs ON: the registry lookup/add-on-
    // miss + the refs push. THE HEADLINE WRITE of 20e.
    let handle = otn();
    let mut sc = SnortConfig::new(Some("r09"));
    sc.output_flags |= OUTPUT_FLAG__ALERT_REFS; // turn alert_refs ON (snort_configp.rs :189)
    assert!(sc.alert_refs());
    let mut info = IpsInfo::new(handle.clone(), Some(sc));
    let mut m = ReferenceModule::new();
    let mut v = Value::from_str("cisco,12345");
    v.set_param(&TILDE_REF);
    assert!(ReferenceModule::set(&mut m, "", &mut v));
    // cc:103 the ctor drives add_reference through the carrier
    assert!(reference_ctor(&m, &mut info).is_none()); // cc:104
    // :88-:91 the registry now holds the "cisco" key (the FIRST writer of
    // the references seat, snort_configp.rs :487)
    assert_eq!(info.sc.as_ref().unwrap().references.len(), 1);
    assert!(info.sc.as_ref().unwrap().references.contains_key("cisco"));
    // :93-:94 the FIRST Vec push into the SigInfo.refs seat (treenodes.rs :55)
    assert_eq!(handle.borrow().sigInfo.refs.len(), 1);
    // a SECOND reference on the SAME scheme reuses the registry entry (the
    // lookup HIT leg, :88-:89) and pushes ANOTHER node (:94)
    let mut m2 = ReferenceModule::new();
    let mut v2 = Value::from_str("cisco,999");
    v2.set_param(&TILDE_REF);
    assert!(ReferenceModule::set(&mut m2, "", &mut v2));
    assert!(reference_ctor(&m2, &mut info).is_none());
    assert_eq!(info.sc.as_ref().unwrap().references.len(), 1); // STILL 1 (HIT)
    assert_eq!(handle.borrow().sigInfo.refs.len(), 2); // the SECOND push
}

#[test]
fn r10_landed_record_meta_plugin_so_reload() {
    // cc:107-:130 `static const IpsApi reference_api` — the FIFTH META
    // record; 20e RETURNS to the PLUGIN_SO_RELOAD (0x1) features slot after
    // 20d rode API_RESERVED (0).
    assert_eq!(
        REFERENCE_API.ptype,
        snort3::framework::ips_option::PT_IPS_OPTION
    );
    assert_eq!(
        REFERENCE_API.size,
        snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API
    ); // probe pin 136
    assert_eq!(
        REFERENCE_API.api_version,
        snort3::framework::ips_option::IPSAPI_VERSION
    ); // (29<<16)|4
    assert_eq!(REFERENCE_API.version, 0); // cc:113
    assert_eq!(REFERENCE_API.features, PLUGIN_SO_RELOAD); // cc:114 = 0x1 (20d rode 0)
    assert_eq!(REFERENCE_API.features, 0x1); // the PLUGIN_SO_RELOAD value
    assert_eq!(REFERENCE_API.options, 0); // cc:115 API_OPTIONS = 0
    assert_eq!(REFERENCE_API.name, REFERENCE_S_NAME); // cc:116
    assert_eq!(REFERENCE_API.help, REFERENCE_S_HELP); // cc:117
    assert!(REFERENCE_API.mod_ctor); // cc:118
    assert!(REFERENCE_API.mod_dtor); // cc:119
    assert_eq!(REFERENCE_API.opt_type, RuleOptType::OptTypeMeta as u32); // cc:121 OPT_TYPE_META
    assert_eq!(REFERENCE_API.opt_type, 2); // the META ordinal = 2
    assert_eq!(REFERENCE_API.max_per_rule, 0); // cc:122 `0,` (the 19q rem posture)
    assert_eq!(REFERENCE_API.protos, 0x000000); // cc:122 PROTO_BIT__NONE
    assert!(!REFERENCE_API.pinit && !REFERENCE_API.pterm); // cc:123-:124
    assert!(!REFERENCE_API.tinit && !REFERENCE_API.tterm); // cc:125-:126
    assert!(REFERENCE_API.ctor); // cc:127 reference_ctor (add_reference write)
    assert!(!REFERENCE_API.dtor); // cc:128 nullptr
    assert!(!REFERENCE_API.verify); // cc:129 nullptr
}

#[test]
fn r11_landed_module_ctor_presence_faces() {
    // cc:90-:93 mod_ctor / cc:95-:98 mod_dtor — the presence faces (the
    // record's mod_ctor=true / mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(REFERENCE_S_NAME));
    mod_dtor(m); // the drop face owns it; the call is a presence face
}

#[test]
fn r12_landed_export_table_shape() {
    // cc:132-:140 the export table — the BUILDING_SO arm (snort_plugins[])
    // and the #else arm (ips_reference[]) BOTH fold to the single ground-
    // shape face: the 19p IpsApiTable deviation (the trailing nullptr rides
    // the slice length). ONE entry, carrying the whole record.
    assert_eq!(IPS_REFERENCE_API_TABLE.len(), 1);
    assert!(std::ptr::eq(
        IPS_REFERENCE_API_TABLE[0] as *const snort3::framework::ips_option::IpsApiRecord,
        &REFERENCE_API as *const snort3::framework::ips_option::IpsApiRecord
    ));
}

#[test]
fn r13_landed_ground_source_faces() {
    // the runtime ground-source faces (the runtime-read law — the ground
    // tree lives OUTSIDE the cargo tree; read at RUNTIME, the a-c-m-d
    // parity twin's :62 posture).
    let g = read(ground_lit_1());
    let lines: Vec<&str> = g.lines().collect();
    assert_eq!(lines.len(), 141); // the ground body is 141 L
    // cc:31 the module name
    assert!(g.contains("#define s_name \"reference\""));
    // cc:45-:46 the help text
    assert!(g.contains("rule option to indicate relevant attack identification system"));
    // cc:39-:41 the "~ref" PT_STRING param
    assert!(g.contains("\"~ref\", Parameter::PT_STRING"));
    // cc:65-:66 the two-member begin clear
    assert!(g.contains("scheme.clear();"));
    assert!(g.contains("id.clear();"));
    // cc:75 the strchr comma-split
    assert!(g.contains("strchr(ref, ',')"));
    // cc:77-:78 the FIRST false-returning guard
    assert!(g.contains("if ( !sep or !strlen(sep + 1) )"));
    // cc:103 the add_reference ctor call
    assert!(g.contains("IpsOption::add_reference(info, m->scheme.c_str(), m->id.c_str());"));
    // cc:114 the PLUGIN_SO_RELOAD features slot
    assert!(g.contains("PLUGIN_SO_RELOAD,"));
    // cc:121-:122 the META record slots
    assert!(g.contains("OPT_TYPE_META,"));
    assert!(g.contains("0, PROTO_BIT__NONE,"));
    // cc:132-:135 the BUILDING_SO / #else export-table alternation
    assert!(g.contains("#ifdef BUILDING_SO"));
    assert!(g.contains("SO_PUBLIC const BaseApi* snort_plugins[]"));
    assert!(g.contains("const BaseApi* ips_reference[]"));
}

#[test]
fn r14_landed_census_and_default_face() {
    // the Default impl IS the ctor (clippy new_without_default); the
    // Default face equals the new() face; the ModuleVirt get_usage rides
    // the 18d landed const (cc:55-:56 DETECT), and get_profile rides the
    // base nullptr default (the ground body carries NO override).
    let d = ReferenceModule::default();
    assert_eq!(d.base().get_name(), Some(REFERENCE_S_NAME));
    assert!(d.scheme.is_empty() && d.id.is_empty());
    assert_eq!(<ReferenceModule as ModuleVirt>::get_usage(&d), 3); // cc:55-:56 DETECT = C_USAGE_DETECT
    assert!(!<ReferenceModule as ModuleVirt>::get_profile(&d)); // base nullptr face (NO override)
    // the ground registry body lives in detection/signature.cc (NOT a
    // detection/reference.cc — the modules.rs :907 comment is a stale cite):
    // the :85-:86 early-out + the :94 push are the faces 20e lands.
    let s = read(ground_lit_2());
    assert!(s.contains("if ( !sc->alert_refs() )")); // signature.cc :85
    assert!(s.contains("otn->sigInfo.refs.push_back(node);")); // signature.cc :94
    assert!(s.contains("sc->references[sys->name] = sys;")); // signature.cc :60
}