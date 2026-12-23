//! Row 20c twin — the LANDED-FACE parity twin for
//! src/ips_options/ips_metadata.cc (136 L, md5
//! d0ff8b2485aa9600fcec3de52e7848cb) -> src/ips_options/ips_metadata.rs.
//!
//! Campaign position: fleet body 13/60 — the TWELFTH body of the 61-file
//! ips_options fleet campaign (rows 19q-20b landed the first ELEVEN: rem,
//! gid, rev, sid, target, msg, priority, soid, classtype, js_data, enable,
//! pkt_data).
//!
//! The landed MetadataModule / metadata_ctor carry the ground's FIVE firsts:
//! (a) the FIRST wildcard "*" parameter of the fleet (cc:40 — every earlier
//! param rode a "~"-prefixed or named param; the landed Parameter::
//! is_wild_card face (parameter.rs :49-:51) recognizes the seat, but NO
//! landed body shipped one before this row); (b) the FIRST config-READ
//! inside a set() callback (cc:73-:74 `!match and !sc->metadata_filter.
//! empty()` + `strstr(v.get_string(), sc->metadata_filter.c_str())` over
//! snort_config.h :331) — the landed ModuleVirt::set carries NO SnortConfig,
//! so the config face rides the inherent set()'s OWN filter parameter (the
//! 20a begin/set inherent (&mut self) precedent, cd_mpls.rs :266 law);
//! (c) the FIRST CONDITIONAL otn write (cc:97-:98 `if ( m->match )
//! IpsOption::set_metadata_match(info);` — 20a's enable_ctor wrote
//! UNCONDITIONALLY); (d) the FIRST set_metadata_match static of the fleet
//! (ground ips_option.cc :152-:153 — a ONE-LINER over the otn handle, a
//! FLAG write not a SigInfo seat, allocates NOTHING); (e) the FIRST bare
//! `bool match = false;` module member written by begin() and read by the
//! option ctor (cc:60/cc:65/cc:97).
//!
//! The set() legs ride the INHERENT (&mut self) set face in UFCS form
//! (the 19r method-resolution lesson: the ModuleVirt::set &self trait
//! default would otherwise shadow the inherent &mut self write at the call
//! site). The string param binds via Value::from_str (the value.rs :115
//! VtStr face) over a local static "*" Parameter (the 19v msg-twin posture
//! — a local static rides the &'static Parameter face set_param needs).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::IpsOption;
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_metadata::{
    IPS_METADATA_API_TABLE, METADATA_API, METADATA_S_HELP, METADATA_S_NAME, METADATA_S_PARAMS,
    MetadataModule, PLUGIN_SO_RELOAD, metadata_ctor, mod_ctor, mod_dtor,
};
use snort3::main::snort_configp::SnortConfig;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_metadata.cc", ground_base())).as_str()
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

#[test]
fn r01_landed_names_match_ground() {
    assert_eq!(METADATA_S_NAME, "metadata"); // cc:32 `#define s_name "metadata"`
    assert_eq!(
        METADATA_S_HELP,
        "rule option for conveying arbitrary comma-separated name, value data within the rule text"
    ); // cc:46-:47 s_help
    assert_eq!(PLUGIN_SO_RELOAD, 0x1); // cc:110 the record's only feature bit
}

#[test]
fn r02_landed_params_first_wildcard_star() {
    // cc:38-:44 s_params: the FIRST wildcard "*" param of the fleet.
    assert_eq!(METADATA_S_PARAMS.len(), 2);
    let star = &METADATA_S_PARAMS[0];
    assert_eq!(star.name, Some("*")); // cc:40 `{"*", ...}`
    assert_eq!(star.ptype, PtType::PtString); // cc:40 PT_STRING
    assert!(star.is_wild_card()); // parameter.rs :49-:51 the landed wildcard face
    // cc:43 the sentinel row: { nullptr, PT_MAX, nullptr, nullptr, nullptr }
    let sentinel = &METADATA_S_PARAMS[1];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
    assert_eq!(sentinel.deflt, None);
}

#[test]
fn r03_landed_module_ctor_three_arg_face() {
    // cc:52 `MetadataModule() : Module(s_name, s_help, s_params) { }` — the
    // THREE-arg ctor (the 20a enable shape; cc:60 `bool match = false;`).
    let m = MetadataModule::new();
    assert_eq!(m.base().get_name(), Some(METADATA_S_NAME));
    assert_eq!(m.base().get_help(), Some(METADATA_S_HELP));
    assert_eq!(m.base().get_parameters().map(|p| p.len()), Some(2));
    assert!(!m.matched); // cc:60 `= false`
    // the ModuleVirt usage leg (cc:57-:58 DETECT = C_USAGE_DETECT = 3)
    assert_eq!(MetadataModule::get_usage(&m), 3);
}

#[test]
fn r04_landed_begin_forces_false() {
    // cc:63-:67 `bool MetadataModule::begin(...) { match = false; return
    // true; }` — the SECOND begin() override of the fleet (after 20a):
    // forces the member FALSE (re-asserting the cc:60 default; 20a's begin
    // forced YES over a "yes" default).
    let mut m = MetadataModule::new();
    m.matched = true; // dirty the seat first
    assert!(MetadataModule::begin(&mut m, "", 0)); // UFCS law (19r precedent)
    assert!(!m.matched); // cc:65 `match = false;`
}

#[test]
fn r05_landed_set_substring_match_writes_member() {
    // cc:69-:77 `bool MetadataModule::set(const char*, Value& v,
    // SnortConfig* sc) { assert(v.is("*")); if ( !match and
    // !sc->metadata_filter.empty() ) match = strstr(...) != nullptr;
    // return true; }` — the FIRST config-READ inside a set() of the fleet.
    // The config face rides the inherent set()'s filter parameter.
    static STAR: Parameter =
        Parameter { name: Some("*"), ptype: PtType::PtString, deflt: None };
    let mut v = Value::from_str("user=alice,role=admin,dept=eng");
    v.set_param(&STAR);
    assert!(v.is("*")); // cc:71 assert(v.is("*"))

    let mut m = MetadataModule::new();
    // filter present + value contains it -> match TRUE
    assert!(MetadataModule::set(&mut m, "*", &mut v, "role=admin"));
    assert!(m.matched); // cc:74 strstr != nullptr
    // filter present + value does NOT contain it -> match stays FALSE
    let mut m2 = MetadataModule::new();
    assert!(MetadataModule::set(&mut m2, "*", &mut v, "nomatch"));
    assert!(!m2.matched);
    // filter EMPTY (cc:73 `!sc->metadata_filter.empty()` gate) -> no write
    let mut m3 = MetadataModule::new();
    assert!(MetadataModule::set(&mut m3, "*", &mut v, ""));
    assert!(!m3.matched); // the empty-filter leg never writes
}

#[test]
fn r06_landed_set_once_matched_no_rewrite() {
    // cc:73 the `!match and ...` guard: once matched, a LATER set() leg
    // NEVER re-writes the member (the ground short-circuits on !match).
    static STAR: Parameter =
        Parameter { name: Some("*"), ptype: PtType::PtString, deflt: None };
    let mut v1 = Value::from_str("role=admin");
    v1.set_param(&STAR);
    let mut v2 = Value::from_str("role=guest");
    v2.set_param(&STAR);

    let mut m = MetadataModule::new();
    assert!(MetadataModule::set(&mut m, "*", &mut v1, "admin"));
    assert!(m.matched);
    // the second leg would NOT match, but the !match guard keeps it TRUE
    assert!(MetadataModule::set(&mut m, "*", &mut v2, "admin"));
    assert!(m.matched);
}

#[test]
fn r07_landed_metadata_ctor_conditional_write() {
    // cc:93-:101 `static IpsOption* metadata_ctor(Module* p, IpsInfo& info)
    // { const MetadataModule* m = ...; if ( m->match )
    // IpsOption::set_metadata_match(info); return nullptr; }` — the FIRST
    // CONDITIONAL otn write: match TRUE -> the otn META_MATCH flag rides;
    // match FALSE -> the flag NEVER rides.
    // arm 1: match TRUE
    let handle = otn();
    let mut i = IpsInfo::new(handle.clone(), Some(SnortConfig::new(Some("r07"))));
    let mut m = MetadataModule::new();
    m.matched = true;
    assert!(metadata_ctor(&m, &mut i).is_none()); // cc:100 `return nullptr;`
    assert!(handle.borrow().metadata_matched()); // treenodes.rs :391-:393
    assert!(handle.borrow().flags & OptTreeNode::META_MATCH != 0); // the 0x08 flag
    // arm 2: match FALSE
    let handle2 = otn();
    let mut i2 = IpsInfo::new(handle2.clone(), None);
    let m2 = MetadataModule::new();
    assert!(!m2.matched);
    assert!(metadata_ctor(&m2, &mut i2).is_none());
    assert!(!handle2.borrow().metadata_matched()); // the conditional never fired
    assert_eq!(handle2.borrow().flags, 0); // the flag seat untouched
}

#[test]
fn r08_landed_set_metadata_match_static_pure_otn_write() {
    // ground ips_option.cc :152-:153 `void IpsOption::set_metadata_match(
    // IpsInfo& info) { info.otn->set_metadata_match(); }` — the FIRST
    // set_* static that writes a FLAG (not a SigInfo seat) and allocates
    // NOTHING (treenodes.h :240-:241 `flags |= META_MATCH;` over the :174
    // `static constexpr Flag META_MATCH = 0x08;` seat).
    let handle = otn();
    let mut i = IpsInfo::new(handle.clone(), None);
    assert_eq!(handle.borrow().flags, 0);
    IpsOption::set_metadata_match(&mut i);
    assert!(handle.borrow().metadata_matched());
    assert_eq!(handle.borrow().flags, OptTreeNode::META_MATCH); // exactly 0x08
    // the sc seat is untouched by the static (it allocates NOTHING)
    assert!(i.sc.is_none());
}

#[test]
fn r09_landed_record_meta_shape() {
    // cc:103-:126 `static const IpsApi metadata_api` — the THIRTEENTH
    // IpsApiRecord instance and the SECOND META record after 20a.
    assert_eq!(METADATA_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(METADATA_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API); // probe pin 136
    assert_eq!(
        METADATA_API.api_version,
        snort3::framework::ips_option::IPSAPI_VERSION
    ); // (29<<16)|4
    assert_eq!(METADATA_API.version, 0); // cc:109
    assert_eq!(METADATA_API.features, PLUGIN_SO_RELOAD); // cc:110
    assert_eq!(METADATA_API.options, 0); // cc:111 API_OPTIONS = 0
    assert_eq!(METADATA_API.name, METADATA_S_NAME); // cc:112
    assert_eq!(METADATA_API.help, METADATA_S_HELP); // cc:113
    assert!(METADATA_API.mod_ctor); // cc:114
    assert!(METADATA_API.mod_dtor); // cc:115
    assert_eq!(METADATA_API.opt_type, 2); // cc:117 OPT_TYPE_META = 2
    assert_eq!(METADATA_API.max_per_rule, 0); // cc:118 `0,` (20a rode 1)
    assert_eq!(METADATA_API.protos, 0x000000); // cc:118 PROTO_BIT__NONE
    assert!(!METADATA_API.pinit && !METADATA_API.pterm); // cc:119-:120
    assert!(!METADATA_API.tinit && !METADATA_API.tterm); // cc:121-:122
    assert!(METADATA_API.ctor); // cc:123 metadata_ctor
    assert!(!METADATA_API.dtor); // cc:124 nullptr
    assert!(!METADATA_API.verify); // cc:125 nullptr
}

#[test]
fn r10_landed_module_ctor_presence_faces() {
    // cc:83-:86 mod_ctor / cc:88-:91 mod_dtor — the 19p seam presence
    // faces (nothing calls through a fn pointer; the record slots ride).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(METADATA_S_NAME));
    mod_dtor(m); // the drop presence seat (the Rust drop owns it)
}

#[test]
fn r11_landed_export_table_shape() {
    // cc:128-:136 the export table ips_metadata[] = { &metadata_api.base,
    // nullptr } — the 19p IpsApiTable face (the trailing nullptr rides the
    // slice length).
    assert_eq!(IPS_METADATA_API_TABLE.len(), 1);
    assert_eq!(IPS_METADATA_API_TABLE[0].name, METADATA_S_NAME);
}

#[test]
fn r12_landed_ground_source_faces() {
    // the ground source faces the record/ctor reference (the 19r-20b twin
    // posture — pin the ground cite strings). The ground tree lives at
    // /opt/data/snort3-src (the authority @ fe29cbe7403a), read at RUNTIME
    // (the a-c-m-d parity twin's :43 posture).
    let src = read(ground_lit_1());
    // cc:40 the wildcard param (the FIRST "*" param of the fleet)
    assert!(src.contains(r#""*","#));
    // cc:73-:74 the config-read leg (the FIRST config-READ inside a set())
    assert!(src.contains("sc->metadata_filter.empty()"));
    assert!(src.contains("strstr(v.get_string(), sc->metadata_filter.c_str())"));
    // cc:97-:98 the conditional otn write
    assert!(src.contains("if ( m->match )"));
    assert!(src.contains("IpsOption::set_metadata_match(info);"));
    // cc:100 the nullptr ctor return
    assert!(src.contains("return nullptr;"));
    // cc:117-:118 the META record + zero max_per_rule + named PROTO_BIT__NONE
    assert!(src.contains("OPT_TYPE_META,"));
    assert!(src.contains("0, PROTO_BIT__NONE,"));
    // cc:124 the null dtor
    assert!(src.contains("metadata_ctor,"));
}

#[test]
fn r13_landed_config_filter_face_landed_owner() {
    // the cc:27 `#include "main/snort_config.h"` face: SnortConfig::
    // metadata_filter IS landed (snort_configp.rs :473 `pub
    // metadata_filter: String, // h :331`), even though the set() leg
    // takes the filter STRING directly (the config-owner posture).
    let sc = SnortConfig::new(Some("r13"));
    assert!(sc.metadata_filter.is_empty()); // the default empty filter
    // the landed field is a String (h :331 std::string seat)
    let _: &String = &sc.metadata_filter;
}

#[test]
fn r14_landed_census_and_default_face() {
    // the fleet census face: metadata is body 13/60 (the TWELFTH body of
    // rows 19q-20b's ELEVEN).
    assert_eq!(METADATA_S_NAME.len(), "metadata".len());
    // the Default impl IS the cc:52 ctor (the clippy new_without_default
    // house posture).
    let d = MetadataModule::default();
    assert!(!d.matched);
    assert_eq!(d.base().get_name(), Some(METADATA_S_NAME));
    // the metadata_matched() read face (treenodes.rs :391-:393) over a
    // clean node: false
    let h = otn();
    assert!(!h.borrow().metadata_matched());
}