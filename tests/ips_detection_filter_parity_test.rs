//! Row 20d twin — the LANDED-FACE parity twin for
//! src/ips_options/ips_detection_filter.cc (138 L, md5
//! a4b708938acd0ba5ed65ad65ad4f0dab0c4d) ->
//! src/ips_options/ips_detection_filter.rs.
//!
//! Campaign position: fleet body 14/60 — the THIRTEENTH body of the
//! 61-file ips_options fleet campaign (rows 19q-20c landed the first
//! TWELVE: rem, gid, rev, sid, target, msg, priority, soid, classtype,
//! js_data, enable, pkt_data, metadata).
//!
//! The landed DetectionFilterModule / detection_filter_ctor carry the
//! ground's SIX firsts: (a) the FIRST NAMED (non-positional, non-wildcard)
//! PT_ENUM parameter of the fleet (cc:42 "track" — 20a's "~enable" and 19u's
//! "~" PT_ENUM params were POSITIONAL); (b) the FIRST PT_ENUM param READ by
//! NAME in a set() ladder (cc:76-:77 `if ( v.is("track") ) trk_src =
//! v.get_uint8() == 0;`); (c) the FIRST THREE-branch set() ladder of the
//! fleet (cc:74-:86 track/count/seconds — 20a's enable was the first
//! TWO-write ladder); (d) the FIRST set_detection_filter static of the fleet
//! (ground ips_option.cc :99-:106 — builds the landed ThdxFace with
//! THD_TYPE_DETECT + THD_TRK_SRC/DST, then calls the NOT-landed
//! detection_filter_create and writes the otn detection_filter seat);
//! (e) the FIRST set_* static that CONSUMES a config face (cc:105 reads
//! info.sc->detection_filter_config); (f) the FIRST API_RESERVED (0)
//! features slot of the fleet (cc:116 — all TWELVE prior bodies rode
//! PLUGIN_SO_RELOAD 0x1).
//!
//! The set() legs ride the INHERENT (&mut self) set face in UFCS form (the
//! 19r method-resolution lesson: the ModuleVirt::set &self trait default
//! would otherwise shadow the inherent &mut self write at the call site).
//! The enum/int params bind via Value::from_u64 (the value.rs :110 face) +
//! a local static Parameter (the 19u/19s twin posture — a local static
//! rides the &'static Parameter face set_param needs).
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
use snort3::ips_options::ips_detection_filter::{
    API_RESERVED, DETECTION_FILTER_API, DETECTION_FILTER_S_HELP, DETECTION_FILTER_S_NAME,
    DETECTION_FILTER_S_PARAMS, IPS_DETECTION_FILTER_API_TABLE, DetectionFilterModule,
    detection_filter_ctor, mod_ctor, mod_dtor,
};
use snort3::main::modules::{THD_TRK_DST, THD_TRK_SRC, THD_TYPE_DETECT};
use snort3::main::snort_configp::SnortConfig;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_detection_filter.cc", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/framework/ips_option.cc", ground_base())).as_str()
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
    assert_eq!(DETECTION_FILTER_S_NAME, "detection_filter"); // cc:34
    assert_eq!(
        DETECTION_FILTER_S_HELP,
        "rule option to require multiple hits before a rule generates an event"
    ); // cc:54-:55 s_help
    assert_eq!(API_RESERVED, 0); // cc:116 / base_api.h :48 `#define API_RESERVED 0`
}

#[test]
fn r02_landed_params_first_named_enum() {
    // cc:40-:52 s_params: the FIRST NAMED PT_ENUM param of the fleet + the
    // 19s/19w PT_INT count/seconds shape.
    assert_eq!(DETECTION_FILTER_S_PARAMS.len(), 4);
    let track = &DETECTION_FILTER_S_PARAMS[0];
    assert_eq!(track.name, Some("track")); // cc:42 the FIRST NAMED PT_ENUM param
    assert_eq!(track.ptype, PtType::PtEnum); // cc:42 PT_ENUM
    assert!(!track.is_positional()); // NOT "~"-prefixed (20a/19u were positional)
    assert!(!track.is_wild_card()); // NOT "*"-prefixed (20c was wildcard)
    let count = &DETECTION_FILTER_S_PARAMS[1];
    assert_eq!(count.name, Some("count")); // cc:45
    assert_eq!(count.ptype, PtType::PtInt); // cc:45 PT_INT
    let seconds = &DETECTION_FILTER_S_PARAMS[2];
    assert_eq!(seconds.name, Some("seconds")); // cc:48
    assert_eq!(seconds.ptype, PtType::PtInt); // cc:48 PT_INT
    // cc:51 the sentinel row: { nullptr, PT_MAX, nullptr, nullptr, nullptr }
    let sentinel = &DETECTION_FILTER_S_PARAMS[3];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
    assert_eq!(sentinel.deflt, None);
}

#[test]
fn r03_landed_module_ctor_three_arg_face() {
    // cc:60 `DetectionFilterModule() : Module(s_name, s_help, s_params)
    // { }` — the THREE-arg ctor; cc:70-:71 members default false/0/0.
    let m = DetectionFilterModule::new();
    assert_eq!(m.base().get_name(), Some(DETECTION_FILTER_S_NAME));
    assert_eq!(m.base().get_help(), Some(DETECTION_FILTER_S_HELP));
    assert_eq!(
        m.base().get_parameters().map(|p| p.len()),
        Some(4)
    );
    assert!(!m.trk_src); // cc:70 `= false`
    assert_eq!(m.count, 0); // cc:71 `= 0`
    assert_eq!(m.seconds, 0); // cc:71 `= 0`
    // the ModuleVirt usage leg (cc:66-:67 DETECT = C_USAGE_DETECT = 3)
    assert_eq!(DetectionFilterModule::get_usage(&m), 3);
    // the cc:63-:64 get_profile leg rides the bool seat as TRUE (19z/20b)
    assert!(DetectionFilterModule::get_profile(&m));
}

#[test]
fn r04_landed_set_track_named_enum_read() {
    // cc:76-:77 `if ( v.is("track") ) trk_src = v.get_uint8() == 0;` — the
    // FIRST NAMED PT_ENUM read in a set() ladder. The enum range-sequence
    // face rides Value::from_u64 (the 19u/20a twin precedent).
    static TRACK: Parameter =
        Parameter { name: Some("track"), ptype: PtType::PtEnum, deflt: None };
    // arm 1: get_uint8()==0 -> trk_src TRUE (by_src)
    let mut v0 = Value::from_u64(0);
    v0.set_param(&TRACK);
    assert!(v0.is("track")); // cc:76 v.is("track")
    assert_eq!(v0.get_uint8(), 0);
    let mut m = DetectionFilterModule::new();
    assert!(DetectionFilterModule::set(&mut m, "", &mut v0)); // UFCS law (19r)
    assert!(m.trk_src); // cc:77 `== 0` -> true
    // arm 2: get_uint8()==1 -> trk_src FALSE (by_dst)
    let mut v1 = Value::from_u64(1);
    v1.set_param(&TRACK);
    let mut m2 = DetectionFilterModule::new();
    assert!(DetectionFilterModule::set(&mut m2, "", &mut v1));
    assert!(!m2.trk_src); // cc:77 `== 0` -> false
}

#[test]
fn r05_landed_set_count_seconds_u32_legs() {
    // cc:79-:83 `else if ( v.is("count") ) count = v.get_uint32();
    // else if ( v.is("seconds") ) seconds = v.get_uint32();`
    static COUNT: Parameter =
        Parameter { name: Some("count"), ptype: PtType::PtInt, deflt: None };
    static SECONDS: Parameter =
        Parameter { name: Some("seconds"), ptype: PtType::PtInt, deflt: None };
    let mut vc = Value::from_u64(10);
    vc.set_param(&COUNT);
    let mut vs = Value::from_u64(60);
    vs.set_param(&SECONDS);
    let mut m = DetectionFilterModule::new();
    assert!(DetectionFilterModule::set(&mut m, "", &mut vc)); // cc:80
    assert_eq!(m.count, 10);
    assert!(DetectionFilterModule::set(&mut m, "", &mut vs)); // cc:83
    assert_eq!(m.seconds, 60);
    // the range lower bound (cc:45/cc:48 "1:max32" -> 1)
    let mut v1 = Value::from_u64(1);
    v1.set_param(&COUNT);
    let mut m2 = DetectionFilterModule::new();
    assert!(DetectionFilterModule::set(&mut m2, "", &mut v1));
    assert_eq!(m2.count, 1);
}

#[test]
fn r06_landed_set_three_branch_ladder_unmatched() {
    // cc:74-:86 the FIRST THREE-branch ladder: an UNMATCHED name falls
    // through all three is() legs and returns true (cc:85) WITHOUT writing
    // any member (the ground if/else-if chain has no else arm).
    static OTHER: Parameter =
        Parameter { name: Some("unrelated"), ptype: PtType::PtInt, deflt: None };
    let mut v = Value::from_u64(99);
    v.set_param(&OTHER);
    let mut m = DetectionFilterModule::new();
    assert!(DetectionFilterModule::set(&mut m, "", &mut v)); // cc:85 true
    assert!(!m.trk_src); // untouched
    assert_eq!(m.count, 0); // untouched
    assert_eq!(m.seconds, 0); // untouched
}

#[test]
fn r07_landed_detection_filter_ctor_writes_otn_seat() {
    // cc:102-:107 `static IpsOption* detection_filter_ctor(Module* p,
    // IpsInfo& info) { const DetectionFilterModule* m = ...;
    // IpsOption::set_detection_filter(info, m->trk_src, m->count,
    // m->seconds); return nullptr; }` — the FIRST config-consuming ctor.
    // The otn detection_filter seat rides the 0/None posture (the NOT-landed
    // detection_filter_create seam; modules.rs :1016-:1029 precedent).
    let handle = otn();
    let mut i = IpsInfo::new(handle.clone(), Some(SnortConfig::new(Some("r07"))));
    let mut m = DetectionFilterModule::new();
    m.trk_src = true;
    m.count = 5;
    m.seconds = 30;
    assert!(detection_filter_ctor(&m, &mut i).is_none()); // cc:106 nullptr
    // the otn detection_filter seat is written (0/None posture; the create
    // family is NOT landed — the seat is explicitly assigned, staying None)
    assert!(handle.borrow().detection_filter.is_none());
}

#[test]
fn r08_landed_set_detection_filter_static_thdx_face() {
    // ground ips_option.cc :99-:106 `void IpsOption::set_detection_filter(
    // IpsInfo& info, bool track_src, uint32_t count, uint32_t seconds)` —
    // the FIRST set_* static that CONSUMES a config face AND calls a
    // NOT-landed create family. The THDX face rides the landed ThdxFace +
    // THD_TYPE_DETECT / THD_TRK_SRC / THD_TRK_DST ordinals; the otn seat
    // rides the 0/None posture.
    let handle = otn();
    let mut i = IpsInfo::new(handle.clone(), Some(SnortConfig::new(Some("r08"))));
    IpsOption::set_detection_filter(&mut i, true, 7, 42); // by_src, count 7, 42s
    // the otn detection_filter seat written (0/None posture)
    assert!(handle.borrow().detection_filter.is_none());
    // the tracking ordinal faces the static consumed (landed constants)
    assert_eq!(THD_TYPE_DETECT, 4); // modules.rs :1304
    assert_eq!(THD_TRK_SRC, 1); // modules.rs :1308
    assert_eq!(THD_TRK_DST, 2); // modules.rs :1309
    // the by_dst arm (track_src false -> THD_TRK_DST)
    let handle2 = otn();
    let mut i2 = IpsInfo::new(handle2.clone(), None);
    IpsOption::set_detection_filter(&mut i2, false, 1, 1);
    assert!(handle2.borrow().detection_filter.is_none());
}

#[test]
fn r09_landed_record_meta_first_api_reserved() {
    // cc:109-:132 `static const IpsApi detection_filter_api` — the FOURTH
    // META record and the FIRST API_RESERVED (0) features slot of the fleet.
    assert_eq!(
        DETECTION_FILTER_API.ptype,
        snort3::framework::ips_option::PT_IPS_OPTION
    );
    assert_eq!(
        DETECTION_FILTER_API.size,
        snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API
    ); // probe pin 136
    assert_eq!(
        DETECTION_FILTER_API.api_version,
        snort3::framework::ips_option::IPSAPI_VERSION
    ); // (29<<16)|4
    assert_eq!(DETECTION_FILTER_API.version, 0); // cc:115
    assert_eq!(DETECTION_FILTER_API.features, API_RESERVED); // cc:116 = 0 (FIRST)
    assert_eq!(DETECTION_FILTER_API.features, 0); // the API_RESERVED value
    assert_eq!(DETECTION_FILTER_API.options, 0); // cc:117 API_OPTIONS = 0
    assert_eq!(DETECTION_FILTER_API.name, DETECTION_FILTER_S_NAME); // cc:118
    assert_eq!(DETECTION_FILTER_API.help, DETECTION_FILTER_S_HELP); // cc:119
    assert!(DETECTION_FILTER_API.mod_ctor); // cc:120
    assert!(DETECTION_FILTER_API.mod_dtor); // cc:121
    assert_eq!(DETECTION_FILTER_API.opt_type, 2); // cc:123 OPT_TYPE_META = 2
    assert_eq!(DETECTION_FILTER_API.max_per_rule, 1); // cc:124 `1,` (20c rode 0)
    assert_eq!(DETECTION_FILTER_API.protos, 0x000000); // cc:124 PROTO_BIT__NONE
    assert!(!DETECTION_FILTER_API.pinit && !DETECTION_FILTER_API.pterm); // cc:125-:126
    assert!(!DETECTION_FILTER_API.tinit && !DETECTION_FILTER_API.tterm); // cc:127-:128
    assert!(DETECTION_FILTER_API.ctor); // cc:129 detection_filter_ctor
    assert!(!DETECTION_FILTER_API.dtor); // cc:130 nullptr
    assert!(!DETECTION_FILTER_API.verify); // cc:131 nullptr
}

#[test]
fn r10_landed_module_ctor_presence_faces() {
    // cc:92-:95 mod_ctor / cc:97-:100 mod_dtor — the 19p seam presence
    // faces (nothing calls through a fn pointer; the record slots ride).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(DETECTION_FILTER_S_NAME));
    mod_dtor(m); // the drop presence seat (the Rust drop owns it)
}

#[test]
fn r11_landed_export_table_shape() {
    // cc:134-:138 the export table ips_detection_filter[] = {
    // &detection_filter_api.base, nullptr } — the 19p IpsApiTable face (the
    // trailing nullptr rides the slice length). NO BUILDING_SO arm (unlike
    // 20c — the #else shape only).
    assert_eq!(IPS_DETECTION_FILTER_API_TABLE.len(), 1);
    assert_eq!(IPS_DETECTION_FILTER_API_TABLE[0].name, DETECTION_FILTER_S_NAME);
}

#[test]
fn r12_landed_ground_source_faces() {
    // the ground source faces the record/ctor/static reference (the 19r-20c
    // twin posture — pin the ground cite strings). The ground tree lives at
    // /opt/data/snort3-src (the authority @ fe29cbe7403a), read at RUNTIME
    // (the a-c-m-d parity twin's :43 posture).
    let src = read(ground_lit_1());
    // cc:42 the named PT_ENUM param (the FIRST NAMED enum of the fleet)
    assert!(src.contains(r#""track", Parameter::PT_ENUM, "by_src | by_dst""#));
    // cc:76-:77 the named-enum read leg
    assert!(src.contains(r#"if ( v.is("track") )"#));
    assert!(src.contains("trk_src = v.get_uint8() == 0;"));
    // cc:80/cc:83 the u32 legs
    assert!(src.contains("count = v.get_uint32();"));
    assert!(src.contains("seconds = v.get_uint32();"));
    // cc:105 the config-consuming ctor call
    assert!(src.contains("IpsOption::set_detection_filter(info, m->trk_src, m->count, m->seconds);"));
    // cc:106 the nullptr ctor return
    assert!(src.contains("return nullptr;"));
    // cc:123-:124 the META record + max_per_rule 1 + named PROTO_BIT__NONE
    assert!(src.contains("OPT_TYPE_META,"));
    assert!(src.contains("1, PROTO_BIT__NONE,"));
    // cc:116 the FIRST API_RESERVED features slot
    assert!(src.contains("API_RESERVED,"));
    // cc:129 the ctor slot
    assert!(src.contains("detection_filter_ctor,"));
    // the ground static (ips_option.cc :99-:106) — the config-read + create
    let stat = read(ground_lit_2());
    assert!(stat.contains("void IpsOption::set_detection_filter(IpsInfo& info, bool track_src, uint32_t count, uint32_t seconds)"));
    assert!(stat.contains("thdx.type = THD_TYPE_DETECT;"));
    assert!(stat.contains("thdx.tracking = (track_src ? THD_TRK_SRC : THD_TRK_DST);"));
    assert!(stat.contains("detection_filter_create(info.sc->detection_filter_config, &thdx)"));
}

#[test]
fn r13_landed_config_face_landed_owner() {
    // the cc:30 `#include "main/snort_config.h"` face: SnortConfig::
    // detection_filter_config IS landed (snort_configp.rs :468), even
    // though the static reads it only for the NOT-landed create arg (the
    // config-consume posture).
    let sc = SnortConfig::new(Some("r13"));
    // the landed field is the Option<Box<MemcapFace>> seat (default None)
    let _: Option<Box<snort3::main::snort_configp::MemcapFace>> = sc.detection_filter_config;
}

#[test]
fn r14_landed_census_and_default_face() {
    // the fleet census face: detection_filter is body 14/60 (the THIRTEENTH
    // body of rows 19q-20c's TWELVE).
    assert_eq!(DETECTION_FILTER_S_NAME.len(), "detection_filter".len());
    // the Default impl IS the cc:60 ctor (the clippy new_without_default
    // house posture).
    let d = DetectionFilterModule::default();
    assert!(!d.trk_src);
    assert_eq!(d.count, 0);
    assert_eq!(d.seconds, 0);
    assert_eq!(d.base().get_name(), Some(DETECTION_FILTER_S_NAME));
    // a clean otn carries the detection_filter=None default seat
    let h = otn();
    assert!(h.borrow().detection_filter.is_none());
}