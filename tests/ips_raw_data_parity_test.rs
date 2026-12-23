//! Parity twin of the row-23 raw_data landing — the port of snort3
//! src/ips_options/ips_raw_data.cc (132 L, md5
//! e9abdcaf2786ddad614668dde9e866bd) pinned against the landed module
//! src/ips_options/ips_raw_data.rs + the ground text (runtime-read through
//! the 21c/22 posture — never include_str! of the ground).
//!
//! The row-23 claims this twin pins:
//!  * the SIMPLEST eval of the fleet (cc:47-:53): a single unconditional
//!    c.set(s_name, p->data, p->dsize) (cc:51) + return MATCH (cc:52) — no
//!    gate, no branch. 19z js_data / 21b file_data gate on NO_MATCH; 20b
//!    pkt_data carries the two-leg reset; raw_data carries neither.
//!  * the only eval whose c.set argument is the packet's OWN payload pointer
//!    directly (cc:51 p->data, packet.h :165) with its own length (p->dsize,
//!    packet.h :166 uint16_t) — NOT a reset-derived buffer (20b), NOT a
//!    gadget inspection buffer (19z), NOT reassembled file data (21b).
//!  * the only CAT_SET_RAW body that does NOT override get_pdu_section (the
//!    ground count is 0 here vs 1 for js_data/file_data/pkt_data).
//!  * the DETECTION record seat (cc:112 OPT_TYPE_DETECTION, cc:113 `0, 0,`
//!    max_per_rule/protos pair) — the record seat and get_usage() AGREE here
//!    (both DETECT), unlike row 22's META/DETECT split.
//!  * the GROUND ARTIFACT: the cc:18 author comment reads "ips_priority.cc
//!    author Russ Combs" — a copy-paste carry-over; pinned as recorded.
//!
//! NO ordinal FIRST is claimed for row 23: CAT_SET_RAW (cc:41-:42), the zero
//! proto mask (cc:113) and the non-null dtor (cc:93-:96) ALL landed at 20b
//! pkt_data (the claim-audit law, row 22). The genuine distinctions above are
//! non-ordinal.
//!
//! Test-carrying convention: the landed module carries ZERO in-module tests;
//! this twin carries the row's #[test] faces.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{CursorActionType, EvalStatus, IpsApiRecord};
use snort3::framework::module::ModuleVirt;
use snort3::ips_options::ips_raw_data::{
    IPS_RAW_DATA_API_TABLE, PLUGIN_SO_RELOAD, RAW_DATA_API, RAW_DATA_S_HELP, RAW_DATA_S_NAME,
    RawDataEvalReadFace, RawDataModule, RawDataOption, mod_ctor, mod_dtor, raw_data_ctor,
    raw_data_dtor,
};
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};

// ---- the ground-text read face (the 21c/22 posture — runtime-read, never
//      include_str! of the ground) ----

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

fn ground(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", SRC())).expect("ground face unreadable")
}

// ---- r01: the ground body provenance (the row-23 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_raw_data.cc — 132 L, md5
    // e9abdcaf2786ddad614668dde9e866bd. Pin the identity faces the ground
    // text carries (cc:18 the author artifact, cc:32 s_name, cc:36 the
    // option class, cc:62 the module class, cc:98 the record, cc:126 the
    // export).
    let rd = ground("ips_options/ips_raw_data.cc");
    assert!(rd.contains("class RawDataOption : public IpsOption")); // cc:36
    assert!(rd.contains("class RawDataModule : public Module")); // cc:62
    assert!(rd.contains("#define s_name \"raw_data\"")); // cc:32
    assert!(rd.contains("static const IpsApi raw_data_api")); // cc:98
    assert!(rd.contains("const BaseApi* ips_raw_data[]")); // cc:126
    assert!(rd.contains("RawDataOption::eval(Cursor& c, Packet* p)")); // cc:47

    // THE GROUND ARTIFACT (cc:18): the author comment reads "ips_priority.cc
    // author Russ Combs" — a copy-paste carry-over from the 19w priority run.
    // Recorded, NOT corrected (the ground is the authority).
    assert!(rd.contains("// ips_priority.cc author Russ Combs"));
    assert!(rd.contains("// Copyright (C) 2014-2026 Cisco and/or its affiliates. All rights reserved.")); // cc:2
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:32 `#define s_name "raw_data"` + cc:59-:60 the MULTI-LINE
    // `#define s_help \` + `"rule option to set the detection cursor to the
    // raw packet data"` (the 19q-22 multi-line #define posture — the macro
    // NAME line and the string line are asserted SEPARATELY, never as one).
    let rd = ground("ips_options/ips_raw_data.cc");
    assert!(rd.contains("#define s_name \"raw_data\""));
    assert!(rd.contains("#define s_help")); // cc:59 the macro-name line (#define s_help + backslash)
    assert!(rd.contains("\"rule option to set the detection cursor to the raw packet data\"")); // cc:60 the string line

    assert_eq!(RAW_DATA_S_NAME, "raw_data");
    assert_eq!(RAW_DATA_S_HELP, "rule option to set the detection cursor to the raw packet data");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_raw_data_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:93-:96 `raw_data_dtor,`); everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:100-:120).
    assert!(RAW_DATA_API.mod_ctor && RAW_DATA_API.mod_dtor); // cc:109-:110
    assert!(RAW_DATA_API.ctor); // cc:118 raw_data_ctor (real option-object ctor)
    assert!(RAW_DATA_API.dtor); // cc:119 raw_data_dtor
    assert!(!(RAW_DATA_API.pinit || RAW_DATA_API.pterm || RAW_DATA_API.tinit || RAW_DATA_API.tterm)); // cc:114-:117
    assert!(!RAW_DATA_API.verify); // cc:120
}

// ---- r04: the PARAMETER-LESS module face (the 20a/19z posture) ----

#[test]
fn r04_landed_raw_data_module_no_params() {
    // cc:65 `RawDataModule() : Module(s_name, s_help) { }` — the
    // PARAMETER-LESS module (the 20a enable / 19z js_data shape). The landed
    // parameter-less Module::new (module.rs :309) funnels through init(),
    // which installs the null_params sentinel (module.cc :59 `params =
    // null_params;` — module.rs :304 `Some(&NULL_PARAMS)`), so
    // get_parameters is Some(NULL_PARAMS) — the one-identity null sentinel,
    // NOT a None and NOT a real table.
    let m = RawDataModule::new();
    let base = m.base();
    let landed = base.get_parameters().expect("null_params sentinel present");
    assert_eq!(landed.len(), 1); // the single null sentinel row
    assert_eq!(landed[0].name, None); // null_params name=nullptr
    assert_eq!(landed[0].ptype, snort3::framework::parameter::Type::PtMax); // PT_MAX sentinel
    assert!(std::ptr::eq(landed.as_ptr(), snort3::framework::module::NULL_PARAMS.as_ptr()));
}

// ---- r05: the landed module ctor face ----

#[test]
fn r05_landed_raw_data_module_ctor() {
    // cc:65-:72 `class RawDataModule : public Module` over the
    // parameter-less `Module(s_name, s_help)` (cc:65).
    let m = RawDataModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(RAW_DATA_S_NAME)); // cc:65 s_name
    assert_eq!(base.get_help(), Some(RAW_DATA_S_HELP)); // cc:65 s_help
    assert!(!base.is_list()); // cc:65 is_list defaults false
}

// ---- r06: the landed module usage + profile overrides ----

#[test]
fn r06_landed_raw_data_module_usage_and_profile() {
    // cc:70-:71 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home). NOTE: the
    // record seat (cc:112 OPT_TYPE_DETECTION) and the usage AGREE here (both
    // DETECT), unlike row 22's META/DETECT split.
    let m = RawDataModule::new();
    assert_eq!(m.get_usage(), 3);

    // cc:67-:68 `ProfileStats* get_profile() const override { return
    // &rawDataPerfStats; }` — the ground returns a NON-NULL pointer; the
    // landed bool seat (module.rs :218 TRUE==non-null) rides TRUE (the 19z
    // js_data / 20b pkt_data posture).
    assert!(m.get_profile());
}

// ---- r07: the landed option faces — get_cursor_type CAT_SET_RAW ----

#[test]
fn r07_landed_raw_data_option_cursor_type() {
    // cc:36-:45 `class RawDataOption : public IpsOption` — the base init
    // (cc:39 `IpsOption(s_name)`, type=RULE_OPTION_TYPE_OTHER default) plus
    // the get_cursor_type override. NOTE: raw_data overrides only TWO
    // virtuals (get_cursor_type cc:41-:42, eval cc:44); it does NOT override
    // get_pdu_section (the only CAT_SET_RAW body that rides the base default).
    let o = RawDataOption::new();

    // cc:39 the base identity: name=s_name, type=OTHER
    assert_eq!(o.base().get_name(), RAW_DATA_S_NAME);

    // cc:41-:42 `return CAT_SET_RAW;` — the 20b pkt_data posture (NOT a
    // first: 20b was the FIRST CAT_SET_RAW override).
    assert!(matches!(o.get_cursor_type(), CursorActionType::CatSetRaw));
}

// ---- THE HEADLINE PIN: the eval face (cc:47-:53) — the SIMPLEST of the fleet ----

#[test]
fn r08_landed_raw_data_eval_simplest() {
    // cc:47-:53 `EvalStatus eval(Cursor& c, Packet* p) override` — the
    // SIMPLEST eval of the fleet: a single unconditional c.set + return
    // MATCH, NO gate, NO branch. The Packet owner is NOT landed (row 20
    // law), so the cc:51 read legs ride the row-scoped RawDataEvalReadFace.
    // The ground is a SINGLE path (no alt-buffer gate like 20b pkt_data, no
    // NO_MATCH gate like 19z js_data / 21b file_data).
    let o = RawDataOption::new();
    let mut c = Cursor::default();

    let payload: &[u8] = b"GET /index.html HTTP/1.1\r\n";
    let p = RawDataEvalReadFace { data: payload.to_vec() };
    assert!(matches!(o.eval(&mut c, &p), EvalStatus::Match)); // cc:52 `return MATCH;`

    // cc:51 `c.set(s_name, p->data, p->dsize);` — the cursor is set to the
    // packet's OWN payload under the "raw_data" name; p->dsize rides as
    // p.data.len() (the Vec length IS the payload size).
    assert_eq!(c.name(), RAW_DATA_S_NAME);
    assert_eq!(c.size(), payload.len());
    assert_eq!(c.buffer(), payload);

    // The eval is UNCONDITIONAL — an EMPTY payload still sets the cursor and
    // returns MATCH (no gate). This is the fleet's simplest eval face.
    let mut c2 = Cursor::default();
    let p_empty = RawDataEvalReadFace { data: Vec::new() };
    assert!(matches!(o.eval(&mut c2, &p_empty), EvalStatus::Match));
    assert_eq!(c2.name(), RAW_DATA_S_NAME);
    assert_eq!(c2.size(), 0);
}

// ---- r09: the ctor/dtor presence faces (cc:78-:96) ----

#[test]
fn r09_ctor_dtor_faces() {
    // cc:78-:86 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(RAW_DATA_S_NAME));
    mod_dtor(m);

    // cc:88-:91 `raw_data_ctor` -> `return new RawDataOption;` — the real
    // option-object ctor (the 19z js_data / 20b pkt_data posture). The ground
    // IGNORES both args (unnamed Module*, IpsInfo&).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = raw_data_ctor(&RawDataModule::new(), &mut info);
    assert!(opt.is_some()); // cc:90 `return new RawDataOption;`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), RAW_DATA_S_NAME); // the cc:39 base identity

    // cc:93-:96 `raw_data_dtor` -> `delete p;` — the drop presence face (the
    // non-null dtor; 20a enable rode dtor=false).
    raw_data_dtor(o);
}

// ---- r10: the record identity — the divergence vs the fleet predecessors ----

#[test]
fn r10_export_table_and_record_identity() {
    // cc:123-:131 the `const BaseApi* ips_raw_data[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_RAW_DATA_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_RAW_DATA_API_TABLE[0], &RAW_DATA_API));

    // The landed RAW_DATA_API is the 19p seam IpsApiRecord (REUSE, not a new
    // type). It RIDES the 20b pkt_data DETECTION shape (opt_type DETECTION,
    // ctor + non-null dtor, real option object, the cc:113 `0, 0,` pair) and
    // DIVERGES in NO record seat (the divergence lives in the OPTION faces).
    use snort3::ips_options::ips_pkt_data::PKT_DATA_API;

    let rec: &IpsApiRecord = &RAW_DATA_API;
    assert_eq!(rec.name, "raw_data");
    assert_eq!(rec.opt_type, 1); // DETECTION

    // (a) opt_type: raw_data matches the 20b DETECTION record (both =1)
    assert_eq!(RAW_DATA_API.opt_type, PKT_DATA_API.opt_type);
    // (b) protos: both ZERO (raw_data rides the 20b zero-mask posture)
    assert_eq!(RAW_DATA_API.protos, 0);
    assert_eq!(RAW_DATA_API.protos, PKT_DATA_API.protos);
    // (c) max_per_rule: both 0 (the cc:113 `0, 0,` pair)
    assert_eq!(RAW_DATA_API.max_per_rule, 0);
    assert_eq!(RAW_DATA_API.max_per_rule, PKT_DATA_API.max_per_rule);
    // (d) dtor: both true (raw_data rides the 20b non-null dtor shape)
    assert!(RAW_DATA_API.dtor && PKT_DATA_API.dtor);
    // (e) ctor: both true (real option-object ctor)
    assert!(RAW_DATA_API.ctor && PKT_DATA_API.ctor);
    // the shared fleet slots (ptype/size/api_version/features) match
    assert_eq!(RAW_DATA_API.ptype, PKT_DATA_API.ptype);
    assert_eq!(RAW_DATA_API.size, PKT_DATA_API.size);
    assert_eq!(RAW_DATA_API.api_version, PKT_DATA_API.api_version);
    assert_eq!(RAW_DATA_API.features, PKT_DATA_API.features);
    // (f) name/help always differ across the fleet
    assert_ne!(RAW_DATA_API.name, PKT_DATA_API.name);
    assert_ne!(RAW_DATA_API.help, PKT_DATA_API.help);
}

// ---- r11: the eval runtime provenance (ground cursor.h / packet.h) ----

#[test]
fn r11_eval_runtime_provenance() {
    // The cc:51 `c.set(s_name, p->data, p->dsize)` eval leg reads faces the
    // repo has NOT landed: the Packet OWNER never lands before row 20. Pin
    // the ground set overload + the packet data/dsize legs here so the
    // row-scoped read face stays tied to its ground provenance.
    let cursor_h = ground("framework/cursor.h");

    // the 3-arg set overload (cursor.h :86) — the face cc:51 rides
    // (ext defaults FALSE; the pos_file/id overloads :93/:101/:107 are NOT
    // what cc:51 rides).
    assert!(cursor_h.contains("void set(const char* s, const uint8_t* b, unsigned n, bool ext = false)"));

    // the packet data/dsize legs (packet.h :165-:166)
    let pkt_h = ground("protocols/packet.h");
    assert!(pkt_h.contains("const uint8_t* data = nullptr;")); // packet.h :165
    assert!(pkt_h.contains("uint16_t dsize = 0;")); // packet.h :166
}

// ---- r12: the landed IpsOption base face (the OTHER type the option rides) ----

#[test]
fn r12_landed_option_base_identity() {
    // The cc:39 `RawDataOption() : IpsOption(s_name)` base init — the landed
    // IpsOption identity (name=raw_data, type=OTHER per the ips_option.h
    // :158 1-arg default). Pinned against the landed base face + the ground
    // ctor default.
    let o = RawDataOption::new();
    let base = o.base();
    assert_eq!(base.get_name(), "raw_data");

    let opt_h = ground("framework/ips_option.h");
    assert!(opt_h.contains("IpsOption(const char* s, option_type_t t = RULE_OPTION_TYPE_OTHER);"));
}

// ---- r13: the record-vs-ground slot identity: the `0, 0,` pair (cc:113) ----

#[test]
fn r13_landed_record_matches_ground() {
    // cc:112-:113 `OPT_TYPE_DETECTION,` + `0, 0,` — the record's opt_type
    // (DETECTION=1), max_per_rule (0) and protos (0=PROTO_BIT__NONE) slots,
    // pinned field-for-field against the ground text + the landed record.
    let rd = ground("ips_options/ips_raw_data.cc");
    assert!(rd.contains("OPT_TYPE_DETECTION,"));
    assert!(rd.contains("0, 0,"));

    assert_eq!(RAW_DATA_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert_eq!(RAW_DATA_API.max_per_rule, 0); // cc:113 first `0,`
    assert_eq!(RAW_DATA_API.protos, 0); // cc:113 second `0,` (PROTO_BIT__NONE)

    // the export-table name identity (cc:126 `const BaseApi* ips_raw_data[]`)
    assert!(rd.contains("const BaseApi* ips_raw_data[]"));
    assert_eq!(RAW_DATA_API.name, "raw_data");
}

// ---- r14: the get_pdu_section divergence (the ONLY CAT_SET_RAW body without it) ----

#[test]
fn r14_raw_data_no_pdu_section_override() {
    // The row-23 divergence: raw_data is the ONLY CAT_SET_RAW body that does
    // NOT override get_pdu_section. The ground count is 0 here vs 1 for
    // js_data/file_data/pkt_data. Pinned against the ground text.
    let rd = ground("ips_options/ips_raw_data.cc");
    assert!(!rd.contains("get_pdu_section")); // the override is ABSENT

    // the three sibling CAT_SET_RAW / buffer bodies DO override it (the
    // divergence is real, not a missing-face artifact).
    assert!(ground("ips_options/ips_js_data.cc").contains("get_pdu_section"));
    assert!(ground("ips_options/ips_file_data.cc").contains("get_pdu_section"));
    assert!(ground("ips_options/ips_pkt_data.cc").contains("get_pdu_section"));
}

// ---- r15: the export table + PLUGIN_SO_RELOAD feature seat (cc:105) ----

#[test]
fn r15_export_table_and_feature_seat() {
    // cc:105 `PLUGIN_SO_RELOAD,` — the only feature bit the raw_data record
    // sets (0x1 per the 18c codec posture; the per-file declaration
    // precedent, ips_rem.rs / ... / ips_pkt_data.rs).
    let rd = ground("ips_options/ips_raw_data.cc");
    assert!(rd.contains("PLUGIN_SO_RELOAD,"));
    assert_eq!(RAW_DATA_API.features, PLUGIN_SO_RELOAD);
    assert_eq!(PLUGIN_SO_RELOAD, 0x1);

    // the export table carries exactly the one raw_data record (the 19p
    // IpsApiTable deviation: the trailing nullptr cc:130 rides the slice
    // length).
    assert_eq!(IPS_RAW_DATA_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_RAW_DATA_API_TABLE[0], &RAW_DATA_API));
}