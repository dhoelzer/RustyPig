//! Parity twin of the row-50 flow landing — the port of snort3
//! src/ips_options/ips_flow.cc (440 L, md5
//! 08c3ab23b2f2f761e6a4a0d90e072b3a) pinned against the landed module
//! src/ips_options/ips_flow.rs + the ground text (runtime-read through the
//! 21c/22 posture — never include_str! of the ground).
//!
//! The row-50 claims this twin pins (all grep-proven against the landed set
//! — the claim-audit law, row 22):
//!  * the cc:44-:53 FlowCheckData — SEVENTH STRUCT config seat of the fleet
//!    (rows 42 ipopts / 45 ip_proto / 46 isdataat / 47 rpc / 48 base64 / 49
//!    flags first..sixth) — 7 x u8 fields.
//!  * the cc:320-:323 FlowModule::end() override — THE FIRST module end()
//!    override of the fleet (vba_data :236 / file_meta :194 end faces are
//!    inherent helpers, NOT ModuleVirt overrides).
//!  * the cc:201-:248 flow_verify — the FIVE-branch ParseError cascade
//!    (ParseError face un-landed, rides presence cites + early return false,
//!    the row-44/45/46/49 posture).
//!  * the cc:377-:400 flow_ctor — the IpsOption::set_stateless/set_to_client/
//!    set_to_server info-write legs (NO landed owner, cited no-ops) + the
//!    cc:390-:398 ICMP guard ParseError leg (protocol_id seat).
//!  * the cc:422 `-1, 0,` record — max_per_rule -1 (the fleet's -1 seat after
//!    rows 25 dsize / 47 rpc / 49 flags) + protos 0 (PROTO_BIT__NONE).
//!  * the cc:254-:290 s_params — the ELEVEN PT_IMPLIED flag parameters + the
//!    cc:289 PT_MAX sentinel (the base64 :396 PtImplied precedent).
//!  * NOT first (claim-audit, row 22 law): the packet_flags read (dsize cc:84,
//!    ack, flags), the PT_IMPLIED param (base64/ber_skip/bufferlen/isdataat/
//!    so), -1 max_per_rule (20 ground bodies), API_OPTIONS seat.
//!
//! Test-carrying convention: the landed module carries ZERO in-module tests;
//! this twin carries the row's #[test] faces.
//!
//! Row-41 law: the ModuleVirt trait is DELIBERATELY NOT imported here — its
//! default begin/set faces would hijack the inherent FlowModule::begin/set
//! write seats (the flags :150 law). The get_usage face is reached through
//! fully qualified syntax in r16.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::EvalStatus;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_flow::{
    flow_ctor, flow_dtor, flow_verify, mod_ctor, mod_dtor, FlowCheckData, FlowEvalReadFace,
    FlowModule, FlowCheckOption, IPS_FLOW_API_TABLE, FLOW_API, FLOW_S_HELP, FLOW_S_NAME,
    ONLY_FRAG, ONLY_STREAM, PKT_REBUILT_FRAG, PKT_REBUILT_STREAM, PKT_STREAM_EST,
};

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

/// The cc:254-:290 s_params row 0 (`to_client`, PT_IMPLIED) — bound onto a
/// Value so the cc:327 `v.is("to_server")` gate passes (Value::is reads the
/// bound param name, value.rs :181; the classtype :605 set_param precedent).
static TO_CLIENT: Parameter = Parameter { name: Some("to_client"), ptype: PtType::PtImplied, deflt: None };
static TO_SERVER: Parameter = Parameter { name: Some("to_server"), ptype: PtType::PtImplied, deflt: None };
static STATELESS: Parameter = Parameter { name: Some("stateless"), ptype: PtType::PtImplied, deflt: None };
static NO_STREAM: Parameter = Parameter { name: Some("no_stream"), ptype: PtType::PtImplied, deflt: None };
static ONLY_FRAG_P: Parameter = Parameter { name: Some("only_frag"), ptype: PtType::PtImplied, deflt: None };

/// Build a param-bound Value (the cc:327 v.is() gate face).
fn flag_value(p: &'static Parameter) -> Value {
    let mut v = Value::from_str("");
    v.set_param(p);
    v
}

// ---- r01: the ground body provenance (the row-50 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_flow.cc — 440 L, md5
    // 08c3ab23b2f2f761e6a4a0d90e072b3a. NOTE: ips_flow.h does NOT exist
    // (the .cc is SELF-CONTAINED — unlike vba_data/file_meta). Pin the
    // identity faces the ground text carries.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("class FlowCheckOption : public IpsOption")); // cc:55
    assert!(flow.contains("class FlowModule : public Module")); // cc:295
    assert!(flow.contains("static const IpsApi flow_api")); // cc:407
    assert!(flow.contains("const BaseApi* ips_flow[]")); // cc:435
    assert!(flow.contains("FlowCheckOption::eval(Cursor&, Packet* p)")); // cc:114
    assert!(flow.contains("static bool flow_verify(const FlowCheckData* fcd)")); // cc:201
    assert!(flow.contains("#ifdef BUILDING_SO")); // cc:432 dialect gate
    assert!(flow.contains("#ifdef HAVE_CONFIG_H")); // cc:21 dialect gate
    // the self-contained face: NO separate .h header exists for flow.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_flow.h", SRC())).exists());
    // the cc:37 thread-local face: `static THREAD_LOCAL ProfileStats
    // flowCheckPerfStats;` — the profiler seat (no RuleProfile Rust owner).
    assert!(flow.contains("static THREAD_LOCAL ProfileStats flowCheckPerfStats;")); // cc:37
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:35 `#define s_name "flow"` + cc:292-:293 the MULTI-LINE
    // `#define s_help \` + `"rule option to check session properties"` (the
    // 19q-31 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("#define s_name \"flow\""));
    assert!(flow.contains("#define s_help")); // cc:292 the macro-name line
    assert!(flow.contains("\"rule option to check session properties\"")); // cc:293 the string line

    assert_eq!(FLOW_S_NAME, "flow");
    assert_eq!(FLOW_S_HELP, "rule option to check session properties");
}

// ---- r03: the FlowCheckData config seat (the SEVENTH STRUCT seat) ----

#[test]
fn r03_struct_config_seat() {
    // cc:44-:53 the struct — 7 x u8 fields.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("struct FlowCheckData")); // cc:44
    assert!(flow.contains("uint8_t from_server;")); // cc:46
    assert!(flow.contains("uint8_t from_client;")); // cc:47
    assert!(flow.contains("uint8_t ignore_reassembled;")); // cc:48
    assert!(flow.contains("uint8_t only_reassembled;")); // cc:49
    assert!(flow.contains("uint8_t stateless;")); // cc:50
    assert!(flow.contains("uint8_t established;")); // cc:51
    assert!(flow.contains("uint8_t unestablished;")); // cc:52

    // the landed seat default-zeroes (cc:311 `FlowCheckData data = {};`).
    let d = FlowCheckData::default();
    assert_eq!(d.from_server, 0);
    assert_eq!(d.from_client, 0);
    assert_eq!(d.ignore_reassembled, 0);
    assert_eq!(d.only_reassembled, 0);
    assert_eq!(d.stateless, 0);
    assert_eq!(d.established, 0);
    assert_eq!(d.unestablished, 0);
}

// ---- r04: the option hash (the TWO-mix + post-mix-adds seat, rpc posture) ----

#[test]
fn r04_hash() {
    // cc:74-:89 the hash — a=from_server|(from_client<<16), b=ignore|(only<<16),
    // c=stateless|(established<<16); mix; a+=unestablished; b+=IpsOption::hash();
    // mix; finalize; return c.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("uint32_t FlowCheckOption::hash() const")); // cc:74
    assert!(flow.contains("uint32_t a = config.from_server | (config.from_client << 16);")); // cc:76
    assert!(flow.contains("a += config.unestablished;")); // cc:82
    assert!(flow.contains("b += IpsOption::hash();")); // cc:83

    // the landed hash is deterministic + seat-sensitive: two distinct
    // configs => two distinct hashes (the seat the hash returns varies).
    let opt_a = FlowCheckOption::new(FlowCheckData::default());
    let opt_b = FlowCheckOption::new(FlowCheckData { from_client: 1, ..Default::default() });
    assert_eq!(opt_a.hash(), opt_a.hash()); // deterministic
    assert_ne!(opt_a.hash(), opt_b.hash()); // seat-sensitive

    // the cc:76 from_server/from_client legs vary the hash.
    let opt_c = FlowCheckOption::new(FlowCheckData { from_server: 1, ..Default::default() });
    assert_ne!(opt_a.hash(), opt_c.hash());
    // the cc:78 stateless/established legs vary the hash.
    let opt_d = FlowCheckOption::new(FlowCheckData { established: 1, ..Default::default() });
    assert_ne!(opt_a.hash(), opt_d.hash());
}

// ---- r05: the option operator== (base gate + SEVEN fields) ----

#[test]
fn r05_option_eq() {
    // cc:91-:112 the operator== — base name gate + the SEVEN-field equality.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("bool FlowCheckOption::operator==(const IpsOption& ips) const")); // cc:91
    assert!(flow.contains("if ( !IpsOption::operator==(ips) )")); // cc:93
    assert!(flow.contains("left->from_server == right->from_server")); // cc:100

    let opt = FlowCheckOption::new(FlowCheckData::default());
    // same config => equal.
    assert!(opt.option_eq(opt.base(), &FlowCheckData::default()));
    // differing from_client => NOT equal (cc:101).
    assert!(!opt.option_eq(opt.base(), &FlowCheckData { from_client: 1, ..Default::default() }));
    // differing established => NOT equal (cc:105).
    assert!(!opt.option_eq(opt.base(), &FlowCheckData { established: 1, ..Default::default() }));
}

// ---- r06: the eval established/unestablished gate (cc:120-:134) ----

#[test]
fn r06_eval_established_gate() {
    // cc:122 `if ((fcd->established == 1) && !(p->packet_flags &
    // PKT_STREAM_EST))` => NO_MATCH; cc:128 unestablished+EST => NO_MATCH.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("if ((fcd->established == 1) && !(p->packet_flags & PKT_STREAM_EST))")); // cc:122
    assert!(flow.contains("else if ((fcd->unestablished == 1) && (p->packet_flags & PKT_STREAM_EST))")); // cc:128

    let mut cursor = Cursor::default();
    // established config, packet NOT EST => NO_MATCH (cc:122-:127).
    let opt = FlowCheckOption::new(FlowCheckData { established: 1, ..Default::default() });
    let p = FlowEvalReadFace { packet_flags: 0, ..Default::default() };
    assert!(matches!(opt.eval(&mut cursor, &p), EvalStatus::NoMatch));
    // established config, packet IS EST => falls through => MATCH.
    let p2 = FlowEvalReadFace { packet_flags: PKT_STREAM_EST, ..Default::default() };
    assert!(matches!(opt.eval(&mut cursor, &p2), EvalStatus::Match));

    // unestablished config, packet IS EST => NO_MATCH (cc:128-:133).
    let opt2 = FlowCheckOption::new(FlowCheckData { unestablished: 1, ..Default::default() });
    assert!(matches!(opt2.eval(&mut cursor, &p2), EvalStatus::NoMatch));
    // unestablished config, packet NOT EST => falls through => MATCH.
    assert!(matches!(opt2.eval(&mut cursor, &p), EvalStatus::Match));
}

// ---- r07: the eval from_client/from_server direction legs (cc:136-:158) ----

#[test]
fn r07_eval_direction_legs() {
    // cc:140 `if (!p->is_from_application_client() &&
    // p->is_from_application_server())` => NO_MATCH on from_client.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("if (!p->is_from_application_client() && p->is_from_application_server())")); // cc:140
    assert!(flow.contains("if (!p->is_from_application_server() && p->is_from_application_client())")); // cc:152

    let mut cursor = Cursor::default();
    // from_client config, app_client=false app_server=true => NO_MATCH.
    let opt = FlowCheckOption::new(FlowCheckData { from_client: 1, ..Default::default() });
    let p = FlowEvalReadFace { app_client: false, app_server: true, ..Default::default() };
    assert!(matches!(opt.eval(&mut cursor, &p), EvalStatus::NoMatch));
    // from_client config, app_client=true => falls through => MATCH.
    let p2 = FlowEvalReadFace { app_client: true, app_server: false, ..Default::default() };
    assert!(matches!(opt.eval(&mut cursor, &p2), EvalStatus::Match));

    // from_server config, app_server=false app_client=true => NO_MATCH.
    let opt2 = FlowCheckOption::new(FlowCheckData { from_server: 1, ..Default::default() });
    let p_both = FlowEvalReadFace { app_client: true, app_server: false, ..Default::default() };
    assert!(matches!(opt2.eval(&mut cursor, &p_both), EvalStatus::NoMatch));
    // from_server config, app_server=true => falls through => MATCH.
    let p_ok = FlowEvalReadFace { app_client: false, app_server: true, ..Default::default() };
    assert!(matches!(opt2.eval(&mut cursor, &p_ok), EvalStatus::Match));
}

// ---- r08: the eval ignore/only_reassembled legs (cc:160-:192) ----

#[test]
fn r08_eval_reassembly_legs() {
    // cc:161 ignore STREAM, cc:169 ignore FRAG, cc:178 only STREAM, cc:186
    // only FRAG.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("if (fcd->ignore_reassembled & IGNORE_STREAM)")); // cc:161
    assert!(flow.contains("if (fcd->ignore_reassembled & IGNORE_FRAG)")); // cc:169
    assert!(flow.contains("if (fcd->only_reassembled & ONLY_STREAM)")); // cc:178
    assert!(flow.contains("if (fcd->only_reassembled & ONLY_FRAG)")); // cc:186
    assert!(flow.contains("if ( !p->has_paf_payload() )")); // cc:180

    let mut cursor = Cursor::default();
    // ignore STREAM config + REBUILT_STREAM packet => NO_MATCH (cc:163-:166).
    let opt = FlowCheckOption::new(FlowCheckData { ignore_reassembled: ONLY_STREAM, ..Default::default() });
    let p = FlowEvalReadFace { packet_flags: PKT_REBUILT_STREAM, ..Default::default() };
    assert!(matches!(opt.eval(&mut cursor, &p), EvalStatus::NoMatch));
    // ignore STREAM config + clean packet => falls through => MATCH.
    let p_clean = FlowEvalReadFace { packet_flags: 0, ..Default::default() };
    assert!(matches!(opt.eval(&mut cursor, &p_clean), EvalStatus::Match));

    // only FRAG config + NOT a FRAG packet => NO_MATCH (cc:188-:191).
    let opt2 = FlowCheckOption::new(FlowCheckData { only_reassembled: ONLY_FRAG, ..Default::default() });
    assert!(matches!(opt2.eval(&mut cursor, &p_clean), EvalStatus::NoMatch));
    // only FRAG config + FRAG packet => falls through => MATCH.
    let p_frag = FlowEvalReadFace { packet_flags: PKT_REBUILT_FRAG, ..Default::default() };
    assert!(matches!(opt2.eval(&mut cursor, &p_frag), EvalStatus::Match));

    // only STREAM config + has_paf_payload=false => NO_MATCH (cc:180-:183).
    let opt3 = FlowCheckOption::new(FlowCheckData { only_reassembled: ONLY_STREAM, ..Default::default() });
    let p_nopaf = FlowEvalReadFace { packet_flags: 0, has_paf_payload: false, ..Default::default() };
    assert!(matches!(opt3.eval(&mut cursor, &p_nopaf), EvalStatus::NoMatch));
    // only STREAM config + has_paf_payload=true => falls through => MATCH.
    let p_paf = FlowEvalReadFace { packet_flags: PKT_REBUILT_STREAM, has_paf_payload: true, ..Default::default() };
    assert!(matches!(opt3.eval(&mut cursor, &p_paf), EvalStatus::Match));
}

// ---- r09: the eval has_paf_payload_from_flags helper (packet.h :327) ----

#[test]
fn r09_has_paf_payload_helper() {
    // packet.h :327 `bool has_paf_payload() const { return (packet_flags &
    // PKT_REBUILT_STREAM) or is_full_pdu(); }` — the cc:180 leg.
    let packet_h = ground("protocols/packet.h");
    assert!(packet_h.contains("bool has_paf_payload() const")); // packet.h :327
    assert!(packet_h.contains("(packet_flags & PKT_REBUILT_STREAM) or is_full_pdu()")); // :327

    // the landed helper mirrors packet.h :327.
    assert!(FlowEvalReadFace::has_paf_payload_from_flags(PKT_REBUILT_STREAM));
    assert!(!FlowEvalReadFace::has_paf_payload_from_flags(0));
    assert!(FlowEvalReadFace::has_paf_payload_from_flags(PKT_REBUILT_STREAM));
    assert!(FlowEvalReadFace::has_paf_payload_from_flags(
        snort3::ips_options::ips_flow::PKT_PDU_HEAD | snort3::ips_options::ips_flow::PKT_PDU_TAIL));
    assert!(!FlowEvalReadFace::has_paf_payload_from_flags(snort3::ips_options::ips_flow::PKT_PDU_HEAD));
}

// ---- r10: the flow_verify cascade (cc:201-:248, the FIVE branches) ----

#[test]
fn r10_flow_verify_cascade() {
    // cc:201-:248 the verify — the ParseError face un-landed, rides presence
    // cites + early return false.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("static bool flow_verify(const FlowCheckData* fcd)")); // cc:201
    assert!(flow.contains("if (fcd->from_client && fcd->from_server)")); // cc:203
    assert!(flow.contains("if ((fcd->ignore_reassembled & IGNORE_STREAM) && (fcd->only_reassembled & ONLY_STREAM))")); // cc:209
    assert!(flow.contains("if (fcd->stateless && fcd->established)")); // cc:227
    assert!(flow.contains("if (fcd->established && fcd->unestablished)")); // cc:241

    // the landed cascade mirrors the ground branches.
    // both from_client+from_server => false (cc:203-:207).
    let bad = FlowCheckData { from_client: 1, from_server: 1, ..Default::default() };
    assert!(!flow_verify(&bad));
    // ignore STREAM + only STREAM => false (cc:209-:213).
    let bad2 = FlowCheckData { ignore_reassembled: ONLY_STREAM, only_reassembled: ONLY_STREAM, ..Default::default() };
    assert!(!flow_verify(&bad2));
    // stateless + established => false (cc:227-:232).
    let bad3 = FlowCheckData { stateless: 1, established: 1, ..Default::default() };
    assert!(!flow_verify(&bad3));
    // established + unestablished => false (cc:241-:246).
    let bad4 = FlowCheckData { established: 1, unestablished: 1, ..Default::default() };
    assert!(!flow_verify(&bad4));
    // clean config => true (cc:247).
    assert!(flow_verify(&FlowCheckData::default()));
}

// ---- r11: the module s_params (the ELEVEN PT_IMPLIED + sentinel) ----

#[test]
fn r11_module_params() {
    // cc:254-:290 the ELEVEN PT_IMPLIED flag params + cc:289 PT_MAX sentinel.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("static const Parameter s_params[]")); // cc:254
    assert!(flow.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }")); // cc:289

    let m = FlowModule::new();
    let params = m.base().get_parameters().expect("flow module has a param table");
    assert_eq!(params.len(), 12); // cc:256-:287 eleven + cc:289 sentinel
    // the landed table pins field-for-field (the flags twin :71-:77 posture).
    assert_eq!(params[0].name, Some("to_client"));
    assert_eq!(params[0].ptype, PtType::PtImplied);
    assert_eq!(params[1].name, Some("to_server"));
    assert_eq!(params[1].ptype, PtType::PtImplied);
    assert_eq!(params[2].name, Some("from_client"));
    assert_eq!(params[3].name, Some("from_server"));
    assert_eq!(params[4].name, Some("established"));
    assert_eq!(params[5].name, Some("not_established"));
    assert_eq!(params[6].name, Some("stateless"));
    assert_eq!(params[7].name, Some("no_stream"));
    assert_eq!(params[8].name, Some("only_stream"));
    assert_eq!(params[9].name, Some("no_frag"));
    assert_eq!(params[10].name, Some("only_frag"));
    assert_eq!(params[10].ptype, PtType::PtImplied);
    // the sentinel row is PT_MAX with no name (cc:289).
    assert_eq!(params[11].name, None);
    assert_eq!(params[11].ptype, PtType::PtMax);
    assert_eq!(m.base().get_name(), Some(FLOW_S_NAME));
    assert_eq!(m.base().get_help(), Some(FLOW_S_HELP));
}

// ---- r12: the module begin() reset (cc:314-:318) ----

#[test]
fn r12_module_begin_reset() {
    // cc:314-:318 `memset(&data, 0, sizeof(data));` — the ground RESETS the
    // data seat to all-zero on each rule begin (the flags :316 precedent).
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("memset(&data, 0, sizeof(data));")); // cc:316

    let mut m = FlowModule::new();
    // dirty the seat, then begin() must reset it.
    m.data.from_client = 1;
    m.data.established = 1;
    m.data.only_reassembled = ONLY_STREAM;
    assert!(m.begin("flow", 0));
    assert_eq!(m.data.from_client, 0, "begin resets from_client");
    assert_eq!(m.data.established, 0, "begin resets established");
    assert_eq!(m.data.only_reassembled, 0, "begin resets only_reassembled");
}

// ---- r13: the module set() cascade (cc:325-:361) ----

#[test]
fn r13_module_set_cascade() {
    // cc:325-:361 the eleven-arm v.is() cascade.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("if ( v.is(\"to_server\") )")); // cc:327
    assert!(flow.contains("data.from_client = 1;")); // cc:328
    assert!(flow.contains("data.ignore_reassembled |= IGNORE_STREAM;")); // cc:349
    assert!(flow.contains("data.only_reassembled |= ONLY_FRAG;")); // cc:358

    let mut m = FlowModule::new();
    // to_server => from_client = 1 (cc:327-:328).
    let mut v = flag_value(&TO_SERVER);
    assert!(m.set("flow", &mut v));
    assert_eq!(m.data.from_client, 1);
    // to_client => from_server = 1 (cc:330-:331).
    let mut v5 = flag_value(&TO_CLIENT);
    assert!(m.set("flow", &mut v5));
    assert_eq!(m.data.from_server, 1);
    // no_stream => ignore_reassembled |= IGNORE_STREAM (cc:348-:349).
    let mut v2 = flag_value(&NO_STREAM);
    assert!(m.set("flow", &mut v2));
    assert_eq!(m.data.ignore_reassembled, ONLY_STREAM);
    // only_frag => only_reassembled |= ONLY_FRAG (cc:357-:358).
    let mut v3 = flag_value(&ONLY_FRAG_P);
    assert!(m.set("flow", &mut v3));
    assert_eq!(m.data.only_reassembled, ONLY_FRAG);
    // stateless => stateless = 1 (cc:339-:340).
    let mut v4 = flag_value(&STATELESS);
    assert!(m.set("flow", &mut v4));
    assert_eq!(m.data.stateless, 1);
}

// ---- r14: the module end() override (cc:320-:323, the FIRST end override) ----

#[test]
fn r14_module_end_override() {
    // cc:320-:323 `bool FlowModule::end(...) { return flow_verify(&data); }`
    // — THE FIRST module end() override of the fleet.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("bool FlowModule::end(const char*, int, SnortConfig*)")); // cc:320
    assert!(flow.contains("return flow_verify(&data);")); // cc:322

    // clean data => end() true.
    let mut m = FlowModule::new();
    assert!(m.end("flow", 0));
    // dirty data with a verify conflict => end() false.
    let mut m2 = FlowModule::new();
    m2.data.from_client = 1;
    m2.data.from_server = 1;
    assert!(!m2.end("flow", 0));
}

// ---- r15: the flow_ctor ICMP guard (cc:377-:400) ----

#[test]
fn r15_flow_ctor_icmp_guard() {
    // cc:390-:398 the ICMP guard: protocol_id == SNORT_PROTO_ICMP +
    // only_reassembled != ONLY_FRAG + ignore_reassembled != IGNORE_FRAG =>
    // ParseError + nullptr.
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("if (IpsOption::get_protocol_id(info) == SNORT_PROTO_ICMP)")); // cc:390
    assert!(flow.contains("ParseError(\"Cannot check flow connection for ICMP traffic\")")); // cc:395

    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);

    // ICMP protocol + only_reassembled != ONLY_FRAG => None (cc:396).
    let mut m = FlowModule::new();
    m.data.only_reassembled = ONLY_STREAM; // != ONLY_FRAG
    let r = flow_ctor(&m, &mut info, snort3::target_based::snort_protocols::SNORT_PROTO_ICMP);
    assert!(r.is_none());

    // ICMP protocol + only_reassembled == ONLY_FRAG => Some (guard passes).
    let mut m2 = FlowModule::new();
    m2.data.only_reassembled = ONLY_FRAG;
    let r2 = flow_ctor(&m2, &mut info, snort3::target_based::snort_protocols::SNORT_PROTO_ICMP);
    assert!(r2.is_some());

    // non-ICMP protocol => Some (guard skipped).
    let m3 = FlowModule::new();
    let r3 = flow_ctor(&m3, &mut info, snort3::target_based::snort_protocols::SNORT_PROTO_TCP);
    assert!(r3.is_some());
}

// ---- r16: the api record + export table (cc:407-:440) ----

#[test]
fn r16_api_record() {
    // cc:407-:430 the record — cc:422 `-1, 0,` (max_per_rule -1, protos 0).
    let flow = ground("ips_options/ips_flow.cc");
    assert!(flow.contains("static const IpsApi flow_api")); // cc:407
    assert!(flow.contains("OPT_TYPE_DETECTION,")); // cc:421
    assert!(flow.contains("-1, 0,")); // cc:422
    assert!(flow.contains("const BaseApi* ips_flow[]")); // cc:435

    // the landed record slots (the 19p seam constants).
    assert_eq!(FLOW_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(FLOW_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(FLOW_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(FLOW_API.version, 0); // cc:413
    assert_eq!(FLOW_API.max_per_rule, -1); // cc:422
    assert_eq!(FLOW_API.protos, snort3::detection::rtn_checks::PROTO_BIT__NONE); // cc:422 `0,`
    assert_eq!(FLOW_API.name, "flow"); // cc:416

    // the export table (cc:432-:440) — one entry.
    assert_eq!(IPS_FLOW_API_TABLE.len(), 1);

    // the ctor/dtor presence faces (cc:367-:405).
    let _m = mod_ctor();
    mod_dtor(_m);
    let opt = FlowCheckOption::new(FlowCheckData::default());
    flow_dtor(opt);

    // the ModuleVirt get_usage face (reached WITHOUT importing ModuleVirt —
    // the row-41 law; the flags :150 precedent).
    let m = FlowModule::new();
    assert_eq!(
        <FlowModule as snort3::framework::module::ModuleVirt>::get_usage(&m),
        snort3::codecs::codec_module::C_USAGE_DETECT
    );
}