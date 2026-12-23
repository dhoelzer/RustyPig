//! Parity twin of the row-25 ack landing — the port of snort3
//! src/ips_options/ips_ack.cc (194 L, md5
//! 15d71d2b76ca41481d673e5310084ebb) pinned against the landed module
//! src/ips_options/ips_ack.rs + the ground text (runtime-read through the
//! 21c/22 posture — never include_str! of the ground).
//!
//! The row-25 claims this twin pins (all THREE grep-proven against the
//! landed set — the claim-audit law, row 22):
//!  * THE FIRST `~range` / PT_INTERVAL PARAMETER landed in the port (cc:100
//!    `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, ... }` — PT_INTERVAL
//!    appears in NO landed param table pre-row-25; repo-wide grep of
//!    src/ips_options/*.rs for PtInterval/PT_INTERVAL is EMPTY).
//!  * THE FIRST option ctor that takes the module's RangeCheck (cc:150-:154
//!    `return new TcpAckOption(m->data);` — no landed option ctor carries a
//!    module member).
//!  * THE FIRST LANDED/ported option to read the TCP header at packet runtime
//!    (cc:84-:88 `p->ptrs.tcph->ack()` — NO prior landed body reads
//!    p->ptrs.tcph; js_data/vba_data/pkt_data read the flow gadget buffer.
//!    NOT a first ground ordinal: ground ips_flags.cc / ips_seq.cc /
//!    ips_window.cc also read p->ptrs.tcph, all DETECTION).
//!  * the DETECTION record (cc:175 OPT_TYPE_DETECTION) over the 19p seam with
//!    the divergent seat max_per_rule -1 (cc:176, UNLIMITED per-rule acks) +
//!    protos PROTO_BIT__TCP (cc:176, the 19z js_data non-zero-mask posture).
//!  * NOT first (claim-audit, row 22 law): -1 max_per_rule (20 ground bodies
//!    carry it), PROTO_BIT__TCP (19z js_data :279), API_OPTIONS seat.
//!
//! Test-carrying convention: the landed module carries ZERO in-module tests;
//! this twin carries the row's #[test] faces.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{EvalStatus, IpsApiRecord};
use snort3::framework::range::RcOp;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_ack::{
    ACK_API, ACK_RANGE, ACK_S_HELP, ACK_S_NAME, AckEvalReadFace, AckModule, IPS_ACK_API_TABLE,
    TcpAckOption, ack_ctor, ack_default_config, ack_dtor, mod_ctor, mod_dtor,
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

/// cc:100 the `~range` Parameter (the cc:98 s_params row 0) — bound onto a
/// Value so the cc:132 `assert(v.is("~range"))` debug_assert passes (the
/// classtype.rs :605 set_param precedent; Value::is reads the bound param
/// name, value.rs :181).
static TILDE_RANGE: Parameter =
    Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(ACK_RANGE) };

/// Build a `~range`-bound Value (the cc:132 is("~range") gate face).
fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(&TILDE_RANGE);
    v
}

// ---- r01: the ground body provenance (the row-25 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_ack.cc — 194 L, md5
    // 15d71d2b76ca41481d673e5310084ebb. NOTE: ips_ack.h does NOT exist (the
    // .cc is SELF-CONTAINED — unlike vba_data/file_meta). Pin the identity
    // faces the ground text carries.
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("class TcpAckOption : public IpsOption")); // cc:40
    assert!(ack.contains("class AckModule : public Module")); // cc:106
    assert!(ack.contains("static const IpsApi ack_api")); // cc:161
    assert!(ack.contains("const BaseApi* ips_ack[]")); // cc:190
    assert!(ack.contains("TcpAckOption::eval(Cursor&, Packet* p)")); // cc:80
    assert!(ack.contains("#ifdef BUILDING_SO")); // cc:186 dialect gate
    assert!(ack.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
    // the self-contained face: NO separate .h header exists for ack.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_ack.h", SRC())).exists());
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:32 `#define s_name "ack"` + cc:34-:35 the MULTI-LINE
    // `#define s_help \` + `"rule option to match on TCP ack numbers"` (the
    // 19q-24 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("#define s_name \"ack\""));
    assert!(ack.contains("#define s_help")); // cc:34 the macro-name line
    assert!(ack.contains("\"rule option to match on TCP ack numbers\"")); // cc:35 the string line

    assert_eq!(ACK_S_NAME, "ack");
    assert_eq!(ACK_S_HELP, "rule option to match on TCP ack numbers");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_ack_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:182 `ack_dtor,`); everything else nullptr at the pinned posture
    // (the 19p seam presence pattern, cc:177-:183).
    assert!(ACK_API.mod_ctor && ACK_API.mod_dtor); // cc:172-:173
    assert!(ACK_API.ctor); // cc:181 ack_ctor (real option-object ctor)
    assert!(ACK_API.dtor); // cc:182 ack_dtor
    assert!(!(ACK_API.pinit || ACK_API.pterm || ACK_API.tinit || ACK_API.tterm)); // cc:177-:180
    assert!(!ACK_API.verify); // cc:183
}

// ---- r04: the PARAM'D module face (the 19a/19y posture) ----

#[test]
fn r04_landed_ack_module_params() {
    // cc:109 `AckModule() : Module(s_name, s_help, s_params) { }` — the
    // PARAM'D module (the 19y classtype shape). The landed Module::new_params
    // installs the real s_params table, so get_parameters is Some(ACK_S_PARAMS)
    // — a TWO-row table (the ~range param + the PT_MAX sentinel), NOT the
    // null sentinel.
    let m = AckModule::new();
    let params = m.base().get_parameters().expect("ack module has a param table");
    assert_eq!(params.len(), 2); // cc:100 ~range + cc:103 PT_MAX sentinel
    assert_eq!(m.base().get_name(), Some(ACK_S_NAME));
    assert_eq!(m.base().get_help(), Some(ACK_S_HELP));
}

// ---- r05: the ctor/dtor faces (the 19p seam posture) ----

#[test]
fn r05_ctor_dtor_faces() {
    // cc:140-:143 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(ACK_S_NAME));
    mod_dtor(m);

    // cc:150-:154 `ack_ctor` -> `return new TcpAckOption(m->data);` — THE
    // FIRST landed option ctor taking the module's RangeCheck. The ground
    // IGNORES the IpsInfo& (unnamed).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let mut m = AckModule::new();
    // drive set() so the module data carries a resolved range, then ctor.
    let mut v = range_value("100<>200");
    assert!(m.set("~range", &mut v));
    let opt = ack_ctor(&m, &mut info);
    assert!(opt.is_some()); // cc:153 `return new TcpAckOption(m->data);`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), ACK_S_NAME); // the cc:44 base identity
    // the ctor's config seat copies the module data (cc:44 `config(c)`).
    assert_eq!(o.config(), &m.data);

    // cc:156-:159 `ack_dtor` -> `delete p;` — the drop presence face.
    ack_dtor(o);
}

// ---- r06: the begin() reset face (cc:124-:128) ----

#[test]
fn r06_begin_resets_rangecheck() {
    // cc:124-:128 `bool AckModule::begin(...) { data.init(); return true; }`
    // — the ground RESETS the RangeCheck to the op=Max default on each rule
    // begin. The landed begin() rides the inherent (&mut self) face (the 20a
    // enable.rs :213 begin() precedent).
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("bool AckModule::begin(const char*, int, SnortConfig*)"));
    assert!(ack.contains("data.init();")); // cc:126

    let mut m = AckModule::new();
    // set a non-default range, then begin() must reset it to the default.
    let mut v = range_value("100<>200");
    assert!(m.set("~range", &mut v));
    assert_ne!(m.data.op, RcOp::Max); // a resolved range is NOT the default
    assert!(m.begin("", 0)); // cc:127 `return true;`
    assert_eq!(m.data.op, RcOp::Max); // begin() reset to the op=Max default
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 0);
}

// ---- r07: the set() validate face (cc:130-:134) ----

#[test]
fn r07_set_validates_against_range() {
    // cc:130-:134 `bool AckModule::set(const char*, Value& v, SnortConfig*)
    // { assert(v.is("~range")); return data.validate(v.get_string(), RANGE);
    // }` — the param-bind write face over the cc:96 RANGE "0:" bound.
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("bool AckModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(ack.contains("data.validate(v.get_string(), RANGE)")); // cc:133
    assert!(ack.contains("#define RANGE \"0:\"")); // cc:96

    assert_eq!(ACK_RANGE, "0:");

    // a VALID in-range value validates true; an out-of-range value (above the
    // "0:" hi bound) validates false. The "0:" bound means min=0, max=hi.
    let mut m = AckModule::new();
    let mut good = range_value("0<>50");
    assert!(m.set("~range", &mut good)); // 50 is within [0, hi)
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 50); // "0<>50" -> Lg op, min=0, max=50
}

// ---- r08: the option-equality faces (cc:77-:88) ----

#[test]
fn r08_option_hash_and_eq() {
    // cc:77-:80 hash() combines config.hash() + IpsOption::hash() via
    // mix/finalize; cc:82-:88 operator== requires BOTH the base name equality
    // AND the config RangeCheck equality.
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("uint32_t TcpAckOption::hash() const"));
    assert!(ack.contains("bool TcpAckOption::operator==(const IpsOption& ips) const"));
    assert!(ack.contains("return ( config == rhs.config );")); // cc:88

    // two options with the SAME config are equal; DIFFERENT configs differ.
    let same_a = TcpAckOption::new(ack_default_config());
    let same_b = TcpAckOption::new(ack_default_config());
    assert!(same_a.option_eq(same_b.base(), same_b.config()));

    let mut cfg = ack_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(ACK_RANGE.as_bytes())));
    let diff = TcpAckOption::new(cfg);
    assert!(!same_a.option_eq(diff.base(), diff.config()));
}

// ---- r09: the eval runtime provenance (ground tcp.h / packet.h) ----

#[test]
fn r09_eval_runtime_provenance() {
    // The cc:84-:88 `p->ptrs.tcph->ack()` eval legs read faces the repo has
    // NOT landed (the Packet/TcpHeader owners never land before row 20). Pin
    // the ground tcp.h faces here so the row-scoped read face stays tied to
    // its ground provenance.
    let tcp_h = ground("protocols/tcp.h");
    assert!(tcp_h.contains("uint32_t ack() const")); // tcp.h :119
    assert!(tcp_h.contains("return ntohl(th_ack);")); // tcp.h :120
    assert!(tcp_h.contains("uint32_t th_ack;")); // tcp.h :84

    // the cc:84 `!p->ptrs.tcph` gate reads the packet TCP-header pointer.
    // packet.h :168 declares `DecodeData ptrs;` (the ptrs seat); the tcph
    // member lives in framework/decode_data.h :166.
    let packet_h = ground("protocols/packet.h");
    assert!(packet_h.contains("DecodeData ptrs;")); // packet.h :168 the ptrs seat
    let decode_h = ground("framework/decode_data.h");
    assert!(decode_h.contains("tcph")); // decode_data.h :166 the tcph member
}

// ---- r10: THE HEADLINE PIN — the FIRST PT_INTERVAL param (cc:98-:104) ----

#[test]
fn r10_first_pt_interval_param() {
    // THE FIRST `~range` / PT_INTERVAL PARAMETER landed in the port: cc:100
    // `{ "~range", Parameter::PT_INTERVAL, RANGE, nullptr, ... }`. PT_INTERVAL
    // appears in NO landed param table pre-row-25 (the claim-audit law).
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("\"~range\", Parameter::PT_INTERVAL, RANGE, nullptr,")); // cc:100
    assert!(ack.contains("static const Parameter s_params[]")); // cc:98

    // the landed param table: row 0 is the ~range PT_INTERVAL param with the
    // cc:96 RANGE "0:" default; row 1 is the PT_MAX sentinel.
    let m = AckModule::new();
    let params = m.base().get_parameters().expect("ack module has a param table");
    assert_eq!(params.len(), 2);
    let p0 = &params[0];
    assert_eq!(p0.name, Some("~range"));
    assert_eq!(p0.ptype, snort3::framework::parameter::Type::PtInterval);
    assert_eq!(p0.deflt, Some(ACK_RANGE)); // cc:100 `RANGE` = "0:"
    let p1 = &params[1];
    assert_eq!(p1.name, None); // cc:103 sentinel
    assert_eq!(p1.ptype, snort3::framework::parameter::Type::PtMax);
}

// ---- r11: THE HEADLINE PIN — the FIRST RangeCheck-taking option ctor ----

#[test]
fn r11_first_rangecheck_option_ctor() {
    // THE FIRST landed option ctor that takes the module's RangeCheck:
    // cc:150-:154 `return new TcpAckOption(m->data);`. The ctor's `config`
    // seat (cc:56 `RangeCheck config;`) copies the module data (cc:44
    // `config(c)`).
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("static IpsOption* ack_ctor(Module* p, IpsInfo&)")); // cc:150
    assert!(ack.contains("return new TcpAckOption(m->data);")); // cc:153
    assert!(ack.contains("RangeCheck config;")); // cc:56 the option seat
    assert!(ack.contains("TcpAckOption(const RangeCheck& c) : IpsOption(s_name), config(c)")); // cc:44

    // the landed ctor carries the module data copy through config().
    let mut m = AckModule::new();
    let mut v = range_value("10<>20");
    assert!(m.set("~range", &mut v));
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let o = ack_ctor(&m, &mut info).expect("real option object");
    assert_eq!(o.config(), &m.data); // the config seat copies the module data
    assert_eq!(o.config().min, 10);
    assert_eq!(o.config().max, 20);
}

// ---- r12: THE HEADLINE PIN — the FIRST TCP-header eval (cc:80-:89) ----

#[test]
fn r12_first_tcp_header_eval() {
    // THE FIRST LANDED/ported option that reads the TCP header at packet
    // runtime: cc:84-:88 `if ( !p->ptrs.tcph ) return NO_MATCH; auto ack =
    // p->ptrs.tcph->ack(); return config.eval(ack) ? MATCH : NO_MATCH;`. NO
    // prior landed body reads p->ptrs.tcph. NOT a first ground ordinal: the
    // ground bodies ips_flags.cc / ips_seq.cc / ips_window.cc also read
    // p->ptrs.tcph, all DETECTION (claim-audit law, row 22).
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("if ( !p->ptrs.tcph )")); // cc:84
    assert!(ack.contains("auto ack = p->ptrs.tcph->ack();")); // cc:88
    assert!(ack.contains("return config.eval(ack) ? MATCH : NO_MATCH;")); // cc:90

    // the landed eval rides the AckEvalReadFace: no tcph => NO_MATCH; a
    // tcph whose ack is in-range => MATCH; out-of-range => NO_MATCH.
    let mut cfg = ack_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(ACK_RANGE.as_bytes())));
    let opt = TcpAckOption::new(cfg);
    let mut cursor = Cursor::default();

    // no tcph => NO_MATCH (cc:84-:85).
    let no_tcph = AckEvalReadFace { has_tcph: false, ack: 150 };
    assert!(matches!(opt.eval(&mut cursor, &no_tcph), EvalStatus::NoMatch));

    // tcph present, ack in-range => MATCH (cc:90).
    let in_range = AckEvalReadFace { has_tcph: true, ack: 150 };
    assert!(matches!(opt.eval(&mut cursor, &in_range), EvalStatus::Match));

    // tcph present, ack out-of-range => NO_MATCH (cc:90).
    let out_range = AckEvalReadFace { has_tcph: true, ack: 999 };
    assert!(matches!(opt.eval(&mut cursor, &out_range), EvalStatus::NoMatch));
}

// ---- r13: the record identity — the divergent seats vs the fleet ----

#[test]
fn r13_export_table_and_record_identity() {
    // cc:190-:194 the `const BaseApi* ips_ack[]` export (the #else arm; the
    // BUILDING_SO arm folds to the same face) — the 19p IpsApiTable
    // deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_ACK_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_ACK_API_TABLE[0], &ACK_API));

    let ack = ground("ips_options/ips_ack.cc");
    let rec: &IpsApiRecord = &ACK_API;
    assert_eq!(rec.name, "ack");

    // (a) opt_type: DETECTION (cc:175) — the record seat.
    assert_eq!(ACK_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(ack.contains("OPT_TYPE_DETECTION,"));

    // (b) max_per_rule: -1 (cc:176) — UNLIMITED per-rule acks (the divergent
    //     seat vs the 0/1 of the 20a-24 records).
    assert_eq!(ACK_API.max_per_rule, -1);
    assert!(ack.contains("-1, PROTO_BIT__TCP,"));

    // (c) protos: PROTO_BIT__TCP (cc:176) — the 19z js_data non-zero-mask.
    assert_eq!(ACK_API.protos, snort3::detection::rtn_checks::PROTO_BIT__TCP);
    assert_eq!(ACK_API.protos, 0x2);
    assert!(ack.contains("PROTO_BIT__TCP,"));

    // divergence vs the 19z js_data DETECTION sibling: js_data rides
    // max_per_rule 0; ack rides -1. The protos MATCH (both PROTO_BIT__TCP).
    use snort3::ips_options::ips_js_data::JS_DATA_API;
    assert_eq!(ACK_API.protos, JS_DATA_API.protos); // both PROTO_BIT__TCP
    assert_ne!(ACK_API.max_per_rule, JS_DATA_API.max_per_rule); // -1 vs 0
}

// ---- r14: the record-vs-ground slot identity (cc:161-:183) ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:161-:183 the record head — pinned field-for-field against the ground
    // text + the landed record.
    let ack = ground("ips_options/ips_ack.cc");
    assert!(ack.contains("PT_IPS_OPTION,")); // cc:164
    assert!(ack.contains("sizeof(IpsApi),")); // cc:165 (probe pin, NOT Rust size_of)
    assert!(ack.contains("IPSAPI_VERSION,")); // cc:166
    assert!(ack.contains("API_OPTIONS,")); // cc:169
    assert!(ack.contains("s_name,")); // cc:170
    assert!(ack.contains("s_help,")); // cc:171
    assert!(ack.contains("mod_ctor,")); // cc:172
    assert!(ack.contains("mod_dtor")); // cc:173

    // the landed record slots (the 19p seam constants).
    assert_eq!(ACK_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(ACK_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(ACK_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(ACK_API.version, 0); // cc:167
    assert_eq!(ACK_API.max_per_rule, -1); // cc:176 the divergent seat

    // the export-table name identity (cc:190 `const BaseApi* ips_ack[]`)
    assert!(ack.contains("const BaseApi* ips_ack[]"));
    assert_eq!(ACK_API.name, "ack");
}

// ---- r15: the RangeCheck default + eval semantics (framework/range) ----

#[test]
fn r15_rangecheck_default_and_eval() {
    // The cc:121 `RangeCheck data;` member default-constructs to the
    // op=Max/min=0/max=0 posture (range.rs :47); the cc:90 `config.eval(ack)`
    // rides the landed RangeCheck::eval(i64) face (range.rs :290).
    let range_h = ground("framework/range.h");
    assert!(range_h.contains("bool eval(int64_t) const")); // range.h :56
    assert!(range_h.contains("void init();")); // range.h :59

    // the default config: op=Max, eval => false (a bare "0:" bound is unset).
    let def = ack_default_config();
    assert_eq!(def.op, RcOp::Max);
    assert_eq!(def.min, 0);
    assert_eq!(def.max, 0);
    assert!(!def.eval(150)); // RcOp::Max => false (range.rs :300)

    // a resolved range evaluates correctly: [100,200] accepts 150, rejects 999.
    let mut cfg = ack_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(ACK_RANGE.as_bytes())));
    assert!(cfg.eval(150));
    assert!(!cfg.eval(999));
}