//! Parity twin of the row-27 seq landing — the port of snort3
//! src/ips_options/ips_seq.cc (195 L, md5
//! 17625fe218d6b7a61aaf6d2b8f7c26f9) pinned against the landed module
//! src/ips_options/ips_seq.rs + the ground text (runtime-read through the
//! 21c/22 posture — never include_str! of the ground).
//!
//! The row-27 claims this twin pins (all grep-proven against the landed set
//! — the claim-audit law, row 22):
//!  * THE ONLY ground body reading `p->ptrs.tcph->seq()` (repo-wide grep of
//!    ips_options/*.cc for `tcph->seq()`: EXACTLY ONE hit, ips_seq.cc:84 —
//!    tcp.h :116-:117 `seq()` = ntohl(th_seq)). The TCP-header read seat
//!    itself is the row-25 ack ordinal (cc:84-:88 `p->ptrs.tcph->ack()`) —
//!    NOT re-claimed here.
//!  * the DETECTION record (cc:176 OPT_TYPE_DETECTION) over the 19p seam with
//!    max_per_rule -1 (cc:177, UNLIMITED per-rule seqs) + protos
//!    PROTO_BIT__TCP (cc:177, the row-25 ack mask posture).
//!  * NOT first (claim-audit, row 22 law): the TCP-header read (row-25 ack),
//!    ~range/PT_INTERVAL param (row-25 ack cc:100), RangeCheck-ctor (row-25
//!    ack cc:150-:154), -1 max_per_rule (20 ground bodies), PROTO_BIT__TCP
//!    (row-25 ack + 19z js_data), API_OPTIONS seat.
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
use snort3::ips_options::ips_seq::{
    IPS_SEQ_API_TABLE, SeqEvalReadFace, SeqModule, SEQ_API, SEQ_RANGE, SEQ_S_HELP, SEQ_S_NAME,
    TcpSeqOption, mod_ctor, mod_dtor, seq_ctor, seq_default_config, seq_dtor,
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

/// cc:98 the `~range` Parameter (the s_params row 0) — bound onto a Value so
/// the cc:133 `assert(v.is("~range"))` debug_assert passes (the classtype.rs
/// :605 set_param precedent; Value::is reads the bound param name, value.rs
/// :181). The row-25 ack twin's TILDE_RANGE helper, re-declared for this row.
static TILDE_RANGE: Parameter =
    Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(SEQ_RANGE) };

/// Build a `~range`-bound Value (the cc:133 is("~range") gate face).
fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(&TILDE_RANGE);
    v
}

// ---- r01: the ground body provenance (the row-27 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_seq.cc — 195 L, md5
    // 17625fe218d6b7a61aaf6d2b8f7c26f9. NOTE: ips_seq.h does NOT exist (the
    // .cc is SELF-CONTAINED — unlike vba_data/file_meta). Pin the identity
    // faces the ground text carries.
    let seq = ground("ips_options/ips_seq.cc");
    assert!(seq.contains("class TcpSeqOption : public IpsOption")); // cc:38
    assert!(seq.contains("class SeqModule : public Module")); // cc:107
    assert!(seq.contains("static const IpsApi seq_api")); // cc:162
    assert!(seq.contains("const BaseApi* ips_seq[]")); // cc:190
    assert!(seq.contains("TcpSeqOption::eval(Cursor&, Packet* p)")); // cc:77
    assert!(seq.contains("#ifdef BUILDING_SO")); // cc:187 dialect gate
    assert!(seq.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
    // the self-contained face: NO separate .h header exists for seq.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_seq.h", SRC())).exists());
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:34 `#define s_name "seq"` + cc:104-:105 the MULTI-LINE
    // `#define s_help \` + `"rule option to check TCP sequence number"` (the
    // 19q-26 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let seq = ground("ips_options/ips_seq.cc");
    assert!(seq.contains("#define s_name \"seq\""));
    assert!(seq.contains("#define s_help")); // cc:104 the macro-name line
    assert!(seq.contains("\"rule option to check TCP sequence number\"")); // cc:105 the string line

    assert_eq!(SEQ_S_NAME, "seq");
    assert_eq!(SEQ_S_HELP, "rule option to check TCP sequence number");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_seq_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:183 `seq_dtor,`); everything else nullptr at the pinned posture
    // (the 19p seam presence pattern, cc:178-:184).
    assert!(SEQ_API.mod_ctor && SEQ_API.mod_dtor); // cc:173-:174
    assert!(SEQ_API.ctor); // cc:182 seq_ctor (real option-object ctor)
    assert!(SEQ_API.dtor); // cc:183 seq_dtor
    assert!(!(SEQ_API.pinit || SEQ_API.pterm || SEQ_API.tinit || SEQ_API.tterm)); // cc:178-:181
    assert!(!SEQ_API.verify); // cc:184
}

// ---- r04: the PARAM'D module face (the 19a/19y posture) ----

#[test]
fn r04_landed_seq_module_params() {
    // cc:110 `SeqModule() : Module(s_name, s_help, s_params) { }` — the
    // PARAM'D module (the 19y classtype shape). The landed Module::new_params
    // installs the real s_params table, so get_parameters is Some(SEQ_S_PARAMS)
    // — a TWO-row table (the ~range param + the PT_MAX sentinel), NOT the
    // null sentinel.
    let m = SeqModule::new();
    let params = m.base().get_parameters().expect("seq module has a param table");
    assert_eq!(params.len(), 2); // cc:98 ~range + cc:101 PT_MAX sentinel
    assert_eq!(m.base().get_name(), Some(SEQ_S_NAME));
    assert_eq!(m.base().get_help(), Some(SEQ_S_HELP));
}

// ---- r05: the ctor/dtor faces (the 19p seam posture) ----

#[test]
fn r05_ctor_dtor_faces() {
    // cc:141-:149 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(SEQ_S_NAME));
    mod_dtor(m);

    // cc:151-:155 `seq_ctor` -> `return new TcpSeqOption(m->data);` — the
    // RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
    // re-claimed). The ground IGNORES the IpsInfo& (unnamed).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let mut m = SeqModule::new();
    // drive set() so the module data carries a resolved range, then ctor.
    let mut v = range_value("100<>200");
    assert!(m.set("~range", &mut v));
    let opt = seq_ctor(&m, &mut info);
    assert!(opt.is_some()); // cc:154 `return new TcpSeqOption(m->data);`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), SEQ_S_NAME); // the cc:41 base identity
    // the ctor's config seat copies the module data (cc:41 `config(c)`).
    assert_eq!(o.config(), &m.data);

    // cc:157-:160 `seq_dtor` -> `delete p;` — the drop presence face.
    seq_dtor(o);
}

// ---- r06: the begin() reset face (cc:125-:129) ----

#[test]
fn r06_begin_resets_rangecheck() {
    // cc:125-:129 `bool SeqModule::begin(...) { data.init(); return true; }`
    // — the ground RESETS the RangeCheck to the op=Max default on each rule
    // begin. The landed begin() rides the inherent (&mut self) face (the
    // 20a enable.rs :213 begin() precedent).
    let seq = ground("ips_options/ips_seq.cc");
    assert!(seq.contains("bool SeqModule::begin(const char*, int, SnortConfig*)"));
    assert!(seq.contains("data.init();")); // cc:127

    let mut m = SeqModule::new();
    // set a non-default range, then begin() must reset it to the default.
    let mut v = range_value("100<>200");
    assert!(m.set("~range", &mut v));
    assert_ne!(m.data.op, RcOp::Max); // a resolved range is NOT the default
    assert!(m.begin("", 0)); // cc:128 `return true;`
    assert_eq!(m.data.op, RcOp::Max); // begin() reset to the op=Max default
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 0);
}

// ---- r07: the set() validate face (cc:131-:135) ----

#[test]
fn r07_set_validates_against_range() {
    // cc:131-:135 `bool SeqModule::set(const char*, Value& v, SnortConfig*)
    // { assert(v.is("~range")); return data.validate(v.get_string(), RANGE);
    // }` — the param-bind write face over the cc:94 RANGE "0:" bound.
    let seq = ground("ips_options/ips_seq.cc");
    assert!(seq.contains("bool SeqModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(seq.contains("data.validate(v.get_string(), RANGE)")); // cc:134
    assert!(seq.contains("#define RANGE \"0:\"")); // cc:94

    assert_eq!(SEQ_RANGE, "0:");

    // a VALID in-range value validates true; the resolved range carries the
    // bounds. The "0:" bound means min=0, max=hi.
    let mut m = SeqModule::new();
    let mut good = range_value("0<>50");
    assert!(m.set("~range", &mut good)); // 50 is within [0, hi)
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 50); // "0<>50" -> Lg op, min=0, max=50
}

// ---- r08: the option-equality faces (cc:68-:75) ----

#[test]
fn r08_option_hash_and_eq() {
    // cc:57-:66 hash() combines config.hash() + IpsOption::hash() via
    // mix/finalize; cc:68-:75 operator== requires BOTH the base name equality
    // AND the config RangeCheck equality.
    let seq = ground("ips_options/ips_seq.cc");
    assert!(seq.contains("uint32_t TcpSeqOption::hash() const"));
    assert!(seq.contains("bool TcpSeqOption::operator==(const IpsOption& ips) const"));
    assert!(seq.contains("return ( config == rhs.config );")); // cc:74

    // two options with the SAME config are equal; DIFFERENT configs differ.
    let same_a = TcpSeqOption::new(seq_default_config());
    let same_b = TcpSeqOption::new(seq_default_config());
    assert!(same_a.option_eq(same_b.base(), same_b.config()));
    // the hash faces are deterministic (same config => same hash).
    assert_eq!(same_a.hash(), same_b.hash());

    let mut cfg = seq_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(SEQ_RANGE.as_bytes())));
    let diff = TcpSeqOption::new(cfg);
    assert!(!same_a.option_eq(diff.base(), diff.config()));
}

// ---- r09: the eval runtime provenance (ground tcp.h / packet.h) ----

#[test]
fn r09_eval_runtime_provenance() {
    // The cc:84 `p->ptrs.tcph->seq()` eval legs read faces the repo has NOT
    // landed (the Packet/TcpHeader owners never land before row 20). Pin the
    // ground tcp.h faces here so the row-scoped read face stays tied to its
    // ground provenance.
    let tcp_h = ground("protocols/tcp.h");
    assert!(tcp_h.contains("uint32_t seq() const")); // tcp.h :116
    assert!(tcp_h.contains("return ntohl(th_seq);")); // tcp.h :117
    assert!(tcp_h.contains("uint32_t th_seq;")); // tcp.h :83 the member face

    // the cc:81 `!p->ptrs.tcph` gate reads the packet TCP-header pointer.
    // packet.h :168 declares `DecodeData ptrs;` (the ptrs seat); the tcph
    // member lives in framework/decode_data.h :166.
    let packet_h = ground("protocols/packet.h");
    assert!(packet_h.contains("DecodeData ptrs;")); // packet.h :168 the ptrs seat
    let decode_h = ground("framework/decode_data.h");
    assert!(decode_h.contains("tcph")); // decode_data.h :166 the tcph member
}

// ---- r10: THE HEADLINE PIN — the ONLY body reading tcph->seq() (cc:81-:88) ----

#[test]
fn r10_only_body_reading_tcph_seq() {
    // THE ONLY ground body reading `p->ptrs.tcph->seq()`: cc:84. The TCP-header
    // read seat itself is the row-25 ack ordinal (cc:84-:88 `p->ptrs.tcph->ack()`)
    // — NOT re-claimed here (claim-audit law, row 22).
    let seq = ground("ips_options/ips_seq.cc");
    assert!(seq.contains("if (!p->ptrs.tcph)")); // cc:81 the gate
    assert!(seq.contains("if ( config.eval(p->ptrs.tcph->seq()) )")); // cc:84 the seq read
    assert!(seq.contains("return MATCH;")); // cc:85
    assert!(seq.contains("return NO_MATCH;")); // cc:82/87

    // the landed eval rides the SeqEvalReadFace: no tcph => NO_MATCH; a
    // tcph whose seq is in-range => MATCH; out-of-range => NO_MATCH.
    let mut cfg = seq_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(SEQ_RANGE.as_bytes())));
    let opt = TcpSeqOption::new(cfg);
    let mut cursor = Cursor::default();

    // no tcph => NO_MATCH (cc:81-:82).
    let no_tcph = SeqEvalReadFace { has_tcph: false, seq: 150 };
    assert!(matches!(opt.eval(&mut cursor, &no_tcph), EvalStatus::NoMatch));

    // tcph present, seq in-range => MATCH (cc:84-:85).
    let in_range = SeqEvalReadFace { has_tcph: true, seq: 150 };
    assert!(matches!(opt.eval(&mut cursor, &in_range), EvalStatus::Match));

    // tcph present, seq out-of-range => NO_MATCH (cc:87).
    let out_range = SeqEvalReadFace { has_tcph: true, seq: 999 };
    assert!(matches!(opt.eval(&mut cursor, &out_range), EvalStatus::NoMatch));
}

// ---- r11: the ~range/PT_INTERVAL param seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r11_range_param_is_row25_ordinal_not_reclaimed() {
    // The `~range` / PT_INTERVAL param seat is the row-25 ack ordinal (cc:100
    // — PT_INTERVAL appears in NO landed param table pre-row-25). seq lands
    // the SAME param shape (cc:98) but does NOT claim the first ordinal.
    let seq = ground("ips_options/ips_seq.cc");
    assert!(seq.contains("\"~range\", Parameter::PT_INTERVAL, RANGE, nullptr,")); // cc:98
    assert!(seq.contains("static const Parameter s_params[]")); // cc:96

    // the landed param table: row 0 is the ~range PT_INTERVAL param with the
    // cc:94 RANGE "0:" default; row 1 is the PT_MAX sentinel.
    let m = SeqModule::new();
    let params = m.base().get_parameters().expect("seq module has a param table");
    assert_eq!(params.len(), 2);
    let p0 = &params[0];
    assert_eq!(p0.name, Some("~range"));
    assert_eq!(p0.ptype, snort3::framework::parameter::Type::PtInterval);
    assert_eq!(p0.deflt, Some(SEQ_RANGE)); // cc:98 `RANGE` = "0:"
    let p1 = &params[1];
    assert_eq!(p1.name, None); // cc:101 sentinel
    assert_eq!(p1.ptype, snort3::framework::parameter::Type::PtMax);
}

// ---- r12: the RangeCheck-ctor seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r12_rangecheck_ctor_is_row25_ordinal_not_reclaimed() {
    // THE FIRST landed option ctor taking the module's RangeCheck is the
    // row-25 ack ordinal (cc:150-:154 `return new TcpAckOption(m->data);`).
    // seq lands the SAME ctor shape (cc:151-:155 `return new
    // TcpSeqOption(m->data);`) but does NOT claim the first ordinal.
    let seq = ground("ips_options/ips_seq.cc");
    assert!(seq.contains("static IpsOption* seq_ctor(Module* p, IpsInfo&)")); // cc:151
    assert!(seq.contains("return new TcpSeqOption(m->data);")); // cc:154
    assert!(seq.contains("RangeCheck config;")); // cc:50 the option seat
    assert!(seq.contains("TcpSeqOption(const RangeCheck& c) : IpsOption(s_name), config(c)")); // cc:41

    // the landed ctor carries the module data copy through config().
    let mut m = SeqModule::new();
    let mut v = range_value("10<>20");
    assert!(m.set("~range", &mut v));
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let o = seq_ctor(&m, &mut info).expect("real option object");
    assert_eq!(o.config(), &m.data); // the config seat copies the module data
    assert_eq!(o.config().min, 10);
    assert_eq!(o.config().max, 20);
}

// ---- r13: the record identity — the divergent seats vs the fleet ----

#[test]
fn r13_export_table_and_record_identity() {
    // cc:190-:195 the `const BaseApi* ips_seq[]` export (the #else arm; the
    // BUILDING_SO arm folds to the same face) — the 19p IpsApiTable
    // deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_SEQ_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_SEQ_API_TABLE[0], &SEQ_API));

    let seq = ground("ips_options/ips_seq.cc");
    let rec: &IpsApiRecord = &SEQ_API;
    assert_eq!(rec.name, "seq");

    // (a) opt_type: DETECTION (cc:176) — the record seat.
    assert_eq!(SEQ_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(seq.contains("OPT_TYPE_DETECTION,"));

    // (b) max_per_rule: -1 (cc:177) — UNLIMITED per-rule seqs.
    assert_eq!(SEQ_API.max_per_rule, -1);
    assert!(seq.contains("-1, PROTO_BIT__TCP,"));

    // (c) protos: PROTO_BIT__TCP (cc:177) — the row-25 ack mask posture.
    assert_eq!(SEQ_API.protos, snort3::detection::rtn_checks::PROTO_BIT__TCP);
    assert_eq!(SEQ_API.protos, 0x2);
    assert!(seq.contains("PROTO_BIT__TCP,"));

    // divergence vs the row-25 ack sibling: ack rides PROTO_BIT__TCP with the
    // -1 seat; seq mirrors BOTH. The distinguishing face is the read field
    // (seq() vs ack()), NOT the record.
    use snort3::ips_options::ips_ack::ACK_API;
    assert_eq!(SEQ_API.protos, ACK_API.protos); // both PROTO_BIT__TCP
    assert_eq!(SEQ_API.max_per_rule, ACK_API.max_per_rule); // both -1
}

// ---- r14: the record-vs-ground slot identity (cc:162-:184) ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:162-:184 the record head — pinned field-for-field against the ground
    // text + the landed record.
    let seq = ground("ips_options/ips_seq.cc");
    assert!(seq.contains("PT_IPS_OPTION,")); // cc:165
    assert!(seq.contains("sizeof(IpsApi),")); // cc:166 (probe pin, NOT Rust size_of)
    assert!(seq.contains("IPSAPI_VERSION,")); // cc:167
    assert!(seq.contains("API_OPTIONS,")); // cc:170
    assert!(seq.contains("s_name,")); // cc:171
    assert!(seq.contains("s_help,")); // cc:172
    assert!(seq.contains("mod_ctor,")); // cc:173
    assert!(seq.contains("mod_dtor")); // cc:174

    // the landed record slots (the 19p seam constants).
    assert_eq!(SEQ_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(SEQ_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(SEQ_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(SEQ_API.version, 0); // cc:168
    assert_eq!(SEQ_API.max_per_rule, -1); // cc:177

    // the export-table name identity (cc:190 `const BaseApi* ips_seq[]`)
    assert!(seq.contains("const BaseApi* ips_seq[]"));
    assert_eq!(SEQ_API.name, "seq");
}

// ---- r15: the RangeCheck default + eval semantics (framework/range) ----

#[test]
fn r15_rangecheck_default_and_eval() {
    // The cc:122 `RangeCheck data;` member default-constructs to the
    // op=Max/min=0/max=0 posture (range.rs :47); the cc:84 `config.eval(...)`
    // rides the landed RangeCheck::eval(i64) face (range.rs :290).
    let range_h = ground("framework/range.h");
    assert!(range_h.contains("bool eval(int64_t) const")); // range.h :56
    assert!(range_h.contains("void init();")); // range.h :59

    // the default config: op=Max, eval => false (a bare "0:" bound is unset).
    let def = seq_default_config();
    assert_eq!(def.op, RcOp::Max);
    assert_eq!(def.min, 0);
    assert_eq!(def.max, 0);
    assert!(!def.eval(150)); // RcOp::Max => false (range.rs :300)

    // a resolved range evaluates correctly: [100,200] accepts 150, rejects 999.
    let mut cfg = seq_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(SEQ_RANGE.as_bytes())));
    assert!(cfg.eval(150));
    assert!(!cfg.eval(999));
}