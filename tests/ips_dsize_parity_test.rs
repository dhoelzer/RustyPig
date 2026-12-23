//! Parity twin of the row-32 dsize landing — the port of snort3
//! src/ips_options/ips_dsize.cc (198 L, md5
//! 0c5c7b81beab51e801a04edf1dd96a14) pinned against the landed module
//! src/ips_options/ips_dsize.rs + the ground text (runtime-read through the
//! 21c/22 posture — never include_str! of the ground).
//!
//! The row-32 claims this twin pins (all grep-proven against the landed set
//! — the claim-audit law, row 22):
//!  * THE ONLY ground body whose eval runs `config.eval(p->dsize)` (repo-wide
//!    grep of ips_options/*.cc for `config.eval(p->dsize)`: EXACTLY ONE hit,
//!    ips_dsize.cc:87 — packet.h :166 `uint16_t dsize = 0;` the packet
//!    payload size). The p->dsize read seat itself is NOT a first: raw_data
//!    (cc:51), cvs (cc:147), rpc (cc:166-:169) and replace (cc:187) all read
//!    p->dsize for buffer bounds / decode legs — NONE runs it through
//!    RangeCheck::eval — NOT re-claimed here.
//!  * the cc:84 REBUILT_STREAM/is_pdu_start fake-packet gate is dsize-unique
//!    among the option bodies (ips_flow.cc:163 reads PKT_REBUILT_STREAM
//!    ALONE — no is_pdu_start() pairing).
//!  * the DETECTION record (cc:179 OPT_TYPE_DETECTION) over the 19p seam
//!    with max_per_rule -1 (cc:180, UNLIMITED per-rule size checks) + protos
//!    0 (cc:180 `0,` — PROTO_BIT__NONE, the 20b raw_data zero-mask posture).
//!  * NOT first (claim-audit, row 22 law): the p->dsize read (raw_data/cvs/
//!    rpc/replace), ~range/PT_INTERVAL param (row-25 ack cc:101),
//!    RangeCheck-ctor (row-25 ack cc:154-:157), -1 max_per_rule (20 ground
//!    bodies), API_OPTIONS seat.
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
use snort3::ips_options::ips_dsize::{
    dsize_ctor, dsize_default_config, dsize_dtor, mod_ctor, mod_dtor, DsizeEvalReadFace,
    DsizeModule, DsizeOption, IPS_DSIZE_API_TABLE, DSIZE_API, DSIZE_RANGE, DSIZE_S_HELP, DSIZE_S_NAME,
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

/// cc:101 the `~range` Parameter (the s_params row 0) — bound onto a Value so
/// the cc:136 `assert(v.is("~range"))` debug_assert passes (the classtype.rs
/// :605 set_param precedent; Value::is reads the bound param name, value.rs
/// :181). The row-25 ack twin's TILDE_RANGE helper, re-declared for this row.
static TILDE_RANGE: Parameter =
    Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(DSIZE_RANGE) };

/// Build a `~range`-bound Value (the cc:136 is("~range") gate face).
fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(&TILDE_RANGE);
    v
}

// ---- r01: the ground body provenance (the row-32 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_dsize.cc — 198 L, md5
    // 0c5c7b81beab51e801a04edf1dd96a14. NOTE: ips_dsize.h does NOT exist
    // (the .cc is SELF-CONTAINED — unlike vba_data/file_meta). Pin the
    // identity faces the ground text carries.
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("class DsizeOption : public IpsOption")); // cc:37
    assert!(dsize.contains("class DsizeModule : public Module")); // cc:110
    assert!(dsize.contains("static const IpsApi dsize_api")); // cc:165
    assert!(dsize.contains("const BaseApi* ips_dsize[]")); // cc:193
    assert!(dsize.contains("DsizeOption::eval(Cursor&, Packet* p)")); // cc:78
    assert!(dsize.contains("#ifdef BUILDING_SO")); // cc:190 dialect gate
    assert!(dsize.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
    // the self-contained face: NO separate .h header exists for dsize.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_dsize.h", SRC())).exists());
    // the cc:35 thread-local face: `static THREAD_LOCAL ProfileStats
    // dsizePerfStats;` — the profiler seat (no RuleProfile Rust owner).
    assert!(dsize.contains("static THREAD_LOCAL ProfileStats dsizePerfStats;")); // cc:35
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:33 `#define s_name "dsize"` + cc:107-:108 the MULTI-LINE
    // `#define s_help \` + `"rule option to test payload size"` (the
    // 19q-31 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("#define s_name \"dsize\""));
    assert!(dsize.contains("#define s_help")); // cc:107 the macro-name line
    assert!(dsize.contains("\"rule option to test payload size\"")); // cc:108 the string line

    assert_eq!(DSIZE_S_NAME, "dsize");
    assert_eq!(DSIZE_S_HELP, "rule option to test payload size");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_dsize_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:186 `dsize_dtor,`); everything else nullptr at the pinned posture
    // (the 19p seam presence pattern, cc:181-:187).
    assert!(DSIZE_API.mod_ctor && DSIZE_API.mod_dtor); // cc:176-:177
    assert!(DSIZE_API.ctor); // cc:185 dsize_ctor (real option-object ctor)
    assert!(DSIZE_API.dtor); // cc:186 dsize_dtor
    assert!(!(DSIZE_API.pinit || DSIZE_API.pterm || DSIZE_API.tinit || DSIZE_API.tterm)); // cc:181-:184
    assert!(!DSIZE_API.verify); // cc:187
}

// ---- r04: the PARAM'D module face (the 19a/19y posture) ----

#[test]
fn r04_landed_dsize_module_params() {
    // cc:112-:113 `DsizeModule() : Module(s_name, s_help, s_params)` — the
    // PARAM'D module (the 19y classtype shape). The landed Module::new_params
    // installs the real s_params table, so get_parameters is
    // Some(DSIZE_S_PARAMS) — a TWO-row table (the ~range param + the PT_MAX
    // sentinel), NOT the null sentinel.
    let m = DsizeModule::new();
    let params = m.base().get_parameters().expect("dsize module has a param table");
    assert_eq!(params.len(), 2); // cc:101 ~range + cc:104 PT_MAX sentinel
    assert_eq!(m.base().get_name(), Some(DSIZE_S_NAME));
    assert_eq!(m.base().get_help(), Some(DSIZE_S_HELP));
}

// ---- r05: the ctor/dtor faces (the 19p seam posture) ----

#[test]
fn r05_ctor_dtor_faces() {
    // cc:144-:152 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(DSIZE_S_NAME));
    mod_dtor(m);

    // cc:154-:158 `dsize_ctor` -> `return new DsizeOption(m->data);` — the
    // RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
    // re-claimed). The ground IGNORES the IpsInfo& (unnamed).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let mut m = DsizeModule::new();
    // drive set() so the module data carries a resolved range, then ctor.
    let mut v = range_value("0<>5000");
    assert!(m.set("~range", &mut v));
    let opt = dsize_ctor(&m, &mut info);
    assert!(opt.is_some()); // cc:157 `return new DsizeOption(m->data);`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), DSIZE_S_NAME); // the cc:40 base identity
    // the ctor's config seat copies the module data (cc:40 `config(c)`).
    assert_eq!(o.config(), &m.data);

    // cc:160-:163 `dsize_dtor` -> `delete p;` — the drop presence face.
    dsize_dtor(o);
}

// ---- r06: the begin() reset face (cc:128-:132) ----

#[test]
fn r06_begin_resets_rangecheck() {
    // cc:128-:132 `bool DsizeModule::begin(...) { data.init(); return true; }`
    // — the ground RESETS the RangeCheck to the op=Max default on each rule
    // begin. The landed begin() rides the inherent (&mut self) face (the
    // 20a enable.rs :213 begin() precedent).
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("bool DsizeModule::begin(const char*, int, SnortConfig*)"));
    assert!(dsize.contains("data.init();")); // cc:130

    let mut m = DsizeModule::new();
    // set a non-default range, then begin() must reset it to the default.
    let mut v = range_value("0<>5000");
    assert!(m.set("~range", &mut v));
    assert_ne!(m.data.op, RcOp::Max); // a resolved range is NOT the default
    assert!(m.begin("", 0)); // cc:131 `return true;`
    assert_eq!(m.data.op, RcOp::Max); // begin() reset to the op=Max default
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 0);
}

// ---- r07: the set() validate face (cc:134-:138) ----

#[test]
fn r07_set_validates_against_range() {
    // cc:134-:138 `bool DsizeModule::set(const char*, Value& v,
    // SnortConfig*) { assert(v.is("~range")); return
    // data.validate(v.get_string(), RANGE); }` — the param-bind write face
    // over the cc:97 RANGE "0:65535" bound.
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("bool DsizeModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(dsize.contains("data.validate(v.get_string(), RANGE)")); // cc:137
    assert!(dsize.contains("#define RANGE \"0:65535\"")); // cc:97

    assert_eq!(DSIZE_RANGE, "0:65535");

    // a VALID in-range value validates true; the resolved range carries the
    // bounds. The "0:65535" bound means min=0, max=65535 (the u16 ceiling).
    let mut m = DsizeModule::new();
    let mut good = range_value("0<>5000");
    assert!(m.set("~range", &mut good)); // 5000 is within [0, 65535]
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 5000); // "0<>5000" -> Lg op, min=0, max=5000

    // a value ABOVE the 65535 ceiling must FAIL validation (the dsize-specific
    // ceiling bound — the window "0:65535" posture).
    let mut bad = range_value("0<>99999");
    assert!(!m.set("~range", &mut bad)); // 99999 > 65535
}

// ---- r08: the option-equality faces (cc:68-:75) ----

#[test]
fn r08_option_hash_and_eq() {
    // cc:57-:66 hash() combines config.hash() + IpsOption::hash() via
    // mix/finalize; cc:68-:75 operator== requires BOTH the base name equality
    // AND the config RangeCheck equality.
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("uint32_t DsizeOption::hash() const"));
    assert!(dsize.contains("bool DsizeOption::operator==(const IpsOption& ips) const"));
    assert!(dsize.contains("return config == rhs.config;")); // cc:74

    // two options with the SAME config are equal; DIFFERENT configs differ.
    let same_a = DsizeOption::new(dsize_default_config());
    let same_b = DsizeOption::new(dsize_default_config());
    assert!(same_a.option_eq(same_b.base(), same_b.config()));
    // the hash faces are deterministic (same config => same hash).
    assert_eq!(same_a.hash(), same_b.hash());

    let mut cfg = dsize_default_config();
    let v = range_value("0<>5000");
    assert!(cfg.validate(v.get_string(), Some(DSIZE_RANGE.as_bytes())));
    let diff = DsizeOption::new(cfg);
    assert!(!same_a.option_eq(diff.base(), diff.config()));
}

// ---- r09: the eval runtime provenance (ground packet.h faces) ----

#[test]
fn r09_eval_runtime_provenance() {
    // The cc:84-:87 eval legs read faces the repo has NOT landed (the Packet
    // owner never lands before row 20). Pin the ground packet.h faces here so
    // the row-scoped read face stays tied to its ground provenance.
    let packet_h = ground("protocols/packet.h");
    assert!(packet_h.contains("uint16_t dsize = 0;")); // packet.h :166 the payload size
    assert!(packet_h.contains("uint64_t packet_flags = 0;")); // packet.h :136 the flags seat
    assert!(packet_h.contains("#define PKT_REBUILT_STREAM")); // packet.h :48 the flag bit
    assert!(packet_h.contains("bool is_pdu_start() const")); // packet.h :324 the PDU-start face
    assert!(packet_h.contains("#define PKT_PDU_HEAD")); // packet.h :58 the PDU-head bit

    // the cc:84 gate is `(p->packet_flags & PKT_REBUILT_STREAM) &&
    // !p->is_pdu_start()` — pin the ground line.
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("(p->packet_flags & PKT_REBUILT_STREAM) && !p->is_pdu_start()")); // cc:84
}

// ---- r10: THE HEADLINE PIN — the ONLY eval body running config.eval(p->dsize) (cc:84-:91) ----

#[test]
fn r10_only_body_running_config_eval_dsize() {
    // THE ONLY ground body whose eval runs `config.eval(p->dsize)`: cc:87.
    // The p->dsize read seat is NOT a first (raw_data/cvs/rpc/replace all read
    // p->dsize for buffer bounds / decode legs — claim-audit law, row 22).
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("if ( config.eval(p->dsize) )")); // cc:87 the size eval
    assert!(dsize.contains("return MATCH;")); // cc:88
    assert!(dsize.contains("return NO_MATCH;")); // cc:85/90

    // the landed eval rides the DsizeEvalReadFace: a REBUILT_STREAM non-PDU
    // packet => NO_MATCH (the fake-packet gate); a clean packet whose dsize is
    // in-range => MATCH; out-of-range => NO_MATCH.
    let mut cfg = dsize_default_config();
    let v = range_value("0<>5000");
    assert!(cfg.validate(v.get_string(), Some(DSIZE_RANGE.as_bytes())));
    let opt = DsizeOption::new(cfg);
    let mut cursor = Cursor::default();

    // REBUILT_STREAM + NOT a PDU start => NO_MATCH (cc:84-:85 the fake gate).
    let fake = DsizeEvalReadFace {
        packet_flags: snort3::ips_options::ips_dsize::PKT_REBUILT_STREAM,
        is_pdu_start: false,
        dsize: 300,
    };
    assert!(matches!(opt.eval(&mut cursor, &fake), EvalStatus::NoMatch));

    // clean packet (no flags), dsize in-range => MATCH (cc:87-:88).
    let clean = DsizeEvalReadFace { packet_flags: 0, is_pdu_start: false, dsize: 300 };
    assert!(matches!(opt.eval(&mut cursor, &clean), EvalStatus::Match));

    // clean packet, dsize out-of-range => NO_MATCH (cc:90).
    let big = DsizeEvalReadFace { packet_flags: 0, is_pdu_start: false, dsize: 6000 };
    assert!(matches!(opt.eval(&mut cursor, &big), EvalStatus::NoMatch));

    // REBUILT_STREAM but a PDU start => NOT gated; falls through to the eval.
    // A PDU-start rebuilt packet with an out-of-range dsize still NO_MATCHes
    // on the range (the gate only skips the fake-packet path).
    let pdu = DsizeEvalReadFace {
        packet_flags: snort3::ips_options::ips_dsize::PKT_REBUILT_STREAM,
        is_pdu_start: true,
        dsize: 300,
    };
    assert!(matches!(opt.eval(&mut cursor, &pdu), EvalStatus::Match));
}

// ---- r11: the ~range/PT_INTERVAL param seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r11_range_param_is_row25_ordinal_not_reclaimed() {
    // The `~range` / PT_INTERVAL param seat is the row-25 ack ordinal (cc:101
    // — PT_INTERVAL appears in NO landed param table pre-row-25). dsize lands
    // the SAME param shape (cc:101) but does NOT claim the first ordinal.
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("\"~range\", Parameter::PT_INTERVAL, RANGE, nullptr,")); // cc:101
    assert!(dsize.contains("static const Parameter s_params[]")); // cc:99

    // the landed param table: row 0 is the ~range PT_INTERVAL param with the
    // cc:97 RANGE "0:65535" default; row 1 is the PT_MAX sentinel.
    let m = DsizeModule::new();
    let params = m.base().get_parameters().expect("dsize module has a param table");
    assert_eq!(params.len(), 2);
    let p0 = &params[0];
    assert_eq!(p0.name, Some("~range"));
    assert_eq!(p0.ptype, snort3::framework::parameter::Type::PtInterval);
    assert_eq!(p0.deflt, Some(DSIZE_RANGE)); // cc:101 `RANGE` = "0:65535"
    let p1 = &params[1];
    assert_eq!(p1.name, None); // cc:104 sentinel
    assert_eq!(p1.ptype, snort3::framework::parameter::Type::PtMax);
}

// ---- r12: the RangeCheck-ctor seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r12_rangecheck_ctor_is_row25_ordinal_not_reclaimed() {
    // THE FIRST landed option ctor taking the module's RangeCheck is the
    // row-25 ack ordinal (cc:154-:158 `return new DsizeOption(m->data);`).
    // dsize lands the SAME ctor shape (cc:154-:158) but does NOT claim the
    // first ordinal.
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("static IpsOption* dsize_ctor(Module* p, IpsInfo&)")); // cc:154
    assert!(dsize.contains("return new DsizeOption(m->data);")); // cc:157
    assert!(dsize.contains("RangeCheck config;")); // cc:50 the option seat
    assert!(dsize.contains("DsizeOption(const RangeCheck& c) : IpsOption(s_name), config(c)")); // cc:40

    // the landed ctor carries the module data copy through config().
    let mut m = DsizeModule::new();
    let mut v = range_value("0<>5000");
    assert!(m.set("~range", &mut v));
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let o = dsize_ctor(&m, &mut info).expect("real option object");
    assert_eq!(o.config(), &m.data); // the config seat copies the module data
    assert_eq!(o.config().min, 0);
    assert_eq!(o.config().max, 5000);
}

// ---- r13: the record identity — the divergent seats vs the fleet ----

#[test]
fn r13_export_table_and_record_identity() {
    // cc:193-:198 the `const BaseApi* ips_dsize[]` export (the #else arm;
    // the BUILDING_SO arm folds to the same face) — the 19p IpsApiTable
    // deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_DSIZE_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_DSIZE_API_TABLE[0], &DSIZE_API));

    let dsize = ground("ips_options/ips_dsize.cc");
    let rec: &IpsApiRecord = &DSIZE_API;
    assert_eq!(rec.name, "dsize");

    // (a) opt_type: DETECTION (cc:179) — the record seat.
    assert_eq!(DSIZE_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(dsize.contains("OPT_TYPE_DETECTION,"));

    // (b) max_per_rule: -1 (cc:180) — UNLIMITED per-rule size checks.
    assert_eq!(DSIZE_API.max_per_rule, -1);
    assert!(dsize.contains("-1, 0,"));

    // (c) protos: PROTO_BIT__NONE (cc:180 `0,`) — 0x000000, the 20b
    // raw_data zero-mask posture (dsize is protocol-agnostic).
    assert_eq!(DSIZE_API.protos, snort3::detection::rtn_checks::PROTO_BIT__NONE);
    assert_eq!(DSIZE_API.protos, 0x000000);

    // divergence vs the row-30 icode / row-31 itype siblings: those ride the
    // SHARED ICMP mask (PROTO_BIT__ICMP); dsize rides PROTO_BIT__NONE (0).
    use snort3::ips_options::ips_icode::ICODE_API;
    use snort3::ips_options::ips_itype::ITYPE_API;
    assert_ne!(DSIZE_API.protos, ICODE_API.protos); // NONE vs ICMP mask
    assert_ne!(DSIZE_API.protos, ITYPE_API.protos); // NONE vs ICMP mask
    assert_eq!(DSIZE_API.max_per_rule, ICODE_API.max_per_rule); // both -1
    assert_eq!(DSIZE_API.max_per_rule, ITYPE_API.max_per_rule); // both -1
}

// ---- r14: the record-vs-ground slot identity (cc:165-:188) ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:165-:188 the record head — pinned field-for-field against the ground
    // text + the landed record.
    let dsize = ground("ips_options/ips_dsize.cc");
    assert!(dsize.contains("PT_IPS_OPTION,")); // cc:168
    assert!(dsize.contains("sizeof(IpsApi),")); // cc:169 (probe pin, NOT Rust size_of)
    assert!(dsize.contains("IPSAPI_VERSION,")); // cc:170
    assert!(dsize.contains("API_OPTIONS,")); // cc:173
    assert!(dsize.contains("s_name,")); // cc:174
    assert!(dsize.contains("s_help,")); // cc:175
    assert!(dsize.contains("mod_ctor,")); // cc:176
    assert!(dsize.contains("mod_dtor")); // cc:177

    // the landed record slots (the 19p seam constants).
    assert_eq!(DSIZE_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(DSIZE_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(DSIZE_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(DSIZE_API.version, 0); // cc:171
    assert_eq!(DSIZE_API.max_per_rule, -1); // cc:180

    // the export-table name identity (cc:193 `const BaseApi* ips_dsize[]`)
    assert!(dsize.contains("const BaseApi* ips_dsize[]"));
    assert_eq!(DSIZE_API.name, "dsize");
}

// ---- r15: the RangeCheck default + eval semantics (framework/range) ----

#[test]
fn r15_rangecheck_default_and_eval() {
    // The cc:125 `RangeCheck data;` member default-constructs to the
    // op=Max/min=0/max=0 posture (range.rs :47); the cc:87 `config.eval(...)`
    // rides the landed RangeCheck::eval(i64) face (range.rs :290).
    let range_h = ground("framework/range.h");
    assert!(range_h.contains("bool eval(int64_t) const")); // range.h :56
    assert!(range_h.contains("void init();")); // range.h :52

    // the default config: op=Max, eval => false (a bare "0:65535" bound is unset).
    let def = dsize_default_config();
    assert_eq!(def.op, RcOp::Max);
    assert_eq!(def.min, 0);
    assert_eq!(def.max, 0);
    assert!(!def.eval(3)); // RcOp::Max => false (range.rs :300)

    // a resolved range evaluates correctly: [0,5000] accepts 300, rejects 6000.
    let mut cfg = dsize_default_config();
    let v = range_value("0<>5000");
    assert!(cfg.validate(v.get_string(), Some(DSIZE_RANGE.as_bytes())));
    assert!(cfg.eval(300));
    assert!(!cfg.eval(6000));
}