//! Parity twin of the row-30 icode landing — the port of snort3
//! src/ips_options/ips_icode.cc (196 L, md5
//! 43923b094794715771df15992ec7452b) pinned against the landed module
//! src/ips_options/ips_icode.rs + the ground text (runtime-read through the
//! 21c/22 posture — never include_str! of the ground).
//!
//! The row-30 claims this twin pins (all grep-proven against the landed set
//! — the claim-audit law, row 22):
//!  * THE ONLY ground body reading `p->ptrs.icmph->code` (repo-wide grep of
//!    ips_options/*.cc for `icmph->code`: EXACTLY ONE hit, ips_icode.cc:85 —
//!    icmp4.h :117 `IcmpCode code;`, enum IcmpCode : std::uint8_t at :58).
//!    The ICMP-header read seat itself is NOT a first: the sibling
//!    icmp_id/icmp_seq bodies and the sibling itype read (ips_itype.cc:85
//!    `p->ptrs.icmph->type`) all read `p->ptrs.icmph` — NOT re-claimed here.
//!  * the DETECTION record (cc:177 OPT_TYPE_DETECTION) over the 19p seam with
//!    max_per_rule -1 (cc:178, UNLIMITED per-rule code checks) + protos
//!    PROTO_BIT__ICMP (cc:178, 0x000008 — the sibling icmp_id/icmp_seq/itype
//!    mask posture).
//!  * NOT first (claim-audit, row 22 law): the ICMP-header read (sibling
//!    icmp_id/icmp_seq/itype), ~range/PT_INTERVAL param (row-25 ack cc:99),
//!    RangeCheck-ctor (row-25 ack cc:152-:155), -1 max_per_rule (20 ground
//!    bodies), PROTO_BIT__ICMP (sibling icmp_id/icmp_seq/itype records),
//!    API_OPTIONS seat.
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
use snort3::ips_options::ips_icode::{
    ICODE_API, ICODE_RANGE, ICODE_S_HELP, ICODE_S_NAME, IPS_ICODE_API_TABLE, IcodeEvalReadFace,
    IcodeModule, IcodeOption, mod_ctor, mod_dtor, icode_ctor, icode_default_config, icode_dtor,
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
/// the cc:134 `assert(v.is("~range"))` debug_assert passes (the classtype.rs
/// :605 set_param precedent; Value::is reads the bound param name, value.rs
/// :181). The row-25 ack twin's TILDE_RANGE helper, re-declared for this row.
static TILDE_RANGE: Parameter =
    Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(ICODE_RANGE) };

/// Build a `~range`-bound Value (the cc:134 is("~range") gate face).
fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(&TILDE_RANGE);
    v
}

// ---- r01: the ground body provenance (the row-30 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_icode.cc — 196 L, md5
    // 43923b094794715771df15992ec7452b. NOTE: ips_icode.h does NOT exist
    // (the .cc is SELF-CONTAINED — unlike vba_data/file_meta). Pin the
    // identity faces the ground text carries.
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("class IcodeOption : public IpsOption")); // cc:38
    assert!(icode.contains("class IcodeModule : public Module")); // cc:108
    assert!(icode.contains("static const IpsApi icode_api")); // cc:163
    assert!(icode.contains("const BaseApi* ips_icode[]")); // cc:191
    assert!(icode.contains("IcodeOption::eval(Cursor&, Packet* p)")); // cc:77
    assert!(icode.contains("#ifdef BUILDING_SO")); // cc:188 dialect gate
    assert!(icode.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
    // the self-contained face: NO separate .h header exists for icode.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_icode.h", SRC())).exists());
    // the cc:36 thread-local face: `static THREAD_LOCAL ProfileStats
    // icmpCodePerfStats;` — the profiler seat (no RuleProfile Rust owner).
    assert!(icode.contains("static THREAD_LOCAL ProfileStats icmpCodePerfStats;")); // cc:36
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:34 `#define s_name "icode"` + cc:105-:106 the MULTI-LINE
    // `#define s_help \` + `"rule option to check ICMP code"` (the
    // 19q-29 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("#define s_name \"icode\""));
    assert!(icode.contains("#define s_help")); // cc:105 the macro-name line
    assert!(icode.contains("\"rule option to check ICMP code\"")); // cc:106 the string line

    assert_eq!(ICODE_S_NAME, "icode");
    assert_eq!(ICODE_S_HELP, "rule option to check ICMP code");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_icode_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:183 `icode_dtor,`); everything else nullptr at the pinned posture
    // (the 19p seam presence pattern, cc:179-:184).
    assert!(ICODE_API.mod_ctor && ICODE_API.mod_dtor); // cc:173-:174
    assert!(ICODE_API.ctor); // cc:182 icode_ctor (real option-object ctor)
    assert!(ICODE_API.dtor); // cc:183 icode_dtor
    assert!(!(ICODE_API.pinit || ICODE_API.pterm || ICODE_API.tinit || ICODE_API.tterm)); // cc:179-:182
    assert!(!ICODE_API.verify); // cc:184
}

// ---- r04: the PARAM'D module face (the 19a/19y posture) ----

#[test]
fn r04_landed_icode_module_params() {
    // cc:110-:111 `IcodeModule() : Module(s_name, s_help, s_params)` — the
    // PARAM'D module (the 19y classtype shape). The landed Module::new_params
    // installs the real s_params table, so get_parameters is
    // Some(ICODE_S_PARAMS) — a TWO-row table (the ~range param + the PT_MAX
    // sentinel), NOT the null sentinel.
    let m = IcodeModule::new();
    let params = m.base().get_parameters().expect("icode module has a param table");
    assert_eq!(params.len(), 2); // cc:99 ~range + cc:102 PT_MAX sentinel
    assert_eq!(m.base().get_name(), Some(ICODE_S_NAME));
    assert_eq!(m.base().get_help(), Some(ICODE_S_HELP));
}

// ---- r05: the ctor/dtor faces (the 19p seam posture) ----

#[test]
fn r05_ctor_dtor_faces() {
    // cc:142-:149 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(ICODE_S_NAME));
    mod_dtor(m);

    // cc:152-:155 `icode_ctor` -> `return new IcodeOption(m->data);` — the
    // RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
    // re-claimed). The ground IGNORES the IpsInfo& (unnamed).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let mut m = IcodeModule::new();
    // drive set() so the module data carries a resolved range, then ctor.
    let mut v = range_value("0<>50");
    assert!(m.set("~range", &mut v));
    let opt = icode_ctor(&m, &mut info);
    assert!(opt.is_some()); // cc:155 `return new IcodeOption(m->data);`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), ICODE_S_NAME); // the cc:41 base identity
    // the ctor's config seat copies the module data (cc:41 `config(c)`).
    assert_eq!(o.config(), &m.data);

    // cc:158-:161 `icode_dtor` -> `delete p;` — the drop presence face.
    icode_dtor(o);
}

// ---- r06: the begin() reset face (cc:126-:130) ----

#[test]
fn r06_begin_resets_rangecheck() {
    // cc:126-:130 `bool IcodeModule::begin(...) { data.init(); return true; }`
    // — the ground RESETS the RangeCheck to the op=Max default on each rule
    // begin. The landed begin() rides the inherent (&mut self) face (the
    // 20a enable.rs :213 begin() precedent).
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("bool IcodeModule::begin(const char*, int, SnortConfig*)"));
    assert!(icode.contains("data.init();")); // cc:128

    let mut m = IcodeModule::new();
    // set a non-default range, then begin() must reset it to the default.
    let mut v = range_value("0<>50");
    assert!(m.set("~range", &mut v));
    assert_ne!(m.data.op, RcOp::Max); // a resolved range is NOT the default
    assert!(m.begin("", 0)); // cc:129 `return true;`
    assert_eq!(m.data.op, RcOp::Max); // begin() reset to the op=Max default
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 0);
}

// ---- r07: the set() validate face (cc:132-:136) ----

#[test]
fn r07_set_validates_against_range() {
    // cc:132-:136 `bool IcodeModule::set(const char*, Value& v,
    // SnortConfig*) { assert(v.is("~range")); return
    // data.validate(v.get_string(), RANGE); }` — the param-bind write face
    // over the cc:95 RANGE "0:255" bound.
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("bool IcodeModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(icode.contains("data.validate(v.get_string(), RANGE)")); // cc:135
    assert!(icode.contains("#define RANGE \"0:255\"")); // cc:95

    assert_eq!(ICODE_RANGE, "0:255");

    // a VALID in-range value validates true; the resolved range carries the
    // bounds. The "0:255" bound means min=0, max=255.
    let mut m = IcodeModule::new();
    let mut good = range_value("0<>50");
    assert!(m.set("~range", &mut good)); // 50 is within [0, 255)
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 50); // "0<>50" -> Lg op, min=0, max=50

    // a value ABOVE the 255 ceiling must FAIL validation (the icode-specific
    // ceiling bound — the ttl/fragoffset posture).
    let mut bad = range_value("0<>999");
    assert!(!m.set("~range", &mut bad)); // 999 > 255
}

// ---- r08: the option-equality faces (cc:68-:75) ----

#[test]
fn r08_option_hash_and_eq() {
    // cc:57-:66 hash() combines config.hash() + IpsOption::hash() via
    // mix/finalize; cc:68-:75 operator== requires BOTH the base name equality
    // AND the config RangeCheck equality.
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("uint32_t IcodeOption::hash() const"));
    assert!(icode.contains("bool IcodeOption::operator==(const IpsOption& ips) const"));
    assert!(icode.contains("return ( config == rhs.config );")); // cc:74

    // two options with the SAME config are equal; DIFFERENT configs differ.
    let same_a = IcodeOption::new(icode_default_config());
    let same_b = IcodeOption::new(icode_default_config());
    assert!(same_a.option_eq(same_b.base(), same_b.config()));
    // the hash faces are deterministic (same config => same hash).
    assert_eq!(same_a.hash(), same_b.hash());

    let mut cfg = icode_default_config();
    let v = range_value("0<>50");
    assert!(cfg.validate(v.get_string(), Some(ICODE_RANGE.as_bytes())));
    let diff = IcodeOption::new(cfg);
    assert!(!same_a.option_eq(diff.base(), diff.config()));
}

// ---- r09: the eval runtime provenance (ground icmp4.h / decode_data.h) ----

#[test]
fn r09_eval_runtime_provenance() {
    // The cc:85 `p->ptrs.icmph->code` eval legs read faces the repo has NOT
    // landed (the Packet/IcmpHeader owners never land before row 20). Pin the
    // ground icmp4.h faces here so the row-scoped read face stays tied to its
    // ground provenance.
    let icmp4_h = ground("protocols/icmp4.h");
    assert!(icmp4_h.contains("enum IcmpCode : std::uint8_t")); // icmp4.h :58
    assert!(icmp4_h.contains("IcmpCode code;")); // icmp4.h :117 the code member

    // the cc:82 `!p->ptrs.icmph` gate reads the packet ICMP-header pointer.
    // packet.h :168 declares `DecodeData ptrs;` (the ptrs seat); the icmph
    // member lives in framework/decode_data.h :168.
    let packet_h = ground("protocols/packet.h");
    assert!(packet_h.contains("DecodeData ptrs;")); // packet.h :168 the ptrs seat
    let decode_h = ground("framework/decode_data.h");
    assert!(decode_h.contains("const snort::icmp::ICMPHdr* icmph = nullptr;")); // :168
}

// ---- r10: THE HEADLINE PIN — the ONLY body reading icmph->code (cc:82-:88) ----

#[test]
fn r10_only_body_reading_icmph_code() {
    // THE ONLY ground body reading `p->ptrs.icmph->code`: cc:85. The
    // ICMP-header read seat itself is NOT a first (the sibling
    // icmp_id/icmp_seq/itype bodies all read `p->ptrs.icmph`) — NOT
    // re-claimed here (claim-audit law, row 22).
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("if (!p->ptrs.icmph)")); // cc:82 the gate
    assert!(icode.contains("if ( config.eval(p->ptrs.icmph->code) )")); // cc:85 the code read
    assert!(icode.contains("return MATCH;")); // cc:86
    assert!(icode.contains("return NO_MATCH;")); // cc:83/88

    // the landed eval rides the IcodeEvalReadFace: no icmph => NO_MATCH; a
    // icmph whose code is in-range => MATCH; out-of-range => NO_MATCH.
    let mut cfg = icode_default_config();
    let v = range_value("0<>50");
    assert!(cfg.validate(v.get_string(), Some(ICODE_RANGE.as_bytes())));
    let opt = IcodeOption::new(cfg);
    let mut cursor = Cursor::default();

    // no icmph => NO_MATCH (cc:82-:83).
    let no_icmph = IcodeEvalReadFace { has_icmph: false, code: 3 };
    assert!(matches!(opt.eval(&mut cursor, &no_icmph), EvalStatus::NoMatch));

    // icmph present, code in-range => MATCH (cc:85-:86).
    let in_range = IcodeEvalReadFace { has_icmph: true, code: 3 };
    assert!(matches!(opt.eval(&mut cursor, &in_range), EvalStatus::Match));

    // icmph present, code out-of-range => NO_MATCH (cc:88).
    let out_range = IcodeEvalReadFace { has_icmph: true, code: 99 };
    assert!(matches!(opt.eval(&mut cursor, &out_range), EvalStatus::NoMatch));
}

// ---- r11: the ~range/PT_INTERVAL param seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r11_range_param_is_row25_ordinal_not_reclaimed() {
    // The `~range` / PT_INTERVAL param seat is the row-25 ack ordinal (cc:99
    // — PT_INTERVAL appears in NO landed param table pre-row-25). icode lands
    // the SAME param shape (cc:99) but does NOT claim the first ordinal.
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("\"~range\", Parameter::PT_INTERVAL, RANGE, nullptr,")); // cc:99
    assert!(icode.contains("static const Parameter s_params[]")); // cc:97

    // the landed param table: row 0 is the ~range PT_INTERVAL param with the
    // cc:95 RANGE "0:255" default; row 1 is the PT_MAX sentinel.
    let m = IcodeModule::new();
    let params = m.base().get_parameters().expect("icode module has a param table");
    assert_eq!(params.len(), 2);
    let p0 = &params[0];
    assert_eq!(p0.name, Some("~range"));
    assert_eq!(p0.ptype, snort3::framework::parameter::Type::PtInterval);
    assert_eq!(p0.deflt, Some(ICODE_RANGE)); // cc:99 `RANGE` = "0:255"
    let p1 = &params[1];
    assert_eq!(p1.name, None); // cc:102 sentinel
    assert_eq!(p1.ptype, snort3::framework::parameter::Type::PtMax);
}

// ---- r12: the RangeCheck-ctor seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r12_rangecheck_ctor_is_row25_ordinal_not_reclaimed() {
    // THE FIRST landed option ctor taking the module's RangeCheck is the
    // row-25 ack ordinal (cc:152-:155 `return new IcodeOption(m->data);`).
    // icode lands the SAME ctor shape (cc:152-:155) but does NOT claim the
    // first ordinal.
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("static IpsOption* icode_ctor(Module* p, IpsInfo&)")); // cc:152
    assert!(icode.contains("return new IcodeOption(m->data);")); // cc:155
    assert!(icode.contains("RangeCheck config;")); // cc:50 the option seat
    assert!(icode.contains("IcodeOption(const RangeCheck& c) : IpsOption(s_name), config(c)")); // cc:41

    // the landed ctor carries the module data copy through config().
    let mut m = IcodeModule::new();
    let mut v = range_value("0<>50");
    assert!(m.set("~range", &mut v));
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let o = icode_ctor(&m, &mut info).expect("real option object");
    assert_eq!(o.config(), &m.data); // the config seat copies the module data
    assert_eq!(o.config().min, 0);
    assert_eq!(o.config().max, 50);
}

// ---- r13: the record identity — the divergent seats vs the fleet ----

#[test]
fn r13_export_table_and_record_identity() {
    // cc:191-:195 the `const BaseApi* ips_icode[]` export (the #else arm;
    // the BUILDING_SO arm folds to the same face) — the 19p IpsApiTable
    // deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_ICODE_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_ICODE_API_TABLE[0], &ICODE_API));

    let icode = ground("ips_options/ips_icode.cc");
    let rec: &IpsApiRecord = &ICODE_API;
    assert_eq!(rec.name, "icode");

    // (a) opt_type: DETECTION (cc:177) — the record seat.
    assert_eq!(ICODE_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(icode.contains("OPT_TYPE_DETECTION,"));

    // (b) max_per_rule: -1 (cc:178) — UNLIMITED per-rule code checks.
    assert_eq!(ICODE_API.max_per_rule, -1);
    assert!(icode.contains("-1, PROTO_BIT__ICMP,"));

    // (c) protos: PROTO_BIT__ICMP (cc:178) — 0x000008, the sibling
    // icmp_id/icmp_seq/itype mask posture.
    assert_eq!(ICODE_API.protos, snort3::detection::rtn_checks::PROTO_BIT__ICMP);
    assert_eq!(ICODE_API.protos, 0x000008);
    assert!(icode.contains("PROTO_BIT__ICMP,"));

    // divergence vs the row-25 ack / row-29 window siblings: ack/window ride
    // PROTO_BIT__TCP with the -1 seat; icode mirrors the -1 seat but rides
    // PROTO_BIT__ICMP. The distinguishing face is the read field (code vs
    // ack()/win()) and the protos mask, NOT the record shape.
    use snort3::ips_options::ips_ack::ACK_API;
    use snort3::ips_options::ips_window::WINDOW_API;
    assert_eq!(ICODE_API.max_per_rule, ACK_API.max_per_rule); // both -1
    assert_ne!(ICODE_API.protos, ACK_API.protos); // ICMP vs TCP mask
    assert_ne!(ICODE_API.protos, WINDOW_API.protos); // ICMP vs TCP mask
}

// ---- r14: the record-vs-ground slot identity (cc:163-:185) ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:163-:185 the record head — pinned field-for-field against the ground
    // text + the landed record.
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("PT_IPS_OPTION,")); // cc:165
    assert!(icode.contains("sizeof(IpsApi),")); // cc:166 (probe pin, NOT Rust size_of)
    assert!(icode.contains("IPSAPI_VERSION,")); // cc:167
    assert!(icode.contains("API_OPTIONS,")); // cc:170
    assert!(icode.contains("s_name,")); // cc:171
    assert!(icode.contains("s_help,")); // cc:172
    assert!(icode.contains("mod_ctor,")); // cc:173
    assert!(icode.contains("mod_dtor")); // cc:174

    // the landed record slots (the 19p seam constants).
    assert_eq!(ICODE_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(ICODE_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(ICODE_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(ICODE_API.version, 0); // cc:168
    assert_eq!(ICODE_API.max_per_rule, -1); // cc:178

    // the export-table name identity (cc:191 `const BaseApi* ips_icode[]`)
    assert!(icode.contains("const BaseApi* ips_icode[]"));
    assert_eq!(ICODE_API.name, "icode");
}

// ---- r15: the RangeCheck default + eval semantics (framework/range) ----

#[test]
fn r15_rangecheck_default_and_eval() {
    // The cc:123 `RangeCheck data;` member default-constructs to the
    // op=Max/min=0/max=0 posture (range.rs :47); the cc:85 `config.eval(...)`
    // rides the landed RangeCheck::eval(i64) face (range.rs :290).
    let range_h = ground("framework/range.h");
    assert!(range_h.contains("bool eval(int64_t) const")); // range.h :56
    assert!(range_h.contains("void init();")); // range.h :52

    // the default config: op=Max, eval => false (a bare "0:255" bound is unset).
    let def = icode_default_config();
    assert_eq!(def.op, RcOp::Max);
    assert_eq!(def.min, 0);
    assert_eq!(def.max, 0);
    assert!(!def.eval(3)); // RcOp::Max => false (range.rs :300)

    // a resolved range evaluates correctly: [0,50] accepts 30, rejects 99.
    let mut cfg = icode_default_config();
    let v = range_value("0<>50");
    assert!(cfg.validate(v.get_string(), Some(ICODE_RANGE.as_bytes())));
    assert!(cfg.eval(30));
    assert!(!cfg.eval(99));
}