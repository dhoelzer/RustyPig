//! Parity twin of the row-29 window landing — the port of snort3
//! src/ips_options/ips_window.cc (195 L, md5
//! 08ad646c614efca896c85f3e5d10d2f2) pinned against the landed module
//! src/ips_options/ips_window.rs + the ground text (runtime-read through the
//! 21c/22 posture — never include_str! of the ground).
//!
//! The row-29 claims this twin pins (all grep-proven against the landed set
//! — the claim-audit law, row 22):
//!  * THE ONLY ground body reading `p->ptrs.tcph->win()` (repo-wide grep of
//!    ips_options/*.cc for `tcph->win()`: EXACTLY ONE hit, ips_window.cc:84 —
//!    tcp.h :107-:108 `win()` = ntohs(th_win)). The TCP-header read seat
//!    itself is the row-25 ack ordinal (cc:84-:88 `p->ptrs.tcph->ack()`) —
//!    NOT re-claimed here.
//!  * the DETECTION record (cc:176 OPT_TYPE_DETECTION) over the 19p seam with
//!    max_per_rule -1 (cc:177, UNLIMITED per-rule windows) + protos
//!    PROTO_BIT__TCP (cc:177, the row-25 ack / row-27 seq mask posture).
//!  * NOT first (claim-audit, row 22 law): the TCP-header read (row-25 ack),
//!    ~range/PT_INTERVAL param (row-25 ack cc:100), RangeCheck-ctor (row-25
//!    ack cc:150-:154), -1 max_per_rule (20 ground bodies), PROTO_BIT__TCP
//!    (row-25 ack + 19z js_data + row-27 seq), API_OPTIONS seat.
//!  * the ground cc:18 header artifact "ips_tag.cc author Russ Combs" is a
//!    ground copy-paste artifact — recorded, NOT corrected.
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
use snort3::ips_options::ips_window::{
    IPS_WINDOW_API_TABLE, TcpWinOption, WINDOW_API, WINDOW_RANGE, WINDOW_S_HELP, WINDOW_S_NAME,
    WindowModule, WinEvalReadFace, mod_ctor, mod_dtor, window_ctor, window_default_config,
    window_dtor,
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
    Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(WINDOW_RANGE) };

/// Build a `~range`-bound Value (the cc:133 is("~range") gate face).
fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(&TILDE_RANGE);
    v
}

// ---- r01: the ground body provenance (the row-29 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_window.cc — 195 L, md5
    // 08ad646c614efca896c85f3e5d10d2f2. NOTE: ips_window.h does NOT exist
    // (the .cc is SELF-CONTAINED — unlike vba_data/file_meta). Pin the
    // identity faces the ground text carries.
    let win = ground("ips_options/ips_window.cc");
    assert!(win.contains("class TcpWinOption : public IpsOption")); // cc:38
    assert!(win.contains("class WindowModule : public Module")); // cc:107
    assert!(win.contains("static const IpsApi window_api")); // cc:162
    assert!(win.contains("const BaseApi* ips_window[]")); // cc:190
    assert!(win.contains("TcpWinOption::eval(Cursor&, Packet* p)")); // cc:77
    assert!(win.contains("#ifdef BUILDING_SO")); // cc:187 dialect gate
    assert!(win.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
    // the self-contained face: NO separate .h header exists for window.
    assert!(!std::path::Path::new(&format!("{}/ips_options/ips_window.h", SRC())).exists());
    // the cc:18 ground header artifact: "ips_tag.cc author Russ Combs" — a
    // ground copy-paste artifact, recorded NOT corrected.
    assert!(win.contains("ips_tag.cc author"));
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // cc:34 `#define s_name "window"` + cc:104-:105 the MULTI-LINE
    // `#define s_help \` + `"rule option to check TCP window field"` (the
    // 19q-28 multi-line #define posture — the macro NAME line and the string
    // line are asserted SEPARATELY, never as one).
    let win = ground("ips_options/ips_window.cc");
    assert!(win.contains("#define s_name \"window\""));
    assert!(win.contains("#define s_help")); // cc:104 the macro-name line
    assert!(win.contains("\"rule option to check TCP window field\"")); // cc:105 the string line

    assert_eq!(WINDOW_S_NAME, "window");
    assert_eq!(WINDOW_S_HELP, "rule option to check TCP window field");
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_window_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:183 `window_dtor,`); everything else nullptr at the pinned posture
    // (the 19p seam presence pattern, cc:178-:184).
    assert!(WINDOW_API.mod_ctor && WINDOW_API.mod_dtor); // cc:173-:174
    assert!(WINDOW_API.ctor); // cc:182 window_ctor (real option-object ctor)
    assert!(WINDOW_API.dtor); // cc:183 window_dtor
    assert!(!(WINDOW_API.pinit || WINDOW_API.pterm || WINDOW_API.tinit || WINDOW_API.tterm)); // cc:178-:181
    assert!(!WINDOW_API.verify); // cc:184
}

// ---- r04: the PARAM'D module face (the 19a/19y posture) ----

#[test]
fn r04_landed_window_module_params() {
    // cc:110 `WindowModule() : Module(s_name, s_help, s_params) { }` — the
    // PARAM'D module (the 19y classtype shape). The landed Module::new_params
    // installs the real s_params table, so get_parameters is
    // Some(WINDOW_S_PARAMS) — a TWO-row table (the ~range param + the PT_MAX
    // sentinel), NOT the null sentinel.
    let m = WindowModule::new();
    let params = m.base().get_parameters().expect("window module has a param table");
    assert_eq!(params.len(), 2); // cc:98 ~range + cc:101 PT_MAX sentinel
    assert_eq!(m.base().get_name(), Some(WINDOW_S_NAME));
    assert_eq!(m.base().get_help(), Some(WINDOW_S_HELP));
}

// ---- r05: the ctor/dtor faces (the 19p seam posture) ----

#[test]
fn r05_ctor_dtor_faces() {
    // cc:141-:149 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(WINDOW_S_NAME));
    mod_dtor(m);

    // cc:151-:155 `window_ctor` -> `return new TcpWinOption(m->data);` — the
    // RangeCheck-taking option ctor (the row-25 ack ordinal seat, NOT
    // re-claimed). The ground IGNORES the IpsInfo& (unnamed).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let mut m = WindowModule::new();
    // drive set() so the module data carries a resolved range, then ctor.
    let mut v = range_value("100<>200");
    assert!(m.set("~range", &mut v));
    let opt = window_ctor(&m, &mut info);
    assert!(opt.is_some()); // cc:154 `return new TcpWinOption(m->data);`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), WINDOW_S_NAME); // the cc:41 base identity
    // the ctor's config seat copies the module data (cc:41 `config(c)`).
    assert_eq!(o.config(), &m.data);

    // cc:157-:160 `window_dtor` -> `delete p;` — the drop presence face.
    window_dtor(o);
}

// ---- r06: the begin() reset face (cc:125-:129) ----

#[test]
fn r06_begin_resets_rangecheck() {
    // cc:125-:129 `bool WindowModule::begin(...) { data.init(); return true; }`
    // — the ground RESETS the RangeCheck to the op=Max default on each rule
    // begin. The landed begin() rides the inherent (&mut self) face (the
    // 20a enable.rs :213 begin() precedent).
    let win = ground("ips_options/ips_window.cc");
    assert!(win.contains("bool WindowModule::begin(const char*, int, SnortConfig*)"));
    assert!(win.contains("data.init();")); // cc:127

    let mut m = WindowModule::new();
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
    // cc:131-:135 `bool WindowModule::set(const char*, Value& v,
    // SnortConfig*) { assert(v.is("~range")); return
    // data.validate(v.get_string(), RANGE); }` — the param-bind write face
    // over the cc:94 RANGE "0:65535" bound.
    let win = ground("ips_options/ips_window.cc");
    assert!(win.contains("bool WindowModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(win.contains("data.validate(v.get_string(), RANGE)")); // cc:134
    assert!(win.contains("#define RANGE \"0:65535\"")); // cc:94

    assert_eq!(WINDOW_RANGE, "0:65535");

    // a VALID in-range value validates true; the resolved range carries the
    // bounds. The "0:65535" bound means min=0, max=65535.
    let mut m = WindowModule::new();
    let mut good = range_value("0<>50");
    assert!(m.set("~range", &mut good)); // 50 is within [0, 65535)
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 50); // "0<>50" -> Lg op, min=0, max=50

    // a value ABOVE the 65535 ceiling must FAIL validation (the window-
    // specific ceiling bound — the ttl/fragoffset posture).
    let mut bad = range_value("0<>99999");
    assert!(!m.set("~range", &mut bad)); // 99999 > 65535
}

// ---- r08: the option-equality faces (cc:68-:75) ----

#[test]
fn r08_option_hash_and_eq() {
    // cc:57-:66 hash() combines config.hash() + IpsOption::hash() via
    // mix/finalize; cc:68-:75 operator== requires BOTH the base name equality
    // AND the config RangeCheck equality.
    let win = ground("ips_options/ips_window.cc");
    assert!(win.contains("uint32_t TcpWinOption::hash() const"));
    assert!(win.contains("bool TcpWinOption::operator==(const IpsOption& ips) const"));
    assert!(win.contains("return ( config == rhs.config );")); // cc:74

    // two options with the SAME config are equal; DIFFERENT configs differ.
    let same_a = TcpWinOption::new(window_default_config());
    let same_b = TcpWinOption::new(window_default_config());
    assert!(same_a.option_eq(same_b.base(), same_b.config()));
    // the hash faces are deterministic (same config => same hash).
    assert_eq!(same_a.hash(), same_b.hash());

    let mut cfg = window_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(WINDOW_RANGE.as_bytes())));
    let diff = TcpWinOption::new(cfg);
    assert!(!same_a.option_eq(diff.base(), diff.config()));
}

// ---- r09: the eval runtime provenance (ground tcp.h / packet.h) ----

#[test]
fn r09_eval_runtime_provenance() {
    // The cc:84 `p->ptrs.tcph->win()` eval legs read faces the repo has NOT
    // landed (the Packet/TcpHeader owners never land before row 20). Pin the
    // ground tcp.h faces here so the row-scoped read face stays tied to its
    // ground provenance.
    let tcp_h = ground("protocols/tcp.h");
    assert!(tcp_h.contains("uint16_t win() const")); // tcp.h :107
    assert!(tcp_h.contains("return ntohs(th_win);")); // tcp.h :108
    assert!(tcp_h.contains("uint16_t th_win;")); // tcp.h :87 the member face

    // the cc:81 `!p->ptrs.tcph` gate reads the packet TCP-header pointer.
    // packet.h :168 declares `DecodeData ptrs;` (the ptrs seat); the tcph
    // member lives in framework/decode_data.h :166.
    let packet_h = ground("protocols/packet.h");
    assert!(packet_h.contains("DecodeData ptrs;")); // packet.h :168 the ptrs seat
    let decode_h = ground("framework/decode_data.h");
    assert!(decode_h.contains("tcph")); // decode_data.h :166 the tcph member
}

// ---- r10: THE HEADLINE PIN — the ONLY body reading tcph->win() (cc:81-:88) ----

#[test]
fn r10_only_body_reading_tcph_win() {
    // THE ONLY ground body reading `p->ptrs.tcph->win()`: cc:84. The TCP-header
    // read seat itself is the row-25 ack ordinal (cc:84-:88 `p->ptrs.tcph->ack()`)
    // — NOT re-claimed here (claim-audit law, row 22).
    let win = ground("ips_options/ips_window.cc");
    assert!(win.contains("if (!p->ptrs.tcph)")); // cc:81 the gate
    assert!(win.contains("if ( config.eval(p->ptrs.tcph->win()) )")); // cc:84 the win read
    assert!(win.contains("return MATCH;")); // cc:85
    assert!(win.contains("return NO_MATCH;")); // cc:82/87

    // the landed eval rides the WinEvalReadFace: no tcph => NO_MATCH; a
    // tcph whose win is in-range => MATCH; out-of-range => NO_MATCH.
    let mut cfg = window_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(WINDOW_RANGE.as_bytes())));
    let opt = TcpWinOption::new(cfg);
    let mut cursor = Cursor::default();

    // no tcph => NO_MATCH (cc:81-:82).
    let no_tcph = WinEvalReadFace { has_tcph: false, win: 150 };
    assert!(matches!(opt.eval(&mut cursor, &no_tcph), EvalStatus::NoMatch));

    // tcph present, win in-range => MATCH (cc:84-:85).
    let in_range = WinEvalReadFace { has_tcph: true, win: 150 };
    assert!(matches!(opt.eval(&mut cursor, &in_range), EvalStatus::Match));

    // tcph present, win out-of-range => NO_MATCH (cc:87).
    let out_range = WinEvalReadFace { has_tcph: true, win: 999 };
    assert!(matches!(opt.eval(&mut cursor, &out_range), EvalStatus::NoMatch));
}

// ---- r11: the ~range/PT_INTERVAL param seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r11_range_param_is_row25_ordinal_not_reclaimed() {
    // The `~range` / PT_INTERVAL param seat is the row-25 ack ordinal (cc:100
    // — PT_INTERVAL appears in NO landed param table pre-row-25). window lands
    // the SAME param shape (cc:98) but does NOT claim the first ordinal.
    let win = ground("ips_options/ips_window.cc");
    assert!(win.contains("\"~range\", Parameter::PT_INTERVAL, RANGE, nullptr,")); // cc:98
    assert!(win.contains("static const Parameter s_params[]")); // cc:96

    // the landed param table: row 0 is the ~range PT_INTERVAL param with the
    // cc:94 RANGE "0:65535" default; row 1 is the PT_MAX sentinel.
    let m = WindowModule::new();
    let params = m.base().get_parameters().expect("window module has a param table");
    assert_eq!(params.len(), 2);
    let p0 = &params[0];
    assert_eq!(p0.name, Some("~range"));
    assert_eq!(p0.ptype, snort3::framework::parameter::Type::PtInterval);
    assert_eq!(p0.deflt, Some(WINDOW_RANGE)); // cc:98 `RANGE` = "0:65535"
    let p1 = &params[1];
    assert_eq!(p1.name, None); // cc:101 sentinel
    assert_eq!(p1.ptype, snort3::framework::parameter::Type::PtMax);
}

// ---- r12: the RangeCheck-ctor seat — row-25 ordinal, NOT reclaimed ----

#[test]
fn r12_rangecheck_ctor_is_row25_ordinal_not_reclaimed() {
    // THE FIRST landed option ctor taking the module's RangeCheck is the
    // row-25 ack ordinal (cc:150-:154 `return new TcpAckOption(m->data);`).
    // window lands the SAME ctor shape (cc:151-:155 `return new
    // TcpWinOption(m->data);`) but does NOT claim the first ordinal.
    let win = ground("ips_options/ips_window.cc");
    assert!(win.contains("static IpsOption* window_ctor(Module* p, IpsInfo&)")); // cc:151
    assert!(win.contains("return new TcpWinOption(m->data);")); // cc:154
    assert!(win.contains("RangeCheck config;")); // cc:50 the option seat
    assert!(win.contains("TcpWinOption(const RangeCheck& c) : IpsOption(s_name), config(c)")); // cc:41

    // the landed ctor carries the module data copy through config().
    let mut m = WindowModule::new();
    let mut v = range_value("10<>20");
    assert!(m.set("~range", &mut v));
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let o = window_ctor(&m, &mut info).expect("real option object");
    assert_eq!(o.config(), &m.data); // the config seat copies the module data
    assert_eq!(o.config().min, 10);
    assert_eq!(o.config().max, 20);
}

// ---- r13: the record identity — the divergent seats vs the fleet ----

#[test]
fn r13_export_table_and_record_identity() {
    // cc:190-:195 the `const BaseApi* ips_window[]` export (the #else arm;
    // the BUILDING_SO arm folds to the same face) — the 19p IpsApiTable
    // deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_WINDOW_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_WINDOW_API_TABLE[0], &WINDOW_API));

    let win = ground("ips_options/ips_window.cc");
    let rec: &IpsApiRecord = &WINDOW_API;
    assert_eq!(rec.name, "window");

    // (a) opt_type: DETECTION (cc:176) — the record seat.
    assert_eq!(WINDOW_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(win.contains("OPT_TYPE_DETECTION,"));

    // (b) max_per_rule: -1 (cc:177) — UNLIMITED per-rule windows.
    assert_eq!(WINDOW_API.max_per_rule, -1);
    assert!(win.contains("-1, PROTO_BIT__TCP,"));

    // (c) protos: PROTO_BIT__TCP (cc:177) — the row-25 ack / row-27 seq mask.
    assert_eq!(WINDOW_API.protos, snort3::detection::rtn_checks::PROTO_BIT__TCP);
    assert_eq!(WINDOW_API.protos, 0x2);
    assert!(win.contains("PROTO_BIT__TCP,"));

    // divergence vs the row-25 ack / row-27 seq siblings: ack/seq ride
    // PROTO_BIT__TCP with the -1 seat; window mirrors BOTH. The
    // distinguishing face is the read field (win() vs ack()/seq()), NOT the
    // record.
    use snort3::ips_options::ips_ack::ACK_API;
    use snort3::ips_options::ips_seq::SEQ_API;
    assert_eq!(WINDOW_API.protos, ACK_API.protos); // both PROTO_BIT__TCP
    assert_eq!(WINDOW_API.max_per_rule, ACK_API.max_per_rule); // both -1
    assert_eq!(WINDOW_API.protos, SEQ_API.protos); // both PROTO_BIT__TCP
}

// ---- r14: the record-vs-ground slot identity (cc:162-:184) ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:162-:184 the record head — pinned field-for-field against the ground
    // text + the landed record.
    let win = ground("ips_options/ips_window.cc");
    assert!(win.contains("PT_IPS_OPTION,")); // cc:165
    assert!(win.contains("sizeof(IpsApi),")); // cc:166 (probe pin, NOT Rust size_of)
    assert!(win.contains("IPSAPI_VERSION,")); // cc:167
    assert!(win.contains("API_OPTIONS,")); // cc:170
    assert!(win.contains("s_name,")); // cc:171
    assert!(win.contains("s_help,")); // cc:172
    assert!(win.contains("mod_ctor,")); // cc:173
    assert!(win.contains("mod_dtor")); // cc:174

    // the landed record slots (the 19p seam constants).
    assert_eq!(WINDOW_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(WINDOW_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(WINDOW_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(WINDOW_API.version, 0); // cc:168
    assert_eq!(WINDOW_API.max_per_rule, -1); // cc:177

    // the export-table name identity (cc:190 `const BaseApi* ips_window[]`)
    assert!(win.contains("const BaseApi* ips_window[]"));
    assert_eq!(WINDOW_API.name, "window");
}

// ---- r15: the RangeCheck default + eval semantics (framework/range) ----

#[test]
fn r15_rangecheck_default_and_eval() {
    // The cc:122 `RangeCheck data;` member default-constructs to the
    // op=Max/min=0/max=0 posture (range.rs :47); the cc:84 `config.eval(...)`
    // rides the landed RangeCheck::eval(i64) face (range.rs :290).
    let range_h = ground("framework/range.h");
    assert!(range_h.contains("bool eval(int64_t) const")); // range.h :56
    assert!(range_h.contains("void init();")); // range.h :52

    // the default config: op=Max, eval => false (a bare "0:65535" bound is unset).
    let def = window_default_config();
    assert_eq!(def.op, RcOp::Max);
    assert_eq!(def.min, 0);
    assert_eq!(def.max, 0);
    assert!(!def.eval(150)); // RcOp::Max => false (range.rs :300)

    // a resolved range evaluates correctly: [100,200] accepts 150, rejects 999.
    let mut cfg = window_default_config();
    let v = range_value("100<>200");
    assert!(cfg.validate(v.get_string(), Some(WINDOW_RANGE.as_bytes())));
    assert!(cfg.eval(150));
    assert!(!cfg.eval(999));
}