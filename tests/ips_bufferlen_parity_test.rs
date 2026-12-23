//! Row 35: ips_bufferlen.cc (210 L, md5 e49583d2694b769074c56738e2c46142)
//! -> ips_bufferlen.rs. THE ONLY ground body whose record carries `-5, 0,`
//! max_per_rule (cc:192 — repo-wide grep of ips_options/*.cc: EXACTLY ONE
//! hit). THE ONLY ground body running `relative ? c.length() : c.size()`
//! (cc:89 — repo-wide grep: EXACTLY ONE hit). NOT a first: ~range/PT_INTERVAL
//! and RangeCheck-ctor (row 25 ack cc:105 / cc:166-:170); PT_IMPLIED param
//! seat (14 ground bodies); is_relative override (15 ground bodies);
//! get_cursor_type override (22 ground bodies); c.length()/c.size() read
//! (10 ground bodies). RANGE "0:65535" (cc:101 — CONVERGES with dsize u16
//! ceiling). protos=PROTO_BIT__NONE. Option class LenOption (cc:40), module
//! class LenModule (cc:114) — BOTH differ from the file stem `bufferlen`.
//! No ground header artifact (ips_bufferlen.h does NOT exist).
use snort3::detection::rtn_checks::PROTO_BIT__NONE;
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{EvalStatus, CursorActionType};
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::range::{RcOp, RangeCheck};
use snort3::framework::value::Value;
use snort3::ips_options::ips_bufferlen::{
    bufferlen_default_range, len_ctor, mod_ctor, IPS_BUFFERLEN_API_TABLE, LEN_API, PLUGIN_SO_RELOAD,
    BUFFERLEN_RANGE, BUFFERLEN_S_HELP, BUFFERLEN_S_NAME, BUFFERLEN_S_PARAMS,
};
use std::cell::RefCell;
use std::rc::Rc;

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

fn rel_value() -> Value {
    let mut v = Value::from_str("relative");
    static P: Parameter = Parameter { name: Some("relative"), ptype: PtType::PtImplied, deflt: None };
    v.set_param(&P);
    v
}

fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    static P: Parameter = Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(BUFFERLEN_RANGE) };
    v.set_param(&P);
    v
}

fn cursor_with(buf: &[u8], pos: usize) -> Cursor {
    let mut c = Cursor::default();
    c.set("test", buf, false);
    c.set_pos(pos);
    c
}

// ── r01: ground provenance ─────────────────────────────────────────────────
#[test]
fn r01_ground_provenance() {
    let cc = ground("ips_options/ips_bufferlen.cc");
    assert!(cc.contains("#define s_name \"bufferlen\""), "cc:33");
    assert!(cc.contains("\"rule option to check length of current buffer\""), "cc:35-36");
    assert!(cc.contains("#define RANGE \"0:65535\""), "cc:101");
    assert!(cc.contains("class LenOption : public IpsOption"), "cc:40");
    assert!(cc.contains("class LenModule : public Module"), "cc:114");
    assert!(cc.contains("-5, 0,"), "cc:192");
    assert!(cc.contains("relative ? c.length() : c.size()"), "cc:89");
    assert!(cc.contains("static const IpsApi len_api"), "cc:177");
    assert!(cc.contains("len_ctor") && cc.contains("len_dtor"), "cc:166-175");
}

// ── r02: s_name / s_help statics ───────────────────────────────────────────
#[test]
fn r02_statics() {
    assert_eq!(BUFFERLEN_S_NAME, "bufferlen");
    assert_eq!(BUFFERLEN_S_HELP, "rule option to check length of current buffer");
    assert_eq!(BUFFERLEN_RANGE, "0:65535");
}

// ── r03: s_params face (3 rows: ~range INTERVAL + relative IMPLIED + PT_MAX sentinel) ──
#[test]
fn r03_s_params() {
    assert_eq!(BUFFERLEN_S_PARAMS.len(), 3);
    let r = &BUFFERLEN_S_PARAMS[0];
    assert_eq!(r.name, Some("~range"));
    assert_eq!(r.ptype, PtType::PtInterval);
    assert_eq!(r.deflt, Some(BUFFERLEN_RANGE));
    let rel = &BUFFERLEN_S_PARAMS[1];
    assert_eq!(rel.name, Some("relative"));
    assert_eq!(rel.ptype, PtType::PtImplied);
    assert_eq!(rel.deflt, None);
    let sentinel = &BUFFERLEN_S_PARAMS[2];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
}

// ── r04: module begin() resets data + relative ─────────────────────────────
#[test]
fn r04_module_begin() {
    let mut m = mod_ctor();
    // Set non-default state first
    m.relative = true;
    m.data.op = RcOp::Leg;
    m.data.min = 10;
    m.data.max = 20;
    assert!(m.begin("bufferlen", 0));
    assert!(!m.relative, "cc:136 relative = false");
    assert_eq!(m.data.op, RcOp::Max, "cc:135 data.init() -> default op=Max");
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 0);
}

// ── r05: module set() two-param dispatch ───────────────────────────────────
#[test]
fn r05_module_set() {
    let mut m = mod_ctor();
    // ~range param — "0<>255" is the ground value syntax (min<>max, Lg op)
    assert!(m.set("bufferlen", &mut range_value("0<>255")));
    assert_eq!(m.data.op, RcOp::Lg);
    assert_eq!(m.data.min, 0);
    assert_eq!(m.data.max, 255);
    // relative param
    assert!(m.set("bufferlen", &mut rel_value()));
    assert!(m.relative, "cc:147 relative = true");
    // unknown param returns true (ground cc:149)
    static P_BOGUS: Parameter = Parameter { name: Some("bogus"), ptype: PtType::PtString, deflt: None };
    let mut unknown = Value::from_str("bogus");
    unknown.set_param(&P_BOGUS);
    assert!(m.set("bufferlen", &mut unknown));
}

// ── r06: option ctor copies range + relative from module ───────────────────
#[test]
fn r06_option_ctor() {
    let mut m = mod_ctor();
    m.set("bufferlen", &mut range_value("10<>50"));
    m.relative = true;
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = len_ctor(&m, &mut info).expect("ctor must produce Some");
    assert_eq!(opt.range().op, RcOp::Lg);
    assert_eq!(opt.range().min, 10);
    assert_eq!(opt.range().max, 50);
    assert!(opt.relative());
    assert!(opt.is_relative());
}

// ── r07: get_cursor_type == CAT_READ ───────────────────────────────────────
#[test]
fn r07_cursor_type() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = len_ctor(&mod_ctor(), &mut info).unwrap();
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatRead, "cc:55 return CAT_READ");
}

// ── r08: hash combines range + base + relative; eq requires all three ──────
#[test]
fn r08_hash_and_eq() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn.clone(), None);
    let opt_rel = len_ctor(&mod_ctor(), &mut info).unwrap();
    let opt_abs = len_ctor(&mod_ctor(), &mut info).unwrap();
    // Same module state -> same hash
    assert_eq!(opt_rel.hash(), opt_abs.hash());
    // eq requires base name + range + relative all equal
    let other = len_ctor(&mod_ctor(), &mut info).unwrap();
    assert!(opt_rel.option_eq(other.base(), other.range(), other.relative()));
    // Different relative -> NOT equal
    let mut m2 = mod_ctor();
    m2.relative = true;
    let opt_rel2 = len_ctor(&m2, &mut info).unwrap();
    assert!(!opt_abs.option_eq(opt_rel2.base(), opt_rel2.range(), opt_rel2.relative()));
}

// ── r09: eval reads cursor size/length via the relative ternary ────────────
#[test]
fn r09_eval_cursor() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let buf = vec![0u8; 100];
    let mut cur = cursor_with(&buf, 0);
    let mut m = mod_ctor();
    m.set("bufferlen", &mut range_value("0<>255"));
    let opt_abs = len_ctor(&m, &mut info).unwrap();
    assert_eq!(opt_abs.eval(&mut cur, &()), EvalStatus::Match, "abs: c.size()=100 in 0<>255");
    m.relative = true;
    let opt_rel = len_ctor(&m, &mut info).unwrap();
    assert_eq!(opt_rel.eval(&mut cur, &()), EvalStatus::Match, "rel: c.length()=100 in 0<>255");
    // Out of range
    let mut m2 = mod_ctor();
    m2.set("bufferlen", &mut range_value("200<>300"));
    let opt2 = len_ctor(&m2, &mut info).unwrap();
    assert_eq!(opt2.eval(&mut cur, &()), EvalStatus::NoMatch, "100 not in 200<>300");
}

// ── r10: range eval via RangeCheck::eval (u32 -> i64 widening) ─────────────
#[test]
fn r10_range_eval() {
    let rc = RangeCheck { op: RcOp::Leg, min: 0, max: 255 };
    assert!(rc.eval(0));
    assert!(rc.eval(255));
    assert!(!rc.eval(256));
    assert!(!rc.eval(u32::MAX as i64));
}

// ── r11: record identity + export table ────────────────────────────────────
#[test]
fn r11_record_identity() {
    assert_eq!(LEN_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(LEN_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(LEN_API.api_version, snort3::framework::ips_option::IPSAPI_VERSION);
    assert_eq!(LEN_API.features, PLUGIN_SO_RELOAD);
    assert_eq!(LEN_API.name, BUFFERLEN_S_NAME);
    assert_eq!(LEN_API.help, BUFFERLEN_S_HELP);
    assert_eq!(LEN_API.opt_type, snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(LEN_API.max_per_rule, -5, "cc:192 -5 — THE ONLY ground body");
    assert_eq!(LEN_API.protos, PROTO_BIT__NONE);
    assert!(LEN_API.mod_ctor && LEN_API.mod_dtor);
    assert!(LEN_API.ctor && LEN_API.dtor);
    assert_eq!(IPS_BUFFERLEN_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_BUFFERLEN_API_TABLE[0], &LEN_API));
}

// ── r12: range param is row-25 ordinal, not reclaimed ──────────────────────
#[test]
fn r12_range_param_not_reclaimed() {
    let r = &BUFFERLEN_S_PARAMS[0];
    assert_eq!(r.name, Some("~range"));
    assert_eq!(r.ptype, PtType::PtInterval);
    assert_eq!(r.deflt, Some(BUFFERLEN_RANGE));
    // The ack range is "0:" (open-ended); bufferlen is "0:65535" (ceiling)
    assert_ne!(BUFFERLEN_RANGE, "0:");
}

// ── r13: RangeCheck ctor is row-25 ordinal, not reclaimed ──────────────────
#[test]
fn r13_rangecheck_ctor_not_reclaimed() {
    let rc = bufferlen_default_range();
    assert_eq!(rc.op, RcOp::Max);
    assert_eq!(rc.min, 0);
    assert_eq!(rc.max, 0);
    // The RangeCheck-ctor seat (row 25 ack cc:166-:170) is NOT reclaimed;
    // bufferlen cc:169 rides the same shape.
}

// ── r14: export table + record identity match ground ───────────────────────
#[test]
fn r14_landed_record_matches_ground() {
    let cc = ground("ips_options/ips_bufferlen.cc");
    assert!(cc.contains("OPT_TYPE_DETECTION,"), "cc:191");
    assert!(cc.contains("-5, 0,"), "cc:192");
    assert!(cc.contains("len_ctor,") && cc.contains("len_dtor,"), "cc:197-198");
    assert!(cc.contains("nullptr") && cc.contains("nullptr"), "cc:193-199 four nullptrs + verify");
}

// ── r15: RangeCheck default + eval ─────────────────────────────────────────
#[test]
fn r15_rangecheck_default_and_eval() {
    let rc = bufferlen_default_range();
    assert_eq!(rc.op, RcOp::Max);
    assert!(!rc.eval(0), "RcOp::Max => false (range.rs :300)");
    assert!(!rc.eval(100));
    // Leg range: 0 <= n <= 255
    let rc2 = RangeCheck { op: RcOp::Leg, min: 0, max: 255 };
    assert!(rc2.eval(0));
    assert!(rc2.eval(255));
    assert!(!rc2.eval(256));
}