//! Row 39: ips_ber_skip.cc (228 L, md5 de4bf63a41f35983a82ae6f40ad436fd)
//! -> ips_ber_skip.rs. The SIBLING of the row-36 ber_data body: SAME BER TLV
//! header read (read_uncapped cc:96) + SAME CAT_ADJUST override (cc:51-:52),
//! but SKIPS WHOLE elements — add_pos(e.total_length) cc:110 (NOT ber_data
//! cc:101 e.header_length) — and gains an `optional` flag (cc:56) making a
//! MISSING type a MATCH (cc:99-:105). THE FIRST landed body with a PT_IMPLIED
//! param (ber_skip cc:125); ONLY landed `add_pos(e.total_length)` caller.
//! Option class BerSkipOption (cc:37), module class BerSkipModule (cc:133).
//! No ground header artifact (ips_ber_skip.h does NOT exist).
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{CursorActionType, EvalStatus};
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_ber_skip::{
    mod_ctor, ber_skip_ctor, BER_SKIP_API_TABLE, BER_SKIP_API,
    PLUGIN_SO_RELOAD, BER_SKIP_S_HELP, BER_SKIP_S_NAME, BER_SKIP_S_PARAMS, BerSkipOption,
};
use snort3::helpers::ber::{BerElement, BerReader};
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

fn info() -> IpsInfo {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    IpsInfo::new(otn, None)
}

/// A minimal BER TLV element on the cursor: [tag][len][payload].
fn ber_cursor(tag: u8, len: u8, payload: &[u8]) -> Cursor {
    let mut buf = vec![tag, len];
    buf.extend_from_slice(payload);
    let mut c = Cursor::default();
    c.set("test", &buf, false);
    c
}

// ── r01: ground provenance ─────────────────────────────────────────────────
#[test]
fn r01_ground_provenance() {
    let cc = ground("ips_options/ips_ber_skip.cc");
    assert!(cc.contains("#define s_name \"ber_skip\""), "cc:33");
    assert!(cc.contains("\"rule option to skip BER element\""), "cc:131");
    assert!(cc.contains("class BerSkipOption : public IpsOption"), "cc:37");
    assert!(cc.contains("class BerSkipModule : public Module"), "cc:133");
    assert!(cc.contains("Parameter::PT_IMPLIED"), "cc:125");
    assert!(cc.contains("OPT_TYPE_DETECTION,"), "cc:209");
    assert!(cc.contains("c.add_pos(e.total_length)"), "cc:110");
    assert!(cc.contains("BerSkipOption(uint32_t t, bool o)"), "cc:40");
    assert!(cc.contains("static const IpsApi ber_skip_api"), "cc:195");
}

// ── r02: statics ───────────────────────────────────────────────────────────
#[test]
fn r02_statics() {
    assert_eq!(BER_SKIP_S_NAME, "ber_skip");
    assert_eq!(BER_SKIP_S_HELP, "rule option to skip BER element");
}

// ── r03: s_params face (3 rows: ~type INT + optional PT_IMPLIED + sentinel) ─
#[test]
fn r03_s_params() {
    assert_eq!(BER_SKIP_S_PARAMS.len(), 3);
    let t = &BER_SKIP_S_PARAMS[0];
    assert_eq!(t.name, Some("~type"));
    assert_eq!(t.ptype, PtType::PtInt);
    assert_eq!(t.deflt, Some("0:255"), "cc:122 default 0:255");
    let o = &BER_SKIP_S_PARAMS[1];
    assert_eq!(o.name, Some("optional"));
    assert_eq!(o.ptype, PtType::PtImplied, "cc:125 PT_IMPLIED");
    let sentinel = &BER_SKIP_S_PARAMS[2];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
}

// ── r04: module begin() resets BOTH members ────────────────────────────────
#[test]
fn r04_module_begin() {
    let mut m = mod_ctor();
    static P: Parameter = Parameter { name: Some("~type"), ptype: PtType::PtInt, deflt: Some("0:255") };
    let mut v = Value::from_str("10");
    v.set_param(&P);
    assert!(m.set("ber_skip", &mut v), "cc:162 type write");
    assert!(m.begin("ber_skip", 0));
    assert_eq!(m.r#type, 0, "cc:154 type = 0");
    assert!(!m.optional, "cc:155 optional = false");
}

// ── r05: module set() two-param dispatch ───────────────────────────────────
#[test]
fn r05_module_set() {
    static P_TYPE: Parameter = Parameter { name: Some("~type"), ptype: PtType::PtInt, deflt: Some("0:255") };
    static P_OPT: Parameter = Parameter { name: Some("optional"), ptype: PtType::PtImplied, deflt: None };
    let mut m = mod_ctor();
    let mut v1 = Value::from_str("42");
    v1.set_i64(42); // numeric seat — get_uint32 reads .num (value.rs :242)
    v1.set_param(&P_TYPE);
    assert!(m.set("ber_skip", &mut v1), "cc:162 type write");
    assert_eq!(m.r#type, 42, "cc:162 get_uint32");
    // the optional flag rides the implied face
    let mut v2 = Value::from_str("");
    v2.set_param(&P_OPT);
    assert!(m.set("ber_skip", &mut v2), "cc:165 optional write");
    assert!(m.optional, "cc:165 optional = true");
}

// ── r06: option ctor copies BOTH members ───────────────────────────────────
#[test]
fn r06_option_ctor() {
    let opt = ber_skip_ctor(&{ let mut m = mod_ctor(); m.r#type = 7; m.optional = true; m }, &mut info())
        .expect("ctor must produce Some");
    assert_eq!(opt.ber_type(), 7, "cc:187 type copy");
    assert!(opt.is_optional(), "cc:187 optional copy");
    // is_relative LITERAL TRUE + CAT_ADJUST override ride
    assert!(opt.is_relative(), "cc:47 literal true");
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatAdjust, "cc:52 CAT_ADJUST");
}

// ── r07: hash reads type+optional+base; eq requires name+type+optional ─────
#[test]
fn r07_hash_and_eq() {
    let o1 = ber_skip_ctor(&{ let mut m = mod_ctor(); m.r#type = 5; m.optional = false; m }, &mut info()).unwrap();
    let o2 = ber_skip_ctor(&{ let mut m = mod_ctor(); m.r#type = 5; m.optional = false; m }, &mut info()).unwrap();
    assert_eq!(o1.hash(), o2.hash());
    assert!(o1.option_eq(o2.base(), o2.ber_type(), o2.is_optional()));
    // different optional -> NOT eq
    let o3 = ber_skip_ctor(&{ let mut m = mod_ctor(); m.r#type = 5; m.optional = true; m }, &mut info()).unwrap();
    assert!(!o1.option_eq(o3.base(), o3.ber_type(), o3.is_optional()));
    // different type -> NOT eq
    let o4 = ber_skip_ctor(&{ let mut m = mod_ctor(); m.r#type = 6; m.optional = false; m }, &mut info()).unwrap();
    assert!(!o1.option_eq(o4.base(), o4.ber_type(), o4.is_optional()));
    assert_ne!(o1.hash(), o3.hash(), "cc:65 optional rides the hash");
}

// ── r08: eval — type present, full-length advance -> MATCH ─────────────────
#[test]
fn r08_eval_match() {
    let opt = BerSkipOption::new(10, false);
    let mut c = ber_cursor(10, 3, &[1, 2, 3]); // total_length = 2 + 3 = 5
    assert_eq!(opt.eval(&mut c), EvalStatus::Match, "cc:113 MATCH");
    assert_eq!(c.get_pos(), 5, "cc:110 add_pos(e.total_length) FULL advance");
}

// ── r09: eval — type present, total_length > c.length() -> NO_MATCH ────────
#[test]
fn r09_eval_overlong() {
    let opt = BerSkipOption::new(10, false);
    let mut c = ber_cursor(10, 200, &[1, 2]); // total_length = 2 + 200 > length 4
    assert_eq!(opt.eval(&mut c), EvalStatus::NoMatch, "cc:107-108 length bound");
    assert_eq!(c.get_pos(), 0, "the cursor must NOT advance on the bound");
}

// ── r10: eval — type ABSENT + optional -> MATCH (the headline face) ────────
#[test]
fn r10_eval_optional_match() {
    let opt = BerSkipOption::new(10, true); // optional=***
    let mut c = ber_cursor(99, 3, &[1, 2, 3]); // type 99 != 10
    assert_eq!(opt.eval(&mut c), EvalStatus::Match, "cc:101-102 optional MATCH");
    assert_eq!(c.get_pos(), 0, "the optional MATCH does NOT advance");
}

// ── r11: eval — type ABSENT + NOT optional -> NO_MATCH ─────────────────────
#[test]
fn r11_eval_not_optional() {
    let opt = BerSkipOption::new(10, false);
    let mut c = ber_cursor(99, 3, &[1, 2, 3]); // type 99 != 10, optional=false
    assert_eq!(opt.eval(&mut c), EvalStatus::NoMatch, "cc:103-104 else NO_MATCH");
    assert_eq!(c.get_pos(), 0, "no advance on the miss");
}

// ── r12: eval — decode gate: empty cursor -> NO_MATCH ──────────────────────
#[test]
fn r12_eval_decode_gate() {
    let opt = BerSkipOption::new(10, false);
    let mut c = Cursor::default(); // empty buffer — read_uncapped fails
    assert_eq!(opt.eval(&mut c), EvalStatus::NoMatch, "cc:96-97 decode gate");
    // even with optional=*** the DECODE gate fires FIRST
    let opt2 = BerSkipOption::new(10, true);
    let mut c2 = Cursor::default();
    assert_eq!(opt2.eval(&mut c2), EvalStatus::NoMatch, "cc:96 decode gate precedes optional");
}

// ── r13: record identity + export table ────────────────────────────────────
#[test]
fn r13_record_identity() {
    assert_eq!(BER_SKIP_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(BER_SKIP_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(BER_SKIP_API.api_version, snort3::framework::ips_option::IPSAPI_VERSION);
    assert_eq!(BER_SKIP_API.features, PLUGIN_SO_RELOAD);
    assert_eq!(BER_SKIP_API.name, BER_SKIP_S_NAME);
    assert_eq!(BER_SKIP_API.help, BER_SKIP_S_HELP);
    assert_eq!(BER_SKIP_API.opt_type, snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(BER_SKIP_API.max_per_rule, 0, "cc:210 0,");
    assert_eq!(BER_SKIP_API.protos, 0, "cc:210 0,");
    assert!(BER_SKIP_API.mod_ctor && BER_SKIP_API.mod_dtor);
    assert!(BER_SKIP_API.ctor && BER_SKIP_API.dtor);
    assert_eq!(BER_SKIP_API_TABLE.len(), 1);
    assert!(std::ptr::eq(BER_SKIP_API_TABLE[0], &BER_SKIP_API));
}

// ── r14: the sibling ber_data shares faces (NOT reclaimed by this row) ─────
#[test]
fn r14_shared_faces_not_reclaimed() {
    // ber_data landed CAT_ADJUST + read_uncapped + is_relative-literal-true first
    let bd = ground("ips_options/ips_ber_data.cc");
    assert!(bd.contains("CAT_ADJUST"), "ber_data cc:52 shares CAT_ADJUST");
    assert!(bd.contains("read_uncapped"), "ber_data cc:92 shares read_uncapped");
    assert!(bd.contains("return true;"), "ber_data cc:47 shares literal-true is_relative");
    // ber_data advanced by header_length ONLY — ber_skip is the total_length twin
    assert!(bd.contains("add_pos(e.header_length)"), "ber_data cc:101 header_length seat");
    assert!(!bd.contains("add_pos(e.total_length)"), "ber_skip cc:110 is the ONLY total_length caller");
    // regex holds `optional` too but is UNLANDED
    let rx = ground("ips_options/ips_regex.cc");
    assert!(rx.contains("optional"), "regex holds optional (unlanded)");
}

// ── r15: BER faces (ground cites) ──────────────────────────────────────────
#[test]
fn r15_ber_faces() {
    let bh = ground("helpers/ber.h");
    assert!(bh.contains("read_uncapped"), "ber.h read_uncapped face");
    // the Rust face mirrors the ground: total_length = header_length + length
    let mut e = BerElement::default();
    let mut c = ber_cursor(0x30, 4, &[1, 2, 3, 4]);
    let mut br = BerReader::new(&c);
    assert!(br.read_uncapped(c.start(), &mut e));
    assert_eq!(e.r#type, 0x30);
    assert_eq!(e.length, 4);
    assert_eq!(e.total_length, (e.header_length + e.length as u64), "ber.rs :191 face");
    // the CC face agrees: the module skipped via total_length
    let opt = BerSkipOption::new(0x30, false);
    assert_eq!(opt.eval(&mut c), EvalStatus::Match);
    assert_eq!(c.get_pos(), e.total_length as usize, "cc:110 advances by total_length");
}