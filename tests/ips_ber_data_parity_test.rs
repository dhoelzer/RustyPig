//! Row 36: ips_ber_data.cc (211 L, md5 89c49a09dc7cc4abfc36bddfd3f246b9)
//! -> ips_ber_data.rs. THE FIRST landed option body to ride a BER TLV
//! decode (eval cc:85-:105: BerReader + read_uncapped(c.start(), e) cc:92,
//! e.type gate cc:95, header_length bounds cc:98, add_pos(e.header_length)
//! cc:101 -> MATCH). THE ONLY ground body whose hash seat reads the option's
//! own `type` member (cc:64 `a = type, b = IpsOption::hash(), c = 0;` —
//! repo-wide grep: EXACTLY ONE hit). THE ONLY ground option body calling
//! `c.add_pos(e.header_length)` (cc:101 — sibling ber_skip cc:110 advances
//! `e.total_length` instead). THE FIRST landed get_cursor_type override to
//! ride CAT_ADJUST (cc:51-:52). NOT a first: is_relative override (15 ground
//! bodies); literal-true is_relative (3: ber_data/ber_skip/replace);
//! BerReader + read_uncapped (sibling ber_skip cc:96); PT_INT param with
//! "0:255" default (cc:113; sibling ber_skip cc:122). RANGE absent — no
//! ~range param. protos=PROTO_BIT__NONE. Option class BerDataOption (cc:37),
//! module class BerDataModule (cc:122). No ground header artifact
//! (ips_ber_data.h does NOT exist).
use snort3::detection::rtn_checks::PROTO_BIT__NONE;
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{EvalStatus, CursorActionType};
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_ber_data::{
    ber_data_ctor, mod_ctor, mod_dtor, ber_data_dtor, IPS_BER_DATA_API_TABLE, BER_DATA_API,
    PLUGIN_SO_RELOAD, BER_DATA_TYPE_RANGE, BER_DATA_S_HELP, BER_DATA_S_NAME, BER_DATA_S_PARAMS,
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

fn type_value(n: u32) -> Value {
    let mut v = Value::from_u64(n as u64);
    static P: Parameter = Parameter { name: Some("~type"), ptype: PtType::PtInt, deflt: Some(BER_DATA_TYPE_RANGE) };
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
    let cc = ground("ips_options/ips_ber_data.cc");
    assert!(cc.contains("#define s_name \"ber_data\""), "cc:33");
    assert!(cc.contains("\"rule option to move to the data for a specified BER element\""), "cc:119-120");
    assert!(cc.contains("class BerDataOption : public IpsOption"), "cc:37");
    assert!(cc.contains("class BerDataModule : public Module"), "cc:122");
    assert!(cc.contains("OPT_TYPE_DETECTION,"), "cc:192");
    assert!(cc.contains("uint32_t a = type, b = IpsOption::hash(), c = 0;"), "cc:64");
    assert!(cc.contains("c.add_pos(e.header_length)"), "cc:101");
    assert!(cc.contains("static const IpsApi ber_data_api"), "cc:178");
    assert!(cc.contains("ber_data_ctor") && cc.contains("ber_data_dtor"), "cc:167-176");
}

// ── r02: s_name / s_help statics ───────────────────────────────────────────
#[test]
fn r02_statics() {
    assert_eq!(BER_DATA_S_NAME, "ber_data");
    assert_eq!(BER_DATA_S_HELP, "rule option to move to the data for a specified BER element");
    assert_eq!(BER_DATA_TYPE_RANGE, "0:255");
}

// ── r03: s_params face (2 rows: ~type INT + PT_MAX sentinel; NO ~range) ────
#[test]
fn r03_s_params() {
    assert_eq!(BER_DATA_S_PARAMS.len(), 2);
    let r = &BER_DATA_S_PARAMS[0];
    assert_eq!(r.name, Some("~type"));
    assert_eq!(r.ptype, PtType::PtInt);
    assert_eq!(r.deflt, Some(BER_DATA_TYPE_RANGE));
    let sentinel = &BER_DATA_S_PARAMS[1];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
    // ber_data carries NO ~range param (the single ~type param cc:113-114)
    assert!(!BER_DATA_S_PARAMS.iter().any(|p| p.name == Some("~range")));
}

// ── r04: module begin() resets type ────────────────────────────────────────
#[test]
fn r04_module_begin() {
    let mut m = mod_ctor();
    m.r#type = 42;
    assert!(m.begin("ber_data", 0));
    assert_eq!(m.r#type, 0, "cc:142 type = 0");
}

// ── r05: module set() single-param dispatch ────────────────────────────────
#[test]
fn r05_module_set() {
    let mut m = mod_ctor();
    // ~type param — numeric value via get_uint32 (cc:149)
    assert!(m.set("ber_data", &mut type_value(4)));
    assert_eq!(m.r#type, 4, "cc:149 type = v.get_uint32()");
    assert!(m.set("ber_data", &mut type_value(0)));
    assert_eq!(m.r#type, 0);
    assert!(m.set("ber_data", &mut type_value(255)));
    assert_eq!(m.r#type, 255);
}

// ── r06: option ctor copies type from module; is_relative literal true ─────
#[test]
fn r06_option_ctor() {
    let mut m = mod_ctor();
    m.r#type = 2; // INTEGER
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = ber_data_ctor(&m, &mut info).expect("ctor must produce Some");
    assert_eq!(opt.ber_type(), 2);
    assert!(opt.is_relative(), "cc:47 return true (ONE of 3 literal-true bodies)");
    // mod_dtor / ber_data_dtor are no-op delete faces (cc:162-165 / cc:173-176)
    mod_dtor(m);
    ber_data_dtor(opt);
}

// ── r07: get_cursor_type == CAT_ADJUST (FIRST landed CAT_ADJUST) ───────────
#[test]
fn r07_cursor_type() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = ber_data_ctor(&mod_ctor(), &mut info).unwrap();
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatAdjust, "cc:52 return CAT_ADJUST");
}

// ── r08: hash reads the type member; eq requires name + type ───────────────
#[test]
fn r08_hash_and_eq() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn.clone(), None);
    let mut m = mod_ctor();
    m.r#type = 2;
    let opt = ber_data_ctor(&m, &mut info).unwrap();
    let other = ber_data_ctor(&m, &mut info).unwrap();
    // Same type -> same hash (cc:64 a = type seat)
    assert_eq!(opt.hash(), other.hash());
    // eq requires base name + type equal
    assert!(opt.option_eq(other.base(), other.ber_type()));
    // Different type -> NOT equal
    let mut m2 = mod_ctor();
    m2.r#type = 4;
    let opt2 = ber_data_ctor(&m2, &mut info).unwrap();
    assert!(!opt.option_eq(opt2.base(), opt2.ber_type()));
    // Different hash for different type
    assert_ne!(opt.hash(), opt2.hash());
}

// ── r09: eval BER TLV decode: type=INTEGER(2), header 02 01 05 ─────────────
#[test]
fn r09_eval_match() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    // BER TLV: 02 = INTEGER, 01 = length 1, 05 = value. header_length = 2.
    let buf = vec![0x02u8, 0x01, 0x05];
    let mut cur = cursor_with(&buf, 0);
    let mut m = mod_ctor();
    m.r#type = 2; // INTEGER
    let opt = ber_data_ctor(&m, &mut info).unwrap();
    assert_eq!(opt.eval(&mut cur, &()), EvalStatus::Match, "cc:104 return MATCH");
    // cc:101 add_pos(e.header_length) advanced the cursor by 2
    assert_eq!(cur.get_pos(), 2, "cc:101 c.add_pos(e.header_length)");
}

// ── r10: eval type mismatch -> NO_MATCH ────────────────────────────────────
#[test]
fn r10_eval_type_mismatch() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let buf = vec![0x02u8, 0x01, 0x05];
    let mut cur = cursor_with(&buf, 0);
    let mut m = mod_ctor();
    m.r#type = 4; // STRING — mismatches the buffer's INTEGER(2)
    let opt = ber_data_ctor(&m, &mut info).unwrap();
    assert_eq!(opt.eval(&mut cur, &()), EvalStatus::NoMatch, "cc:95 e.type != type");
    assert_eq!(cur.get_pos(), 0, "NO_MATCH before add_pos");
}

// ── r11: eval at non-zero cursor position reads from c.start() ─────────────
#[test]
fn r11_eval_at_offset() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    // 2 bytes of padding, then a BER INTEGER TLV
    let buf = vec![0xFFu8, 0xFF, 0x02, 0x01, 0x07];
    let mut cur = cursor_with(&buf, 2);
    let mut m = mod_ctor();
    m.r#type = 2;
    let opt = ber_data_ctor(&m, &mut info).unwrap();
    assert_eq!(opt.eval(&mut cur, &()), EvalStatus::Match, "cc:92 read_uncapped(c.start(), e)");
    assert_eq!(cur.get_pos(), 4, "cc:101 add_pos(2) from pos 2");
}

// ── r12: eval on truncated buffer -> NO_MATCH (read_uncapped fails) ────────
#[test]
fn r12_eval_truncated() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    // Only the type byte, no length — read_type succeeds, read_length fails
    let buf = vec![0x02u8];
    let mut cur = cursor_with(&buf, 0);
    let mut m = mod_ctor();
    m.r#type = 2;
    let opt = ber_data_ctor(&m, &mut info).unwrap();
    assert_eq!(opt.eval(&mut cur, &()), EvalStatus::NoMatch, "cc:92-93 read_uncapped fails");
}

// ── r13: record identity + export table ────────────────────────────────────
#[test]
fn r13_record_identity() {
    assert_eq!(BER_DATA_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(BER_DATA_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(BER_DATA_API.api_version, snort3::framework::ips_option::IPSAPI_VERSION);
    assert_eq!(BER_DATA_API.features, PLUGIN_SO_RELOAD);
    assert_eq!(BER_DATA_API.name, BER_DATA_S_NAME);
    assert_eq!(BER_DATA_API.help, BER_DATA_S_HELP);
    assert_eq!(BER_DATA_API.opt_type, snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(BER_DATA_API.max_per_rule, 0, "cc:193 0 — the common seat (NOT -5)");
    assert_eq!(BER_DATA_API.protos, PROTO_BIT__NONE);
    assert!(BER_DATA_API.mod_ctor && BER_DATA_API.mod_dtor);
    assert!(BER_DATA_API.ctor && BER_DATA_API.dtor);
    assert_eq!(IPS_BER_DATA_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_BER_DATA_API_TABLE[0], &BER_DATA_API));
}

// ── r14: the ~type param + is_relative are NOT reclaimed ordinals ──────────
#[test]
fn r14_shared_faces_not_reclaimed() {
    let r = &BER_DATA_S_PARAMS[0];
    assert_eq!(r.name, Some("~type"));
    assert_eq!(r.ptype, PtType::PtInt);
    // The literal-true is_relative seat is shared with ber_skip + replace
    // (3 ground bodies); ber_data is NOT the first.
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = ber_data_ctor(&mod_ctor(), &mut info).unwrap();
    assert!(opt.is_relative());
    // The BerReader/read_uncapped seat is shared with ber_skip (cc:96).
    let cc = ground("ips_options/ips_ber_skip.cc");
    assert!(cc.contains("ber.read_uncapped(c.start(), e)"), "ber_skip cc:96 shares the face");
}

// ── r15: add_pos face (cursor.h :141-144) landed with this row ─────────────
#[test]
fn r15_add_pos_face() {
    let buf = vec![0u8; 10];
    let mut c = cursor_with(&buf, 0);
    assert!(c.add_pos(3), "add_pos(3) -> pos 3 <= 10");
    assert_eq!(c.get_pos(), 3);
    assert!(c.add_pos(7), "add_pos(7) -> pos 10 == buf_size (not >)");
    assert_eq!(c.get_pos(), 10);
    assert!(!c.add_pos(1), "add_pos(1) -> pos 11 > 10 -> false (cursor.h :143)");
    // Ground cite: cursor.h :141-144 `bool add_pos(unsigned n)
    // { current_pos += n; return !(current_pos > buf_size); }`
    let hdr = ground("framework/cursor.h");
    assert!(hdr.contains("bool add_pos(unsigned n)"), "cursor.h :141");
    assert!(hdr.contains("current_pos += n;"), "cursor.h :143");
}