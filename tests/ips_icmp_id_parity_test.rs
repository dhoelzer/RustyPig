//! Row 37: ips_icmp_id.cc (224 L, md5 73703b8f504cbd4c8c3a1f25fab0e710)
//! -> ips_icmp_id.rs. THE FIRST landed option body to gate eval on the ICMP
//! TYPE before reading the ID field (eval cc:100-:117: p->ptrs.icmph gate
//! cc:104, four-way type gate cc:107-:110 — ICMP_ECHO 8 / ICMP_ECHOREPLY 0
//! OR icmp6 ECHO_REQUEST 128 / ECHO_REPLY 129 — then ntohs(s_icmp_id) cc:112
//! rides config.eval cc:113). NOT a first: RangeCheck + ~range/PT_INTERVAL
//! (RANGE "0:65535" cc:123 — bufferlen cc:101); `-1, PROTO_BIT__ICMP,`
//! record (cc:206 — ack/dsize/icode/itype landed it); is_relative ABSENT;
//! hash c=0 a-seat=config.hash cc:82 (ber_data cc:64 was the type outlier).
//! Option class IcmpIdOption (cc:61), module class IcmpIdModule (cc:136).
//! No ground header artifact (ips_icmp_id.h does NOT exist).
use snort3::detection::rtn_checks::PROTO_BIT__ICMP;
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::EvalStatus;
use snort3::framework::range::RcOp;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_icmp_id::{
    icmp_id_ctor, mod_ctor, mod_dtor, icmp_id_dtor, ntohs, ICMP_ID_API_TABLE, ICMP_ID_API,
    PLUGIN_SO_RELOAD, ICMP_ID_RANGE, ICMP_ID_S_HELP, ICMP_ID_S_NAME, ICMP_ID_S_PARAMS,
    IcmpIdEvalReadFace, ICMP_ECHO, ICMP_ECHOREPLY, ICMP6_ECHO_REQUEST, ICMP6_ECHO_REPLY,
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

fn range_value(s: &str) -> Value {
    let mut v = Value::from_str(s);
    static P: Parameter = Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(ICMP_ID_RANGE) };
    v.set_param(&P);
    v
}

fn module_with(range: &str) -> snort3::ips_options::ips_icmp_id::IcmpIdModule {
    let mut m = mod_ctor();
    assert!(m.set("icmp_id", &mut range_value(range)), "set must accept the range");
    m
}

fn info() -> IpsInfo {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    IpsInfo::new(otn, None)
}

// ── r01: ground provenance ─────────────────────────────────────────────────
#[test]
fn r01_ground_provenance() {
    let cc = ground("ips_options/ips_icmp_id.cc");
    assert!(cc.contains("#define s_name \"icmp_id\""), "cc:57");
    assert!(cc.contains("\"rule option to check ICMP ID\""), "cc:133-134");
    assert!(cc.contains("class IcmpIdOption : public IpsOption"), "cc:61");
    assert!(cc.contains("class IcmpIdModule : public Module"), "cc:136");
    assert!(cc.contains("#define RANGE \"0:65535\""), "cc:123");
    assert!(cc.contains("OPT_TYPE_DETECTION,"), "cc:205");
    assert!(cc.contains("-1, PROTO_BIT__ICMP,"), "cc:206");
    assert!(cc.contains("icmp::Icmp6Types::ECHO_REQUEST"), "cc:109");
    assert!(cc.contains("static const IpsApi icmp_id_api"), "cc:191");
}

// ── r02: statics ───────────────────────────────────────────────────────────
#[test]
fn r02_statics() {
    assert_eq!(ICMP_ID_S_NAME, "icmp_id");
    assert_eq!(ICMP_ID_S_HELP, "rule option to check ICMP ID");
    assert_eq!(ICMP_ID_RANGE, "0:65535");
    assert_eq!(ICMP_ECHO, 8, "icmp4.h :214");
    assert_eq!(ICMP_ECHOREPLY, 0, "icmp4.h :205");
    assert_eq!(ICMP6_ECHO_REQUEST, 128, "icmp6.h :50");
    assert_eq!(ICMP6_ECHO_REPLY, 129, "icmp6.h :51");
}

// ── r03: s_params face (2 rows: ~range INTERVAL + PT_MAX sentinel) ─────────
#[test]
fn r03_s_params() {
    assert_eq!(ICMP_ID_S_PARAMS.len(), 2);
    let r = &ICMP_ID_S_PARAMS[0];
    assert_eq!(r.name, Some("~range"));
    assert_eq!(r.ptype, PtType::PtInterval);
    assert_eq!(r.deflt, Some(ICMP_ID_RANGE));
    let sentinel = &ICMP_ID_S_PARAMS[1];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
}

// ── r04: module begin() resets the range ───────────────────────────────────
#[test]
fn r04_module_begin() {
    let mut m = module_with("0<>65535");
    assert!(m.begin("icmp_id", 0));
    // after begin the range is back to default (Max op, no bounds set)
    let d = m.range_data();
    assert_eq!(d.op, RcOp::Max, "cc:156 data.init() resets to default");
}

// ── r05: module set() ~range dispatch ──────────────────────────────────────
#[test]
fn r05_module_set() {
    let mut m = mod_ctor();
    // "100<>200" parses to Lg with min=100, max=200 (row-35 lesson: <> form)
    assert!(m.set("icmp_id", &mut range_value("100<>200")));
    let d = m.range_data();
    assert_eq!(d.op, RcOp::Lg);
    // the value syntax "min:max" does NOT parse (row-35 measured lesson)
    let mut m2 = mod_ctor();
    assert!(!m2.set("icmp_id", &mut range_value("100:200")));
}

// ── r06: option ctor copies config; is_relative absent (base rides) ────────
#[test]
fn r06_option_ctor() {
    let m = module_with("0<>65535");
    let opt = icmp_id_ctor(&m, &mut info()).expect("ctor must produce Some");
    assert_eq!(opt.range_config().op, RcOp::Lg, "cc:64 config(c) copy");
    mod_dtor(m);
    icmp_id_dtor(opt);
}

// ── r07: hash reads config hash; eq requires name + config ─────────────────
#[test]
fn r07_hash_and_eq() {
    let m = module_with("10<>50");
    let o1 = icmp_id_ctor(&m, &mut info()).unwrap();
    let o2 = icmp_id_ctor(&m, &mut info()).unwrap();
    assert_eq!(o1.hash(), o2.hash());
    assert!(o1.option_eq(o2.base(), o2.range_config()));
    let m2 = module_with("200<>300");
    let o3 = icmp_id_ctor(&m2, &mut info()).unwrap();
    assert!(!o1.option_eq(o3.base(), o3.range_config()));
    assert_ne!(o1.hash(), o3.hash());
}

// ── r08: eval — ECHO type, id in range -> MATCH ────────────────────────────
#[test]
fn r08_eval_match() {
    let m = module_with("0<>65535");
    let opt = icmp_id_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    // cc:112 swaps the wire-order id; the face carries the RAW wire u16.
    let wire = 1234u16.swap_bytes();
    let p = IcmpIdEvalReadFace { has_icmph: true, r#type: ICMP_ECHO, id: wire };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::Match, "cc:113-114 MATCH");
}

// ── r09: eval — ECHOREPLY type (0) also passes the gate ────────────────────
#[test]
fn r09_eval_echoreply() {
    let m = module_with("0<>65535");
    let opt = icmp_id_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    let p = IcmpIdEvalReadFace { has_icmph: true, r#type: ICMP_ECHOREPLY, id: 7u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::Match, "cc:108 ICMP_ECHOREPLY passes");
}

// ── r10: eval — icmp6 ECHO_REQUEST (128) / ECHO_REPLY (129) pass the gate ──
#[test]
fn r10_eval_icmp6_echo() {
    let m = module_with("0<>65535");
    let opt = icmp_id_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    let p = IcmpIdEvalReadFace { has_icmph: true, r#type: ICMP6_ECHO_REQUEST, id: 9u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::Match, "cc:109 icmp6 ECHO_REQUEST");
    let p2 = IcmpIdEvalReadFace { has_icmph: true, r#type: ICMP6_ECHO_REPLY, id: 9u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p2), EvalStatus::Match, "cc:110 icmp6 ECHO_REPLY");
}

// ── r11: eval — non-echo type -> NO_MATCH (the TYPE gate blocks) ───────────
#[test]
fn r11_eval_type_gate() {
    let m = module_with("0<>65535");
    let opt = icmp_id_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    // type 3 (DEST_UNREACH) — not in the four-way gate
    let p = IcmpIdEvalReadFace { has_icmph: true, r#type: 3, id: 1u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::NoMatch, "cc:107-110 gate blocks type 3");
    // even with a matching id, the gate blocks
    let p2 = IcmpIdEvalReadFace { has_icmph: true, r#type: 11, id: 1u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p2), EvalStatus::NoMatch);
}

// ── r12: eval — no icmph -> NO_MATCH; id out of range -> NO_MATCH ──────────
#[test]
fn r12_eval_null_and_range() {
    let m = module_with("100<>200");
    let opt = icmp_id_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    let p = IcmpIdEvalReadFace { has_icmph: false, r#type: ICMP_ECHO, id: 0 };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::NoMatch, "cc:104-105 null gate");
    // echo type but id 50 outside 100<>200
    let p2 = IcmpIdEvalReadFace { has_icmph: true, r#type: ICMP_ECHO, id: 50u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p2), EvalStatus::NoMatch, "cc:113 range miss");
    // id 150 inside -> MATCH
    let p3 = IcmpIdEvalReadFace { has_icmph: true, r#type: ICMP_ECHO, id: 150u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p3), EvalStatus::Match);
}

// ── r13: record identity + export table ────────────────────────────────────
#[test]
fn r13_record_identity() {
    assert_eq!(ICMP_ID_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(ICMP_ID_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(ICMP_ID_API.api_version, snort3::framework::ips_option::IPSAPI_VERSION);
    assert_eq!(ICMP_ID_API.features, PLUGIN_SO_RELOAD);
    assert_eq!(ICMP_ID_API.name, ICMP_ID_S_NAME);
    assert_eq!(ICMP_ID_API.help, ICMP_ID_S_HELP);
    assert_eq!(ICMP_ID_API.opt_type, snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(ICMP_ID_API.max_per_rule, -1, "cc:206 -1 — UNLIMITED");
    assert_eq!(ICMP_ID_API.protos, PROTO_BIT__ICMP);
    assert!(ICMP_ID_API.mod_ctor && ICMP_ID_API.mod_dtor);
    assert!(ICMP_ID_API.ctor && ICMP_ID_API.dtor);
    assert_eq!(ICMP_ID_API_TABLE.len(), 1);
    assert!(std::ptr::eq(ICMP_ID_API_TABLE[0], &ICMP_ID_API));
}

// ── r14: the PROTO_BIT__ICMP seat is shared (NOT reclaimed by this row) ────
#[test]
fn r14_shared_faces_not_reclaimed() {
    // icode + itype landed PROTO_BIT__ICMP before this row
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("PROTO_BIT__ICMP"), "icode cc:178 shares the seat");
    let itype = ground("ips_options/ips_itype.cc");
    assert!(itype.contains("PROTO_BIT__ICMP"), "itype shares the seat");
    // RANGE "0:65535" shared with bufferlen
    let bl = ground("ips_options/ips_bufferlen.cc");
    assert!(bl.contains("\"0:65535\""), "bufferlen cc:101 shares the RANGE");
    // the four-way type gate IS unique to this row (icmp_seq not landed)
    let seq = ground("ips_options/ips_icmp_seq.cc");
    assert!(seq.contains("ICMP6_TYPES::ECHO_REQUEST") || seq.contains("Icmp6Types::ECHO_REQUEST"), "sibling seq shares the shape (unlanded)");
}

// ── r15: ntohs face + type constants (ground cites) ────────────────────────
#[test]
fn r15_ntohs_and_constants() {
    assert_eq!(ntohs(0x0102), 0x0201, "big-endian wire -> host");
    assert_eq!(ntohs(0), 0);
    let h4 = ground("protocols/icmp4.h");
    assert!(h4.contains("ICMP_ECHO = 8"), "icmp4.h :214");
    assert!(h4.contains("ICMP_ECHOREPLY = 0"), "icmp4.h :205");
    let h6 = ground("protocols/icmp6.h");
    assert!(h6.contains("ECHO_REQUEST = 128"), "icmp6.h :50");
    assert!(h6.contains("ECHO_REPLY = 129"), "icmp6.h :51");
}