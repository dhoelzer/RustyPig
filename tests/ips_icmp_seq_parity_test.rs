//! Row 38: ips_icmp_seq.cc (225 L, md5 9d4c994f15a8ce5db22a376d4bd0845a)
//! -> ips_icmp_seq.rs. The SIBLING of the row-37 icmp_id body: a
//! line-for-line twin reading the SEQUENCE seat (idseq.seq, icmp4.h :156)
//! instead of the ID seat. NOT a first of anything — the four-way TYPE gate
//! (cc:107-:110) is SHARED with the landed icmp_id body; RANGE "0:65535"
//! (cc:124) + `-1, PROTO_BIT__ICMP,` (cc:207) are the row-37 seats. The ONLY
//! genuinely new face is the seq read (s_icmp_seq). Option class
//! IcmpSeqOption (cc:61), module class IcmpSeqModule (cc:137). No ground
//! header artifact (ips_icmp_seq.h does NOT exist).
use snort3::detection::rtn_checks::PROTO_BIT__ICMP;
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::EvalStatus;
use snort3::framework::range::RcOp;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_icmp_seq::{
    mod_ctor, mod_dtor, icmp_seq_ctor, icmp_seq_dtor, ntohs, ICMP_SEQ_API_TABLE, ICMP_SEQ_API,
    PLUGIN_SO_RELOAD, ICMP_SEQ_RANGE, ICMP_SEQ_S_HELP, ICMP_SEQ_S_NAME, ICMP_SEQ_S_PARAMS,
    IcmpSeqEvalReadFace, ICMP_ECHO, ICMP_ECHOREPLY, ICMP6_ECHO_REQUEST, ICMP6_ECHO_REPLY,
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
    static P: Parameter = Parameter { name: Some("~range"), ptype: PtType::PtInterval, deflt: Some(ICMP_SEQ_RANGE) };
    v.set_param(&P);
    v
}

fn module_with(range: &str) -> snort3::ips_options::ips_icmp_seq::IcmpSeqModule {
    let mut m = mod_ctor();
    assert!(m.set("icmp_seq", &mut range_value(range)), "set must accept the range");
    m
}

fn info() -> IpsInfo {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    IpsInfo::new(otn, None)
}

// ── r01: ground provenance ─────────────────────────────────────────────────
#[test]
fn r01_ground_provenance() {
    let cc = ground("ips_options/ips_icmp_seq.cc");
    assert!(cc.contains("#define s_name \"icmp_seq\""), "cc:57");
    assert!(cc.contains("\"rule option to check ICMP sequence number\""), "cc:134-135");
    assert!(cc.contains("class IcmpSeqOption : public IpsOption"), "cc:61");
    assert!(cc.contains("class IcmpSeqModule : public Module"), "cc:137");
    assert!(cc.contains("#define RANGE \"0:65535\""), "cc:124");
    assert!(cc.contains("OPT_TYPE_DETECTION,"), "cc:206");
    assert!(cc.contains("-1, PROTO_BIT__ICMP,"), "cc:207");
    assert!(cc.contains("icmp::Icmp6Types::ECHO_REQUEST"), "cc:109");
    assert!(cc.contains("s_icmp_seq"), "cc:112");
    assert!(cc.contains("static const IpsApi icmp_seq_api"), "cc:192");
}

// ── r02: statics ───────────────────────────────────────────────────────────
#[test]
fn r02_statics() {
    assert_eq!(ICMP_SEQ_S_NAME, "icmp_seq");
    assert_eq!(ICMP_SEQ_S_HELP, "rule option to check ICMP sequence number");
    assert_eq!(ICMP_SEQ_RANGE, "0:65535");
    assert_eq!(ICMP_ECHO, 8, "icmp4.h :214");
    assert_eq!(ICMP_ECHOREPLY, 0, "icmp4.h :205");
    assert_eq!(ICMP6_ECHO_REQUEST, 128, "icmp6.h :50");
    assert_eq!(ICMP6_ECHO_REPLY, 129, "icmp6.h :51");
}

// ── r03: s_params face (2 rows: ~range INTERVAL + PT_MAX sentinel) ─────────
#[test]
fn r03_s_params() {
    assert_eq!(ICMP_SEQ_S_PARAMS.len(), 2);
    let r = &ICMP_SEQ_S_PARAMS[0];
    assert_eq!(r.name, Some("~range"));
    assert_eq!(r.ptype, PtType::PtInterval);
    assert_eq!(r.deflt, Some(ICMP_SEQ_RANGE));
    let sentinel = &ICMP_SEQ_S_PARAMS[1];
    assert_eq!(sentinel.name, None);
    assert_eq!(sentinel.ptype, PtType::PtMax);
}

// ── r04: module begin() resets the range ───────────────────────────────────
#[test]
fn r04_module_begin() {
    let mut m = module_with("0<>65535");
    assert!(m.begin("icmp_seq", 0));
    let d = m.range_data();
    assert_eq!(d.op, RcOp::Max, "cc:157 data.init() resets to default");
}

// ── r05: module set() ~range dispatch ──────────────────────────────────────
#[test]
fn r05_module_set() {
    let mut m = mod_ctor();
    // "100<>200" parses to Lg with min=100, max=200 (row-35 lesson: <> form)
    assert!(m.set("icmp_seq", &mut range_value("100<>200")));
    let d = m.range_data();
    assert_eq!(d.op, RcOp::Lg);
    // the value syntax "min:max" does NOT parse (row-35 measured lesson)
    let mut m2 = mod_ctor();
    assert!(!m2.set("icmp_seq", &mut range_value("100:200")));
}

// ── r06: option ctor copies config; is_relative absent (base rides) ────────
#[test]
fn r06_option_ctor() {
    let m = module_with("0<>65535");
    let opt = icmp_seq_ctor(&m, &mut info()).expect("ctor must produce Some");
    assert_eq!(opt.range_config().op, RcOp::Lg, "cc:64 config(c) copy");
    mod_dtor(m);
    icmp_seq_dtor(opt);
}

// ── r07: hash reads config hash; eq requires name + config ─────────────────
#[test]
fn r07_hash_and_eq() {
    let m = module_with("10<>50");
    let o1 = icmp_seq_ctor(&m, &mut info()).unwrap();
    let o2 = icmp_seq_ctor(&m, &mut info()).unwrap();
    assert_eq!(o1.hash(), o2.hash());
    assert!(o1.option_eq(o2.base(), o2.range_config()));
    let m2 = module_with("200<>300");
    let o3 = icmp_seq_ctor(&m2, &mut info()).unwrap();
    assert!(!o1.option_eq(o3.base(), o3.range_config()));
    assert_ne!(o1.hash(), o3.hash());
}

// ── r08: eval — ECHO type, seq in range -> MATCH ───────────────────────────
#[test]
fn r08_eval_match() {
    let m = module_with("0<>65535");
    let opt = icmp_seq_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    // cc:112 swaps the wire-order seq; the face carries the RAW wire u16.
    let wire = 4321u16.swap_bytes();
    let p = IcmpSeqEvalReadFace { has_icmph: true, r#type: ICMP_ECHO, seq: wire };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::Match, "cc:114-115 MATCH");
}

// ── r09: eval — ECHOREPLY type (0) also passes the gate ────────────────────
#[test]
fn r09_eval_echoreply() {
    let m = module_with("0<>65535");
    let opt = icmp_seq_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    let p = IcmpSeqEvalReadFace { has_icmph: true, r#type: ICMP_ECHOREPLY, seq: 7u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::Match, "cc:108 ICMP_ECHOREPLY passes");
}

// ── r10: eval — icmp6 ECHO_REQUEST (128) / ECHO_REPLY (129) pass the gate ──
#[test]
fn r10_eval_icmp6_echo() {
    let m = module_with("0<>65535");
    let opt = icmp_seq_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    let p = IcmpSeqEvalReadFace { has_icmph: true, r#type: ICMP6_ECHO_REQUEST, seq: 9u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::Match, "cc:109 icmp6 ECHO_REQUEST");
    let p2 = IcmpSeqEvalReadFace { has_icmph: true, r#type: ICMP6_ECHO_REPLY, seq: 9u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p2), EvalStatus::Match, "cc:110 icmp6 ECHO_REPLY");
}

// ── r11: eval — non-echo type -> NO_MATCH (the TYPE gate blocks) ───────────
#[test]
fn r11_eval_type_gate() {
    let m = module_with("0<>65535");
    let opt = icmp_seq_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    // type 3 (DEST_UNREACH) — not in the four-way gate
    let p = IcmpSeqEvalReadFace { has_icmph: true, r#type: 3, seq: 1u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::NoMatch, "cc:107-110 gate blocks type 3");
    // even with a matching seq, the gate blocks
    let p2 = IcmpSeqEvalReadFace { has_icmph: true, r#type: 11, seq: 1u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p2), EvalStatus::NoMatch);
}

// ── r12: eval — no icmph -> NO_MATCH; seq out of range -> NO_MATCH ─────────
#[test]
fn r12_eval_null_and_range() {
    let m = module_with("100<>200");
    let opt = icmp_seq_ctor(&m, &mut info()).unwrap();
    let mut cur = Cursor::default();
    let p = IcmpSeqEvalReadFace { has_icmph: false, r#type: ICMP_ECHO, seq: 0 };
    assert_eq!(opt.eval(&mut cur, &p), EvalStatus::NoMatch, "cc:104-105 null gate");
    // echo type but seq 50 outside 100<>200
    let p2 = IcmpSeqEvalReadFace { has_icmph: true, r#type: ICMP_ECHO, seq: 50u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p2), EvalStatus::NoMatch, "cc:114 range miss");
    // seq 150 inside -> MATCH
    let p3 = IcmpSeqEvalReadFace { has_icmph: true, r#type: ICMP_ECHO, seq: 150u16.swap_bytes() };
    assert_eq!(opt.eval(&mut cur, &p3), EvalStatus::Match);
}

// ── r13: record identity + export table ────────────────────────────────────
#[test]
fn r13_record_identity() {
    assert_eq!(ICMP_SEQ_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(ICMP_SEQ_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(ICMP_SEQ_API.api_version, snort3::framework::ips_option::IPSAPI_VERSION);
    assert_eq!(ICMP_SEQ_API.features, PLUGIN_SO_RELOAD);
    assert_eq!(ICMP_SEQ_API.name, ICMP_SEQ_S_NAME);
    assert_eq!(ICMP_SEQ_API.help, ICMP_SEQ_S_HELP);
    assert_eq!(ICMP_SEQ_API.opt_type, snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(ICMP_SEQ_API.max_per_rule, -1, "cc:207 -1 — UNLIMITED");
    assert_eq!(ICMP_SEQ_API.protos, PROTO_BIT__ICMP);
    assert!(ICMP_SEQ_API.mod_ctor && ICMP_SEQ_API.mod_dtor);
    assert!(ICMP_SEQ_API.ctor && ICMP_SEQ_API.dtor);
    assert_eq!(ICMP_SEQ_API_TABLE.len(), 1);
    assert!(std::ptr::eq(ICMP_SEQ_API_TABLE[0], &ICMP_SEQ_API));
}

// ── r14: the sibling bodies share faces (NOT reclaimed by this row) ────────
#[test]
fn r14_shared_faces_not_reclaimed() {
    // the four-way type gate is shared with the landed icmp_id body (row 37)
    let id = ground("ips_options/ips_icmp_id.cc");
    assert!(id.contains("ICMP6_TYPES::ECHO_REQUEST") || id.contains("Icmp6Types::ECHO_REQUEST"), "sibling icmp_id shares the gate");
    // PROTO_BIT__ICMP shared with icode/itype/icmp_id
    let icode = ground("ips_options/ips_icode.cc");
    assert!(icode.contains("PROTO_BIT__ICMP"), "icode shares the seat");
    let itype = ground("ips_options/ips_itype.cc");
    assert!(itype.contains("PROTO_BIT__ICMP"), "itype shares the seat");
    // RANGE "0:65535" shared with bufferlen/icmp_id
    let bl = ground("ips_options/ips_bufferlen.cc");
    assert!(bl.contains("\"0:65535\""), "bufferlen shares the RANGE");
    // the seq seat is unique to this body + nothing else (grep-proven)
    let count = ground("ips_options/ips_icmp_seq.cc").contains("s_icmp_seq");
    assert!(count, "cc:112 s_icmp_seq");
}

// ── r15: ntohs face + type constants (ground cites) ────────────────────────
#[test]
fn r15_ntohs_and_constants() {
    assert_eq!(ntohs(0x0102), 0x0201, "big-endian wire -> host");
    assert_eq!(ntohs(0), 0);
    let h4 = ground("protocols/icmp4.h");
    assert!(h4.contains("ICMP_ECHO = 8"), "icmp4.h :214");
    assert!(h4.contains("ICMP_ECHOREPLY = 0"), "icmp4.h :205");
    assert!(h4.contains("s_icmp_seq"), "icmp4.h :156");
    let h6 = ground("protocols/icmp6.h");
    assert!(h6.contains("ECHO_REQUEST = 128"), "icmp6.h :50");
    assert!(h6.contains("ECHO_REPLY = 129"), "icmp6.h :51");
}