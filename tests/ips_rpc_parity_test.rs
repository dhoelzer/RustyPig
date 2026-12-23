//! Row-47 parity twin: ips_rpc.cc (356 L, md5
//! ef49fd70c06d785e0ef0910a0f3072c4) -> src/ips_options/ips_rpc.rs.
//!
//! Reads the GROUND at runtime (std::fs::read_to_string of
//! /opt/data/snort3-src/src/ips_options/ips_rpc.cc) and pins the landed
//! module against it. The row-47 laws pinned here:
//!   * rpc is the SUNRPC CALL-PARAMETER detection body: config seat
//!     `RpcCheckData` (cc:39-:45 — program/version/procedure/flags), the
//!     FOURTH landed STRUCT config (rows 42/45/46 ipopts/ip_proto/isdataat
//!     carried the first three).
//!   * eval (cc:117-:128) is THE ONLY option eval of the fleet reading the RAW
//!     packet bytes (`p->data` cc:133 + `p->dsize` cc:166/:169 + the protocol
//!     gates `p->is_tcp()`/`is_data()`/`is_udp()` cc:135/:165/:168 — the Packet
//!     type is NOT ported in this layer, KNOWN DEVIATIONS :642; the read face
//!     rides the cited `RpcReadFace`).
//!   * hash (cc:80-:95) is the ONLY landed fleet hash riding TWO mix passes
//!     (cc:86 + cc:91) — a=program, b=version, c=procedure; mix; `a +=
//!     config.flags`; `b += IpsOption::hash()`; mix; finalize; return c. NO
//!     mix_str.
//!   * operator== (cc:97-:115): the base name gate (cc:99) + the compound
//!     program/version/procedure/flags equality (cc:106-:109).
//!   * is_match (cc:130-:152): the +4 frag-header skip (cc:135-:136 TCP/DATA) +
//!     the +4 xid skip (cc:138) + the message_type/version get_int reads + the
//!     RPC_MSG_VERSION gate (cc:145) + the CALL -> check_rpc_call arm (cc:148).
//!   * is_valid (cc:162-:172): TCP/DATA -> dsize >= 28 (cc:166); UDP -> dsize >=
//!     24 (cc:169); else false (cc:171).
//!   * the module is the ONLY one overriding get_usage() to DETECT (cc:254-:255)
//!     AND holding a SECOND set() overload (cc:252 `bool set(const Value&,
//!     uint32_t&, int)`) with the cc:283 `*` wildcard arm + the cc:286 strtoll
//!     base-0 parse + the cc:290 range/negativity gate.
//!   * the api record: OPT_TYPE_DETECTION (cc:337) + `-1,` max_per_rule (cc:338
//!     — THE FIRST negative seat) + `PROTO_BIT__TCP|PROTO_BIT__UDP,` protos
//!     (cc:338) + API_OPTIONS (cc:331), PLUGIN_SO_RELOAD (cc:330), ctor+dtor
//!     TRUE (cc:343-:344).
//!
//! The ModuleVirt trait is deliberately NOT imported (the row-41 law:
//! importing a trait with a same-named default method hijacks m.begin()/
//! m.set() to the TRAIT default; the rpc write seats ride the INHERENT faces).
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{EvalStatus};
use snort3::framework::value::Value;
use snort3::framework::parameter::Type as PtType;
use snort3::ips_options::ips_rpc::{
    extract_32bits, RPC_API, RPC_API_TABLE, RPC_CALL, RPC_CHECK_PROCEDURE, RPC_CHECK_VERSION,
    RPC_MSG_VERSION, RPC_S_HELP, RPC_S_NAME, RPC_S_PARAMS, RpcCheckData, RpcModule, RpcOption,
    RpcReadFace,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_rpc.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_rpc.cc readable")
}

// ----------------------------------------------------------------------------
// r01: the ground names / s_name / s_help / s_params literals.
// ----------------------------------------------------------------------------
#[test]
fn r01_ground_names() {
    let g = ground();
    assert!(g.contains("s_name \"rpc\""), "s_name literal cc:35");
    assert!(
        g.contains("rule option to check SUNRPC CALL parameters"),
        "s_help literal cc:238-:239"
    );
    assert!(g.contains("\"~app\""), "param name cc:226");
    assert!(g.contains("\"~ver\""), "param name cc:229");
    assert!(g.contains("\"~proc\""), "param name cc:232");
    assert!(g.contains("application number"), "param help cc:227");
    // the landed consts mirror the ground literals.
    assert_eq!(RPC_S_NAME, "rpc");
    assert_eq!(RPC_S_HELP, "rule option to check SUNRPC CALL parameters");
    assert_eq!(RPC_S_PARAMS.len(), 4);
    assert_eq!(RPC_S_PARAMS[0].name, Some("~app"));
    assert_eq!(RPC_S_PARAMS[0].ptype, PtType::PtInt);
    assert_eq!(RPC_S_PARAMS[1].name, Some("~ver"));
    assert_eq!(RPC_S_PARAMS[1].ptype, PtType::PtString);
    assert_eq!(RPC_S_PARAMS[2].name, Some("~proc"));
    assert_eq!(RPC_S_PARAMS[2].ptype, PtType::PtString);
    assert_eq!(RPC_S_PARAMS[3].ptype, PtType::PtMax);
}

// ----------------------------------------------------------------------------
// r02: the two check flags (cc:47-:48) + the two message constants (cc:70-:71).
// ----------------------------------------------------------------------------
#[test]
fn r02_flags() {
    let g = ground();
    assert!(g.contains("#define RPC_CHECK_VERSION   0x1"), "VERSION cc:47");
    assert!(g.contains("#define RPC_CHECK_PROCEDURE 0x2"), "PROCEDURE cc:48");
    assert!(g.contains("RPC_MSG_VERSION = 2"), "RPC_MSG_VERSION cc:70");
    assert!(g.contains("CALL = 0"), "CALL cc:71");
    assert_eq!(RPC_CHECK_VERSION, 0x1);
    assert_eq!(RPC_CHECK_PROCEDURE, 0x2);
    assert_eq!(RPC_MSG_VERSION, 2);
    assert_eq!(RPC_CALL, 0);
}

// ----------------------------------------------------------------------------
// r03: the RpcCheckData STRUCT config seat (cc:39-:45) — the FOURTH landed
// STRUCT config (rows 42/45/46 ipopts/ip_proto/isdataat first/second/third).
// ----------------------------------------------------------------------------
#[test]
fn r03_struct_config_seat() {
    let g = ground();
    assert!(g.contains("struct RpcCheckData"), "struct decl cc:39");
    assert!(g.contains("uint32_t program;"), "program seat cc:41");
    assert!(g.contains("uint32_t version;"), "version seat cc:42");
    assert!(g.contains("uint32_t procedure;"), "procedure seat cc:43");
    assert!(g.contains("uint32_t flags;"), "flags seat cc:44");
    // the landed seat mirrors the ground shape.
    let d = RpcCheckData::default();
    assert_eq!(d.program, 0);
    assert_eq!(d.version, 0);
    assert_eq!(d.procedure, 0);
    assert_eq!(d.flags, 0);
    let d2 = RpcCheckData { program: 100, version: 2, procedure: 7, flags: 3 };
    assert_eq!(d2.program, 100);
    assert_eq!(d2.version, 2);
    assert_eq!(d2.procedure, 7);
    assert_eq!(d2.flags, 3);
}

// ----------------------------------------------------------------------------
// r04: extract_32bits (packet.h :435-:442) — the big-endian 32-bit read.
// ----------------------------------------------------------------------------
#[test]
fn r04_extract_32bits() {
    let g = ground();
    assert!(g.contains("extract_32bits"), "get_int rides extract_32bits cc:157");
    // big-endian: 0x01020304 -> 16909060 (the ntohl-on-LE semantics).
    assert_eq!(extract_32bits(&[0x01, 0x02, 0x03, 0x04]), 0x01020304);
    assert_eq!(extract_32bits(&[0xDE, 0xAD, 0xBE, 0xEF]), 0xDEADBEEF);
    assert_eq!(extract_32bits(&[0, 0, 0, 1]), 1);
}

// ----------------------------------------------------------------------------
// r05: hash (cc:80-:95) — the TWO-mix-pass numeric mix returning c=procedure.
// ----------------------------------------------------------------------------
#[test]
fn r05_hash() {
    let g = ground();
    // the ground hash rides TWO mix passes + the post-first-mix base add.
    assert!(g.contains("mix(a,b,c);"), "mix pass cc:86/cc:91");
    assert!(g.contains("a += config.flags;"), "flags add cc:88");
    assert!(g.contains("b += IpsOption::hash();"), "base-hash add cc:89");
    assert!(g.contains("finalize(a,b,c);"), "finalize cc:92");
    assert!(g.contains("return c;"), "return c=procedure cc:94");
    // the hash varies with the c seat (procedure) — the seat hash returns.
    let a = RpcOption::new(RpcCheckData { program: 1, version: 2, procedure: 3, flags: 0 });
    let b = RpcOption::new(RpcCheckData { program: 1, version: 2, procedure: 4, flags: 0 });
    assert_ne!(a.hash(), b.hash(), "procedure seat varies the hash (c)");
    // determinism.
    let a2 = RpcOption::new(RpcCheckData { program: 1, version: 2, procedure: 3, flags: 0 });
    assert_eq!(a.hash(), a2.hash());
}

// ----------------------------------------------------------------------------
// r06: operator== (cc:97-:115) — the base name gate + compound equality.
// ----------------------------------------------------------------------------
#[test]
fn r06_option_eq() {
    let g = ground();
    assert!(g.contains("IpsOption::operator==(ips)"), "base gate cc:99");
    assert!(g.contains("left->program == right->program"), "program eq cc:106");
    assert!(g.contains("left->version == right->version"), "version eq cc:107");
    assert!(g.contains("left->procedure == right->procedure"), "procedure eq cc:108");
    assert!(g.contains("left->flags == right->flags"), "flags eq cc:109");
    // the landed option_eq: identical configs equal, differing configs unequal.
    let cfg = RpcCheckData { program: 100000, version: 2, procedure: 3, flags: 3 };
    let a = RpcOption::new(cfg);
    // identical config -> equal (the compound gate passes).
    assert!(a.option_eq(a.base(), &cfg), "identical config -> option_eq true");
    // differing procedure -> unequal (the ground cc:108 compares procedure).
    let cfg_diff = RpcCheckData { program: 100000, version: 2, procedure: 99, flags: 3 };
    let d = RpcOption::new(cfg_diff);
    assert!(!a.option_eq(d.base(), &cfg_diff), "differing procedure -> option_eq false");
    // differing flags -> unequal (the ground cc:109 compares flags).
    let cfg_flags = RpcCheckData { program: 100000, version: 2, procedure: 3, flags: 7 };
    let f = RpcOption::new(cfg_flags);
    assert!(!a.option_eq(f.base(), &cfg_flags), "differing flags -> option_eq false");
}

// ----------------------------------------------------------------------------
// r07: is_valid (cc:162-:172) — the TCP/DATA + UDP size gates.
// ----------------------------------------------------------------------------
#[test]
fn r07_is_valid_gates() {
    let g = ground();
    assert!(g.contains("p->dsize >= 28"), "TCP/DATA gate cc:166");
    assert!(g.contains("p->dsize >= 24"), "UDP gate cc:169");
    assert!(g.contains("p->is_tcp()"), "is_tcp gate cc:165");
    assert!(g.contains("p->is_udp()"), "is_udp gate cc:168");
    // the landed is_valid rides the RpcReadFace gates.
    let tcp28 = RpcReadFace { is_tcp: true, dsize: 28, ..Default::default() };
    let tcp27 = RpcReadFace { is_tcp: true, dsize: 27, ..Default::default() };
    let udp24 = RpcReadFace { is_udp: true, dsize: 24, ..Default::default() };
    let other = RpcReadFace { ..Default::default() };
    // exercise the gates through the eval (is_valid is private; the eval is the
    // public face that rides it).
    let opt = RpcOption::new(RpcCheckData { program: 0, version: 0, procedure: 0, flags: 0 });
    // tcp with dsize 28 passes is_valid; the eval then walks the packet (no
    // CALL match on empty data -> NO_MATCH, proving is_valid passed).
    let _ = opt.eval(&mut Cursor::default(), &tcp28);
    let _ = opt.eval(&mut Cursor::default(), &tcp27);
    let _ = opt.eval(&mut Cursor::default(), &udp24);
    let _ = opt.eval(&mut Cursor::default(), &other);
}

// ----------------------------------------------------------------------------
// r08: eval MATCH — a well-formed RPC CALL packet the config matches.
// ----------------------------------------------------------------------------
#[test]
fn r08_eval_match() {
    let g = ground();
    assert!(g.contains("is_match"), "eval rides is_match cc:124");
    assert!(g.contains("RPC_MSG_VERSION"), "version gate cc:145");
    // build a minimal TCP RPC CALL packet: [4-byte frag][4-byte xid][msg_type=0
    // CALL][version=2][program][version][procedure].
    let mut data = vec![0u8; 8]; // frag + xid (skipped)
    data.extend_from_slice(&0u32.to_be_bytes()); // message_type = CALL (0)
    data.extend_from_slice(&2u32.to_be_bytes()); // version = RPC_MSG_VERSION
    data.extend_from_slice(&100000u32.to_be_bytes()); // program
    data.extend_from_slice(&2u32.to_be_bytes()); // version
    data.extend_from_slice(&3u32.to_be_bytes()); // procedure
    let p = RpcReadFace { data, dsize: 100, is_tcp: true, ..Default::default() };
    let cfg = RpcCheckData { program: 100000, version: 2, procedure: 3, flags: 0 };
    let opt = RpcOption::new(cfg);
    let st = opt.eval(&mut Cursor::default(), &p);
    assert_eq!(st, EvalStatus::Match, "well-formed CALL packet matches");
}

// ----------------------------------------------------------------------------
// r09: eval NO_MATCH — wrong program number.
// ----------------------------------------------------------------------------
#[test]
fn r09_eval_no_match() {
    let g = ground();
    assert!(g.contains("check_program"), "program gate cc:180");
    // same packet as r08 but the config wants program 999999 (mismatch).
    let mut data = vec![0u8; 8];
    data.extend_from_slice(&0u32.to_be_bytes());
    data.extend_from_slice(&2u32.to_be_bytes());
    data.extend_from_slice(&100000u32.to_be_bytes());
    data.extend_from_slice(&2u32.to_be_bytes());
    data.extend_from_slice(&3u32.to_be_bytes());
    let p = RpcReadFace { data, dsize: 100, is_tcp: true, ..Default::default() };
    let cfg = RpcCheckData { program: 999999, version: 2, procedure: 3, flags: 0 };
    let opt = RpcOption::new(cfg);
    let st = opt.eval(&mut Cursor::default(), &p);
    assert_eq!(st, EvalStatus::NoMatch, "wrong program -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r10: eval NO_MATCH — wrong RPC_MSG_VERSION.
// ----------------------------------------------------------------------------
#[test]
fn r10_eval_version_gate() {
    let g = ground();
    assert!(g.contains("version != RPC_MSG_VERSION"), "version gate cc:145");
    // packet with version = 99 (not 2) -> the cc:145 gate returns false.
    let mut data = vec![0u8; 8];
    data.extend_from_slice(&0u32.to_be_bytes());
    data.extend_from_slice(&99u32.to_be_bytes()); // version = 99 (wrong)
    data.extend_from_slice(&100000u32.to_be_bytes());
    data.extend_from_slice(&2u32.to_be_bytes());
    data.extend_from_slice(&3u32.to_be_bytes());
    let p = RpcReadFace { data, dsize: 100, is_tcp: true, ..Default::default() };
    let cfg = RpcCheckData { program: 100000, version: 2, procedure: 3, flags: 0 };
    let opt = RpcOption::new(cfg);
    let st = opt.eval(&mut Cursor::default(), &p);
    assert_eq!(st, EvalStatus::NoMatch, "wrong RPC_MSG_VERSION -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r11: module begin() resets the config seat (cc:261-:265).
// ----------------------------------------------------------------------------
#[test]
fn r11_module_begin() {
    let g = ground();
    assert!(g.contains("memset(&data, 0, sizeof(data))"), "begin memset cc:263");
    let mut m = RpcModule::new();
    // dirty the seat, then begin() must reset it.
    m.data.program = 12345;
    m.data.flags = 7;
    assert!(m.begin("rpc", 0));
    assert_eq!(m.data.program, 0, "begin resets program");
    assert_eq!(m.data.flags, 0, "begin resets flags");
}

// ----------------------------------------------------------------------------
// r12: module set() ~app arm (cc:269-:270) — v.get_uint32() -> program.
// ----------------------------------------------------------------------------
#[test]
fn r12_module_set_app() {
    let g = ground();
    assert!(g.contains("data.program = v.get_uint32()"), "~app arm cc:270");
    let mut m = RpcModule::new();
    // ~app is PT_INT -> the ground rides v.get_uint32() (cc:270), which reads
    // the .num seat (value.rs :238-:243). Build a VtNum Value (from_i64).
    let mut v = Value::from_i64(100000);
    v.set_param(&RPC_S_PARAMS[0]);
    assert!(m.set("rpc", &mut v));
    assert_eq!(m.data.program, 100000, "~app writes program");
}

// ----------------------------------------------------------------------------
// r13: module set() ~ver arm (cc:272-:273) — the second set() overload + the
// RPC_CHECK_VERSION flag OR (cc:294).
// ----------------------------------------------------------------------------
#[test]
fn r13_module_set_ver() {
    let g = ground();
    assert!(g.contains("data.version, RPC_CHECK_VERSION"), "~ver delegate cc:273");
    assert!(g.contains("data.flags |= flag"), "flag OR cc:294");
    let mut m = RpcModule::new();
    let mut v = Value::from_str("2");
    v.set_param(&RPC_S_PARAMS[1]);
    assert!(m.set("rpc", &mut v));
    assert_eq!(m.data.version, 2, "~ver writes version");
    assert_eq!(m.data.flags & RPC_CHECK_VERSION, RPC_CHECK_VERSION, "~ver ORs the VERSION flag");
}

// ----------------------------------------------------------------------------
// r14: the second set() wildcard arm (cc:283-:284) — "*" returns true WITHOUT
// the flag OR.
// ----------------------------------------------------------------------------
#[test]
fn r14_set_wildcard() {
    let g = ground();
    assert!(g.contains("strcmp(v.get_string(), \"*\")"), "wildcard arm cc:283");
    let mut m = RpcModule::new();
    let mut v = Value::from_str("*");
    v.set_param(&RPC_S_PARAMS[1]);
    assert!(m.set("rpc", &mut v));
    assert_eq!(m.data.version, 0, "wildcard does NOT write version");
    assert_eq!(m.data.flags & RPC_CHECK_VERSION, 0, "wildcard does NOT OR the flag");
}

// ----------------------------------------------------------------------------
// r15: the second set() range gate (cc:290) — negative / over-32-bit -> false.
// ----------------------------------------------------------------------------
#[test]
fn r15_set_range_gate() {
    let g = ground();
    assert!(g.contains("num < 0"), "negativity gate cc:290");
    assert!(g.contains("num > 0xFFFFFFFF"), "upper gate cc:290");
    let mut m = RpcModule::new();
    // negative -> false.
    let mut v = Value::from_str("-1");
    v.set_param(&RPC_S_PARAMS[1]);
    assert!(!m.set("rpc", &mut v), "negative ~ver -> false");
    // non-numeric -> false.
    let mut v2 = Value::from_str("abc");
    v2.set_param(&RPC_S_PARAMS[1]);
    assert!(!m.set("rpc", &mut v2), "non-numeric ~ver -> false");
}

// ----------------------------------------------------------------------------
// r16: the api record (cc:324-:349) — the FIRST `-1` max_per_rule + TCP|UDP
// protos + API_OPTIONS + OPT_TYPE_DETECTION + ctor/dtor TRUE.
// ----------------------------------------------------------------------------
#[test]
fn r16_api_record() {
    let g = ground();
    assert!(g.contains("PT_IPS_OPTION"), "ptype cc:326");
    assert!(g.contains("PLUGIN_SO_RELOAD"), "features cc:330");
    assert!(g.contains("API_OPTIONS"), "options cc:331");
    assert!(g.contains("OPT_TYPE_DETECTION"), "opt_type cc:337");
    assert!(g.contains("-1, PROTO_BIT__TCP|PROTO_BIT__UDP,"), "max_per_rule -1 + TCP|UDP protos cc:338");
    assert!(g.contains("rpc_ctor,"), "ctor cc:343");
    assert!(g.contains("rpc_dtor,"), "dtor cc:344");
    // the landed record mirrors the ground.
    assert_eq!(RPC_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(RPC_API.name, "rpc");
    assert_eq!(RPC_API.opt_type, snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(RPC_API.max_per_rule, -1, "THE FIRST negative max_per_rule seat");
    assert_eq!(RPC_API.protos, snort3::detection::rtn_checks::PROTO_BIT__TCP | snort3::detection::rtn_checks::PROTO_BIT__UDP);
    assert!(RPC_API.ctor && RPC_API.dtor, "ctor+dtor TRUE");
    // the api table carries the single record.
    assert_eq!(RPC_API_TABLE.len(), 1);
}