//! Row-45 parity twin: ips_ip_proto.cc (306 L, md5
//! 5de3921374af03c15606f6b81d72f71e) -> src/ips_options/ips_ip_proto.rs.
//!
//! Reads the GROUND at runtime (std::fs::read_to_string of
//! /opt/data/snort3-src/src/ips_options/ips_ip_proto.cc) and pins the landed
//! module against it. The row-45 laws pinned here:
//!   * ip_proto is the IP-PROTOCOL-NUMBER body: config seat `IpProtoData`
//!     (cc:45-:49 — protocol u8 + comparison_flag u8), the SECOND landed
//!     STRUCT config (row 42 ipopts cc:38-:42 carried the FIRST).
//!   * eval (cc:103-:139) is the FIRST four-way COMPARISON switch of the
//!     fleet: EQUAL (cc:112) / NOT_EQUAL (cc:118) / GREATER_THAN (cc:124) /
//!     LESS_THAN (cc:130) over `p->get_ip_proto_next()` (cc:108), each
//!     returning MATCH on hit, NO_MATCH (cc:138) otherwise.
//!   * ip_proto_parse (cc:145-:200): the THREE-WAY prefix cascade (!/>/<,
//!     cc:150-:168) + the TWO-WAY numeric-or-name resolution (cc:171-:199 —
//!     isdigit -> SnortStrtoul base-10 + the cc:177 ERANGE/range gate, else
//!     -> getprotobyname + the cc:190 p_proto gate). Both ParseError legs
//!     (cc:179-:181 + cc:196-:197) ride as presence cites.
//!   * hash mixes the NUMERIC seats (cc:73-:83 — a=to_utype(protocol),
//!     b=comparison_flag, c=IpsOption::hash(); mix + finalize, NO mix_str —
//!     the ipopts cc:66-:76 seat shape).
//!   * operator== (cc:85-:101): the base name gate (cc:87) + the
//!     compound protocol/comparison_flag equality (cc:94-:95).
//!   * the api record: OPT_TYPE_DETECTION (cc:287) + `0, PROTO_BIT__IP,`
//!     (cc:288 — the FIRST non-zero PROTO_BIT__IP protos seat of the
//!     campaign), PLUGIN_SO_RELOAD (cc:280), ctor+dtor TRUE (cc:293-:294).
//!
//! The ModuleVirt trait is deliberately NOT imported (the row-41 law:
//! importing a trait with a same-named default method hijacks m.begin()/
//! m.set() to the TRAIT default; the ip_proto write seats ride the INHERENT
//! faces).
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{EvalStatus, OptionType};
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_ip_proto::{
    ip_proto_ctor, ip_proto_dtor, ip_proto_parse, mod_ctor, mod_dtor, getprotobyname,
    IP_PROTO_API, IP_PROTO_API_TABLE, IP_PROTO_S_HELP, IP_PROTO_S_NAME, IP_PROTO_S_PARAMS,
    NUM_IP_PROTOS, IpProtoData, IpProtoEvalReadFace, IpProtoModule, IpProtoOption,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/protocols/packet.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_ip_proto.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_ip_proto.cc readable")
}

// ----------------------------------------------------------------------------
// r01: the ground names / s_name / s_help / s_params literals.
// ----------------------------------------------------------------------------
#[test]
fn r01_ground_names() {
    let g = ground();
    assert!(g.contains("s_name \"ip_proto\""), "s_name literal cc:36");
    assert!(
        g.contains("rule option to check the IP protocol number"),
        "s_help literal cc:214-:215"
    );
    assert!(g.contains("\"~proto\""), "param name cc:208");
    assert!(g.contains("[!|>|<] name or number"), "param help cc:209");
    // the landed consts mirror the ground literals.
    assert_eq!(IP_PROTO_S_NAME, "ip_proto");
    assert_eq!(IP_PROTO_S_HELP, "rule option to check the IP protocol number");
    assert_eq!(IP_PROTO_S_PARAMS.len(), 2);
    assert_eq!(IP_PROTO_S_PARAMS[0].name, Some("~proto"));
    assert_eq!(IP_PROTO_S_PARAMS[0].ptype, PtType::PtString);
    assert_eq!(IP_PROTO_S_PARAMS[1].ptype, PtType::PtMax);
}

// ----------------------------------------------------------------------------
// r02: the four comparison flags (cc:40-:43).
// ----------------------------------------------------------------------------
#[test]
fn r02_comparison_flags() {
    let g = ground();
    assert!(g.contains("#define IP_PROTO__EQUAL         0"), "cc:40");
    assert!(g.contains("#define IP_PROTO__NOT_EQUAL     1"), "cc:41");
    assert!(g.contains("#define IP_PROTO__GREATER_THAN  2"), "cc:42");
    assert!(g.contains("#define IP_PROTO__LESS_THAN     3"), "cc:43");
    assert_eq!(snort3::ips_options::ips_ip_proto::IP_PROTO__EQUAL, 0);
    assert_eq!(snort3::ips_options::ips_ip_proto::IP_PROTO__NOT_EQUAL, 1);
    assert_eq!(snort3::ips_options::ips_ip_proto::IP_PROTO__GREATER_THAN, 2);
    assert_eq!(snort3::ips_options::ips_ip_proto::IP_PROTO__LESS_THAN, 3);
}

// ----------------------------------------------------------------------------
// r03: the IpProtoData STRUCT config seat (cc:45-:49) — the SECOND landed
// STRUCT config (row 42 ipopts cc:38-:42 carried the FIRST).
// ----------------------------------------------------------------------------
#[test]
fn r03_struct_config_seat() {
    let g = ground();
    assert!(g.contains("struct IpProtoData"), "struct decl cc:45");
    assert!(g.contains("IpProtocol protocol;"), "protocol seat cc:47");
    assert!(g.contains("uint8_t comparison_flag;"), "comparison_flag seat cc:48");
    // the landed seat mirrors the ground shape.
    let d = IpProtoData::default();
    assert_eq!(d.protocol, 0);
    assert_eq!(d.comparison_flag, 0);
    let d2 = IpProtoData { protocol: 6, comparison_flag: 1 };
    assert_eq!(d2.protocol, 6);
    assert_eq!(d2.comparison_flag, 1);
}

// ----------------------------------------------------------------------------
// r04: NUM_IP_PROTOS = 256 (packet.h :120) — the numeric bound the cc:177 +
// cc:190 gates ride.
// ----------------------------------------------------------------------------
#[test]
fn r04_num_ip_protos() {
    // the ground packet.h pins NUM_IP_PROTOS = 256.
    let ph = std::fs::read_to_string(ground_lit_1())
        .expect("ground packet.h readable");
    assert!(ph.contains("NUM_IP_PROTOS = 256"), "packet.h :120 NUM_IP_PROTOS=256");
    assert_eq!(NUM_IP_PROTOS, 256);
}

// ----------------------------------------------------------------------------
// r05: the eval — EQUAL arm (cc:112-:116).
// ----------------------------------------------------------------------------
#[test]
fn r05_eval_equal() {
    let g = ground();
    assert!(g.contains("case IP_PROTO__EQUAL:"), "EQUAL arm cc:112");
    // protocol == proto_next -> MATCH.
    let opt = IpProtoOption::new(IpProtoData { protocol: 6, comparison_flag: 0 });
    let mut c = Cursor::default();
    let face = IpProtoEvalReadFace { proto_next: 6 };
    assert_eq!(opt.eval(&mut c, &face), EvalStatus::Match);
    // protocol != proto_next -> NO_MATCH.
    let face2 = IpProtoEvalReadFace { proto_next: 17 };
    assert_eq!(opt.eval(&mut c, &face2), EvalStatus::NoMatch);
}

// ----------------------------------------------------------------------------
// r06: the eval — NOT_EQUAL arm (cc:118-:122).
// ----------------------------------------------------------------------------
#[test]
fn r06_eval_not_equal() {
    let g = ground();
    assert!(g.contains("case IP_PROTO__NOT_EQUAL:"), "NOT_EQUAL arm cc:118");
    let opt = IpProtoOption::new(IpProtoData { protocol: 6, comparison_flag: 1 });
    let mut c = Cursor::default();
    // protocol != proto_next -> MATCH.
    let face = IpProtoEvalReadFace { proto_next: 17 };
    assert_eq!(opt.eval(&mut c, &face), EvalStatus::Match);
    // protocol == proto_next -> NO_MATCH.
    let face2 = IpProtoEvalReadFace { proto_next: 6 };
    assert_eq!(opt.eval(&mut c, &face2), EvalStatus::NoMatch);
}

// ----------------------------------------------------------------------------
// r07: the eval — GREATER_THAN arm (cc:124-:128).
// ----------------------------------------------------------------------------
#[test]
fn r07_eval_greater_than() {
    let g = ground();
    assert!(g.contains("case IP_PROTO__GREATER_THAN:"), "GREATER_THAN arm cc:124");
    let opt = IpProtoOption::new(IpProtoData { protocol: 6, comparison_flag: 2 });
    let mut c = Cursor::default();
    // proto_next > protocol -> MATCH.
    let face = IpProtoEvalReadFace { proto_next: 17 };
    assert_eq!(opt.eval(&mut c, &face), EvalStatus::Match);
    // proto_next <= protocol -> NO_MATCH.
    let face2 = IpProtoEvalReadFace { proto_next: 6 };
    assert_eq!(opt.eval(&mut c, &face2), EvalStatus::NoMatch);
}

// ----------------------------------------------------------------------------
// r08: the eval — LESS_THAN arm (cc:130-:134).
// ----------------------------------------------------------------------------
#[test]
fn r08_eval_less_than() {
    let g = ground();
    assert!(g.contains("case IP_PROTO__LESS_THAN:"), "LESS_THAN arm cc:130");
    let opt = IpProtoOption::new(IpProtoData { protocol: 17, comparison_flag: 3 });
    let mut c = Cursor::default();
    // proto_next < protocol -> MATCH.
    let face = IpProtoEvalReadFace { proto_next: 6 };
    assert_eq!(opt.eval(&mut c, &face), EvalStatus::Match);
    // proto_next >= protocol -> NO_MATCH.
    let face2 = IpProtoEvalReadFace { proto_next: 17 };
    assert_eq!(opt.eval(&mut c, &face2), EvalStatus::NoMatch);
}

// ----------------------------------------------------------------------------
// r09: ip_proto_parse — the prefix cascade (cc:150-:168).
// ----------------------------------------------------------------------------
#[test]
fn r09_parse_prefix_cascade() {
    let g = ground();
    assert!(g.contains("if (*data == '!')"), "! arm cc:150");
    assert!(g.contains("else if (*data == '>')"), "> arm cc:155");
    assert!(g.contains("else if (*data == '<')"), "< arm cc:160");
    assert!(g.contains("ds_ptr->comparison_flag = IP_PROTO__EQUAL;"), "else EQUAL cc:166");
    // "!" -> NOT_EQUAL.
    let mut d = IpProtoData::default();
    ip_proto_parse("!6", &mut d);
    assert_eq!(d.comparison_flag, 1);
    assert_eq!(d.protocol, 6);
    // ">" -> GREATER_THAN.
    let mut d2 = IpProtoData::default();
    ip_proto_parse(">6", &mut d2);
    assert_eq!(d2.comparison_flag, 2);
    assert_eq!(d2.protocol, 6);
    // "<" -> LESS_THAN.
    let mut d3 = IpProtoData::default();
    ip_proto_parse("<6", &mut d3);
    assert_eq!(d3.comparison_flag, 3);
    assert_eq!(d3.protocol, 6);
    // bare -> EQUAL.
    let mut d4 = IpProtoData::default();
    ip_proto_parse("6", &mut d4);
    assert_eq!(d4.comparison_flag, 0);
    assert_eq!(d4.protocol, 6);
}

// ----------------------------------------------------------------------------
// r10: ip_proto_parse — the numeric resolution (cc:171-:185).
// ----------------------------------------------------------------------------
#[test]
fn r10_parse_numeric() {
    let g = ground();
    assert!(g.contains("isdigit((int)*data)"), "isdigit gate cc:171");
    assert!(g.contains("SnortStrtoul(data, &endptr, 10)"), "SnortStrtoul base-10 cc:176");
    assert!(g.contains("(errno == ERANGE)"), "ERANGE gate cc:177");
    assert!(g.contains("NUM_IP_PROTOS"), "range gate cc:177");
    // "6" -> protocol 6.
    let mut d = IpProtoData::default();
    ip_proto_parse("6", &mut d);
    assert_eq!(d.protocol, 6);
    // "255" -> protocol 255 (the NUM_IP_PROTOS bound).
    let mut d2 = IpProtoData::default();
    ip_proto_parse("255", &mut d2);
    assert_eq!(d2.protocol, 255);
    // "256" -> range gate rejects (protocol stays 0).
    let mut d3 = IpProtoData::default();
    ip_proto_parse("256", &mut d3);
    assert_eq!(d3.protocol, 0);
    // leading spaces skipped (cc:147-:148).
    let mut d4 = IpProtoData::default();
    ip_proto_parse("  6", &mut d4);
    assert_eq!(d4.protocol, 6);
}

// ----------------------------------------------------------------------------
// r11: ip_proto_parse — the name resolution (cc:186-:199). The proto-name
// provider now rides the REAL libc face (libc::getprotobyname), so a
// resolvable name ("tcp" -> 6) resolves and an unresolvable name falls to
// the ParseError arm (protocol stays at its current value).
// ----------------------------------------------------------------------------
#[test]
fn r11_parse_name() {
    let g = ground();
    assert!(g.contains("getprotobyname(data)"), "getprotobyname call cc:188");
    assert!(g.contains("pt->p_proto"), "p_proto gate cc:190");
    // the provider resolves through libc::getprotobyname (tcp -> 6).
    assert_eq!(getprotobyname("tcp"), Some(6));
    // a resolvable name -> protocol 6 (cc:192 `ds_ptr->protocol =
    // (IpProtocol)pt->p_proto;`).
    let mut d = IpProtoData::default();
    ip_proto_parse("tcp", &mut d);
    assert_eq!(d.protocol, 6);
}

// ----------------------------------------------------------------------------
// r11b: an unresolvable name -> None + the ParseError arm (protocol stays 0).
// ----------------------------------------------------------------------------
#[test]
fn r11b_parse_name_unresolvable() {
    assert!(
        getprotobyname("zzz_bogus_proto_xyz").is_none(),
        "a name absent from /etc/protocols must not resolve"
    );
    let mut d = IpProtoData::default();
    ip_proto_parse("zzz_bogus_proto_xyz", &mut d);
    assert_eq!(d.protocol, 0);
}

// ----------------------------------------------------------------------------
// r12: the option ctor + get_data (cc:54-:63).
// ----------------------------------------------------------------------------
#[test]
fn r12_option_ctor() {
    let g = ground();
    assert!(g.contains("IpProtoOption(const IpProtoData& c)"), "ctor cc:54");
    assert!(g.contains("IpsOption(s_name), config(c)"), "base+config init cc:54");
    assert!(g.contains("IpProtoData* get_data()"), "get_data cc:62");
    let cfg = IpProtoData { protocol: 17, comparison_flag: 2 };
    let opt = IpProtoOption::new(cfg);
    assert_eq!(opt.get_data().protocol, 17);
    assert_eq!(opt.get_data().comparison_flag, 2);
    assert_eq!(opt.base().get_name(), "ip_proto");
    assert_eq!(opt.base().get_type(), OptionType::Other);
}

// ----------------------------------------------------------------------------
// r13: the hash (cc:73-:83) — the NUMERIC mix seat (NO mix_str).
// ----------------------------------------------------------------------------
#[test]
fn r13_hash() {
    let g = ground();
    assert!(g.contains("uint32_t a = to_utype(config.protocol)"), "a=protocol cc:75");
    assert!(g.contains("uint32_t b = config.comparison_flag"), "b=comparison_flag cc:76");
    assert!(g.contains("uint32_t c = IpsOption::hash()"), "c=base hash cc:77");
    assert!(g.contains("mix(a,b,c)"), "mix cc:79");
    assert!(g.contains("finalize(a,b,c)"), "finalize cc:80");
    // the hash is deterministic + config-sensitive.
    let o1 = IpProtoOption::new(IpProtoData { protocol: 6, comparison_flag: 0 });
    let o2 = IpProtoOption::new(IpProtoData { protocol: 6, comparison_flag: 0 });
    let o3 = IpProtoOption::new(IpProtoData { protocol: 17, comparison_flag: 0 });
    assert_eq!(o1.hash(), o2.hash());
    assert_ne!(o1.hash(), o3.hash());
}

// ----------------------------------------------------------------------------
// r14: the operator== (cc:85-:101) — the base name gate + the compound seat.
// ----------------------------------------------------------------------------
#[test]
fn r14_option_eq() {
    let g = ground();
    assert!(g.contains("!IpsOption::operator==(ips)"), "base name gate cc:87");
    assert!(g.contains("left->protocol == right->protocol"), "protocol cmp cc:94");
    assert!(g.contains("left->comparison_flag == right->comparison_flag"), "flag cmp cc:95");
    let o1 = IpProtoOption::new(IpProtoData { protocol: 6, comparison_flag: 0 });
    let o2 = IpProtoOption::new(IpProtoData { protocol: 6, comparison_flag: 0 });
    let o3 = IpProtoOption::new(IpProtoData { protocol: 17, comparison_flag: 0 });
    assert!(o1.option_eq(o2.base(), o2.get_data()));
    assert!(!o1.option_eq(o3.base(), o3.get_data()));
}

// ----------------------------------------------------------------------------
// r15: the module begin/set + the ip_proto_ctor copy (cc:235-:246, cc:262-:266).
// ----------------------------------------------------------------------------
#[test]
fn r15_module_set() {
    let g = ground();
    assert!(g.contains("memset(&data, 0, sizeof(data))"), "begin memset cc:237");
    assert!(g.contains("assert(v.is(\"~proto\"))"), "set assert cc:243");
    assert!(g.contains("ip_proto_parse(v.get_string(), &data)"), "set parse cc:244");
    // begin resets the seat.
    let mut m = IpProtoModule::new();
    m.data = IpProtoData { protocol: 6, comparison_flag: 1 };
    assert!(m.begin("", 0));
    assert_eq!(m.data.protocol, 0);
    assert_eq!(m.data.comparison_flag, 0);
    // set rides the parse cascade.
    let mut m2 = IpProtoModule::new();
    let mut v = Value::from_str(">6");
    assert!(m2.set("", &mut v));
    assert_eq!(m2.data.protocol, 6);
    assert_eq!(m2.data.comparison_flag, 2);
    // the option ctor copies the module seat (cc:265, NO null gate).
    let opt = ip_proto_ctor(&m2);
    assert_eq!(opt.get_data().protocol, 6);
    assert_eq!(opt.get_data().comparison_flag, 2);
}

// ----------------------------------------------------------------------------
// r16: the api record (cc:273-:296) — OPT_TYPE_DETECTION + `0, PROTO_BIT__IP,`.
// ----------------------------------------------------------------------------
#[test]
fn r16_api_record() {
    let g = ground();
    assert!(g.contains("OPT_TYPE_DETECTION"), "opt_type cc:287");
    assert!(g.contains("0, PROTO_BIT__IP,"), "max_per_rule 0 + protos PROTO_BIT__IP cc:288");
    assert!(g.contains("PLUGIN_SO_RELOAD"), "features cc:280");
    assert!(g.contains("ip_proto_ctor"), "ctor cc:293");
    assert!(g.contains("ip_proto_dtor"), "dtor cc:294");
    assert_eq!(IP_PROTO_API.name, "ip_proto");
    assert_eq!(IP_PROTO_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(IP_PROTO_API.max_per_rule, 0);
    assert_eq!(IP_PROTO_API.protos, snort3::detection::rtn_checks::PROTO_BIT__IP);
    assert!(IP_PROTO_API.ctor);
    assert!(IP_PROTO_API.dtor);
    // the export table (cc:298-:306).
    assert_eq!(IP_PROTO_API_TABLE.len(), 1);
    assert_eq!(IP_PROTO_API_TABLE[0].name, "ip_proto");
    // ctors/dtors ride their presence slots.
    let m = mod_ctor();
    assert_eq!(m.base().get_name().unwrap_or(""), "ip_proto");
    mod_dtor(m);
    let opt = IpProtoOption::new(IpProtoData::default());
    ip_proto_dtor(opt);
}