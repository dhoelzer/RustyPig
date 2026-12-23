//! Row-49 parity twin: ips_flags.cc (434 L, md5
//! 5f9c7e5a37ac3dfd225dc8dc92010664) -> src/ips_options/ips_flags.rs.
//!
//! Reads the GROUND at runtime (std::fs::read_to_string of
//! /opt/data/snort3-src/src/ips_options/ips_flags.cc) and pins the landed
//! module against it. The row-49 laws pinned here:
//!   * TcpFlagCheckData (cc:55-:60) is the SIXTH landed STRUCT config —
//!     mode/tcp_flags/tcp_mask (rows 42/45/46/47/48 ipopts/ip_proto/
//!     isdataat/rpc/base64 first..fifth).
//!   * the eval (cc:112-:163) is the FIRST of the fleet to read the RAW
//!     p->ptrs.tcph->th_flags u8 seat (tcp.h :86) through the row-scoped
//!     FlagsEvalReadFace (the Packet/TcpHeader owners NOT landed — KNOWN
//!     DEVIATIONS :642). The ack :84-:88 leg read ack(), not th_flags.
//!   * the eval carries the cc:118 `if (!p->ptrs.tcph)` null gate.
//!   * hash (cc:81-:91) rides ONE mix pass (cc:87) + ONE finalize (cc:88),
//!     b = tcp_flags | (tcp_mask << 8) (cc:84), returning c=IpsOption::hash()
//!     (cc:90). NO mix_str.
//!   * operator== (cc:93-:110): the base name gate (cc:95) + the
//!     mode/tcp_flags/tcp_mask equality (cc:102-:104).
//!   * flags_parse_test (cc:169-:255) / flags_parse_mask (cc:257-:321): the
//!     letter cascades; the cc:245/cc:315 ParseError legs ride as presence
//!     cites with early return (the ParseError face is un-landed).
//!   * s_params (cc:327-:336): "~test_flags" + "~mask_flags" PT_STRING +
//!     PT_MAX sentinel.
//!   * FlagsModule (cc:341-:357): begin memsets the seat (cc:361); set()
//!     dispatches the two parse cascades (cc:367-:371); get_usage -> DETECT
//!     (cc:352-:353).
//!   * flags_api (cc:401-:424): PT_IPS_OPTION, PLUGIN_SO_RELOAD,
//!     OPT_TYPE_DETECTION, `-1, PROTO_BIT__TCP,` (cc:416 — the SECOND -1
//!     max_per_rule seat of the fleet after row 47 rpc).
//!
//! The ModuleVirt trait is deliberately NOT imported (the row-41 law:
//! importing a trait with a same-named default method hijacks m.begin()/
//! m.set() to the TRAIT default; the flags write seats ride the INHERENT
//! faces — the get_usage probe below reaches the trait method through a
//! local alias).
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{EvalStatus, PT_IPS_OPTION};
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_flags::{
    flags_ctor, flags_dtor, mod_ctor, mod_dtor, flags_parse_mask, flags_parse_test,
    FlagsEvalReadFace, FlagsModule, TcpFlagCheckData, TcpFlagOption, IPS_FLAGS_API_TABLE,
    FLAGS_API, FLAGS_S_HELP, FLAGS_S_NAME, FLAGS_S_PARAMS, M_ALL, M_ANY, M_NOT, M_NORMAL,
    PLUGIN_SO_RELOAD, R_ACK, R_CWR, R_ECE, R_FIN, R_PSH, R_RST, R_SYN, R_URG,
};
use snort3::codecs::codec_module::C_USAGE_DETECT;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_flags.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_flags.cc readable")
}

// ----------------------------------------------------------------------------
// r01: the ground names / s_name / s_help / s_params literals.
// ----------------------------------------------------------------------------
#[test]
fn r01_ground_names() {
    let g = ground();
    assert!(g.contains("#define s_name \"flags\""), "s_name literal cc:51");
    assert!(g.contains("rule option to test TCP control flags"), "s_help literal cc:338-:339");
    assert!(g.contains("\"~test_flags\""), "param name cc:329");
    assert!(g.contains("\"~mask_flags\""), "param name cc:332");
    assert!(g.contains("these flags are tested"), "param help cc:330");
    assert!(g.contains("these flags are don't cares"), "param help cc:333");
    // the landed consts mirror the ground literals.
    assert_eq!(FLAGS_S_NAME, "flags");
    assert_eq!(FLAGS_S_HELP, "rule option to test TCP control flags");
    assert_eq!(FLAGS_S_PARAMS.len(), 3);
    assert_eq!(FLAGS_S_PARAMS[0].name, Some("~test_flags"));
    assert_eq!(FLAGS_S_PARAMS[0].ptype, PtType::PtString);
    assert_eq!(FLAGS_S_PARAMS[1].name, Some("~mask_flags"));
    assert_eq!(FLAGS_S_PARAMS[1].ptype, PtType::PtString);
    assert_eq!(FLAGS_S_PARAMS[2].name, None);
    assert_eq!(FLAGS_S_PARAMS[2].ptype, PtType::PtMax);
}

// ----------------------------------------------------------------------------
// r02: the mode + flag-bit constants (cc:37-:49).
// ----------------------------------------------------------------------------
#[test]
fn r02_constants() {
    let g = ground();
    assert!(g.contains("#define M_NORMAL  0"), "M_NORMAL cc:37");
    assert!(g.contains("#define M_ALL     1"), "M_ALL cc:38");
    assert!(g.contains("#define M_ANY     2"), "M_ANY cc:39");
    assert!(g.contains("#define M_NOT     3"), "M_NOT cc:40");
    assert!(g.contains("#define R_FIN          0x01"), "R_FIN cc:42");
    assert!(g.contains("#define R_SYN          0x02"), "R_SYN cc:43");
    assert!(g.contains("#define R_RST          0x04"), "R_RST cc:44");
    assert!(g.contains("#define R_PSH          0x08"), "R_PSH cc:45");
    assert!(g.contains("#define R_ACK          0x10"), "R_ACK cc:46");
    assert!(g.contains("#define R_URG          0x20"), "R_URG cc:47");
    assert!(g.contains("#define R_ECE          0x40"), "R_ECE cc:48");
    assert!(g.contains("#define R_CWR          0x80"), "R_CWR cc:49");
    assert_eq!(M_NORMAL, 0);
    assert_eq!(M_ALL, 1);
    assert_eq!(M_ANY, 2);
    assert_eq!(M_NOT, 3);
    assert_eq!(R_FIN, 0x01);
    assert_eq!(R_SYN, 0x02);
    assert_eq!(R_RST, 0x04);
    assert_eq!(R_PSH, 0x08);
    assert_eq!(R_ACK, 0x10);
    assert_eq!(R_URG, 0x20);
    assert_eq!(R_ECE, 0x40);
    assert_eq!(R_CWR, 0x80);
}

// ----------------------------------------------------------------------------
// r03: the TcpFlagCheckData STRUCT config seat (cc:55-:60) — the SIXTH landed
// STRUCT config.
// ----------------------------------------------------------------------------
#[test]
fn r03_struct_config_seat() {
    let g = ground();
    assert!(g.contains("struct TcpFlagCheckData"), "struct decl cc:55");
    assert!(g.contains("uint8_t mode;"), "mode seat cc:57");
    assert!(g.contains("uint8_t tcp_flags;"), "tcp_flags seat cc:58");
    assert!(g.contains("uint8_t tcp_mask;"), "tcp_mask seat cc:59");
    // the landed seat mirrors the ground shape (Default == the cc:356/cc:361
    // zero face).
    let d = TcpFlagCheckData::default();
    assert_eq!(d.mode, 0);
    assert_eq!(d.tcp_flags, 0);
    assert_eq!(d.tcp_mask, 0);
    let d2 = TcpFlagCheckData { mode: M_ALL, tcp_flags: R_SYN | R_ACK, tcp_mask: R_FIN };
    assert_eq!(d2.mode, M_ALL);
    assert_eq!(d2.tcp_flags, R_SYN | R_ACK);
    assert_eq!(d2.tcp_mask, R_FIN);
}

// ----------------------------------------------------------------------------
// r04: hash (cc:81-:91) — the ONE-mix numeric mix returning c=IpsOption::hash().
// ----------------------------------------------------------------------------
#[test]
fn r04_hash() {
    let g = ground();
    assert!(g.contains("uint32_t a = config.mode;"), "a=mode cc:83");
    assert!(g.contains("uint32_t b = config.tcp_flags | (config.tcp_mask << 8);"), "b seat cc:84");
    assert!(g.contains("uint32_t c = IpsOption::hash();"), "c base hash cc:85");
    assert!(g.contains("mix(a,b,c);"), "mix cc:87");
    assert!(g.contains("finalize(a,b,c);"), "finalize cc:88");
    assert!(g.contains("return c;"), "return c cc:90");
    // the hash varies with the c seat — the mode seat varies the hash (a).
    let a = TcpFlagOption::new(TcpFlagCheckData { mode: M_NORMAL, tcp_flags: R_SYN, tcp_mask: 0 });
    let b = TcpFlagOption::new(TcpFlagCheckData { mode: M_ALL, tcp_flags: R_SYN, tcp_mask: 0 });
    assert_ne!(a.hash(), b.hash(), "mode seat varies the hash (a)");
    // and with the b seat (tcp_flags/tcp_mask).
    let c = TcpFlagOption::new(TcpFlagCheckData { mode: M_NORMAL, tcp_flags: R_SYN, tcp_mask: R_FIN });
    assert_ne!(a.hash(), c.hash(), "tcp_mask seat varies the hash (b)");
    // determinism.
    let a2 = TcpFlagOption::new(TcpFlagCheckData { mode: M_NORMAL, tcp_flags: R_SYN, tcp_mask: 0 });
    assert_eq!(a.hash(), a2.hash());
}

// ----------------------------------------------------------------------------
// r05: operator== (cc:93-:110) — the base name gate + compound equality.
// ----------------------------------------------------------------------------
#[test]
fn r05_option_eq() {
    let g = ground();
    assert!(g.contains("IpsOption::operator==(ips)"), "base gate cc:95");
    assert!(g.contains("left->mode == right->mode"), "mode eq cc:102");
    assert!(g.contains("left->tcp_flags == right->tcp_flags"), "tcp_flags eq cc:103");
    assert!(g.contains("left->tcp_mask == right->tcp_mask"), "tcp_mask eq cc:104");
    let cfg = TcpFlagCheckData { mode: M_ALL, tcp_flags: R_SYN, tcp_mask: R_FIN };
    let a = TcpFlagOption::new(cfg);
    assert!(a.option_eq(a.base(), &cfg), "identical config -> option_eq true");
    // differing tcp_flags -> unequal (the ground cc:103 compares tcp_flags).
    let cfg_diff = TcpFlagCheckData { mode: M_ALL, tcp_flags: R_ACK, tcp_mask: R_FIN };
    let d = TcpFlagOption::new(cfg_diff);
    assert!(!a.option_eq(d.base(), &cfg_diff), "differing tcp_flags -> option_eq false");
    // differing tcp_mask -> unequal (the ground cc:104 compares tcp_mask).
    let cfg_mask = TcpFlagCheckData { mode: M_ALL, tcp_flags: R_SYN, tcp_mask: R_RST };
    let f = TcpFlagOption::new(cfg_mask);
    assert!(!a.option_eq(f.base(), &cfg_mask), "differing tcp_mask -> option_eq false");
}

// ----------------------------------------------------------------------------
// r06: eval — the cc:118 `if (!p->ptrs.tcph)` null gate -> NO_MATCH.
// ----------------------------------------------------------------------------
#[test]
fn r06_eval_tcph_gate() {
    let g = ground();
    assert!(g.contains("if (!p->ptrs.tcph)"), "tcph null gate cc:118");
    // no TCP header -> NO_MATCH.
    let cfg = TcpFlagCheckData { mode: M_NORMAL, tcp_flags: R_SYN, tcp_mask: 0 };
    let opt = TcpFlagOption::new(cfg);
    let mut c = Cursor::default();
    let p = FlagsEvalReadFace { has_tcph: false, th_flags: 0 };
    let st = opt.eval(&mut c, &p);
    assert_eq!(st, EvalStatus::NoMatch, "!tcph -> NO_MATCH (cc:118-:119)");
}

// ----------------------------------------------------------------------------
// r07: eval M_NORMAL — exact match -> MATCH (cc:129-:134); mismatch ->
// NO_MATCH.
// ----------------------------------------------------------------------------
#[test]
fn r07_eval_m_normal() {
    let g = ground();
    assert!(g.contains("case M_NORMAL:"), "M_NORMAL arm cc:129");
    assert!(g.contains("if (flagptr->tcp_flags == tcp_flags)"), "exact eq cc:130");
    let cfg = TcpFlagCheckData { mode: M_NORMAL, tcp_flags: R_SYN | R_ACK, tcp_mask: 0 };
    let opt = TcpFlagOption::new(cfg);
    let mut c = Cursor::default();
    // exact -> MATCH.
    let p = FlagsEvalReadFace { has_tcph: true, th_flags: R_SYN | R_ACK };
    assert_eq!(opt.eval(&mut c, &p), EvalStatus::Match, "exact flags -> MATCH");
    // a superset -> NO_MATCH (M_NORMAL is exact).
    let p2 = FlagsEvalReadFace { has_tcph: true, th_flags: R_SYN | R_ACK | R_FIN };
    assert_eq!(opt.eval(&mut c, &p2), EvalStatus::NoMatch, "superset -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r08: eval M_ALL — every required flag set -> MATCH (cc:136-:142).
// ----------------------------------------------------------------------------
#[test]
fn r08_eval_m_all() {
    let g = ground();
    assert!(g.contains("case M_ALL:"), "M_ALL arm cc:136");
    assert!(g.contains("if ((flagptr->tcp_flags & tcp_flags) == flagptr->tcp_flags)"),
        "all-set eq cc:138");
    let cfg = TcpFlagCheckData { mode: M_ALL, tcp_flags: R_SYN | R_ACK, tcp_mask: 0 };
    let opt = TcpFlagOption::new(cfg);
    let mut c = Cursor::default();
    // superset -> MATCH (all required flags present).
    let p = FlagsEvalReadFace { has_tcph: true, th_flags: R_SYN | R_ACK | R_FIN };
    assert_eq!(opt.eval(&mut c, &p), EvalStatus::Match, "superset -> MATCH (M_ALL)");
    // missing one required -> NO_MATCH.
    let p2 = FlagsEvalReadFace { has_tcph: true, th_flags: R_SYN };
    assert_eq!(opt.eval(&mut c, &p2), EvalStatus::NoMatch, "missing flag -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r09: eval M_NOT — none of the flags set -> MATCH (cc:144-:149).
// ----------------------------------------------------------------------------
#[test]
fn r09_eval_m_not() {
    let g = ground();
    assert!(g.contains("case M_NOT:"), "M_NOT arm cc:144");
    assert!(g.contains("if ((flagptr->tcp_flags & tcp_flags) == 0)"), "none-set eq cc:145");
    let cfg = TcpFlagCheckData { mode: M_NOT, tcp_flags: R_SYN, tcp_mask: 0 };
    let opt = TcpFlagOption::new(cfg);
    let mut c = Cursor::default();
    // flag absent -> MATCH.
    let p = FlagsEvalReadFace { has_tcph: true, th_flags: R_ACK };
    assert_eq!(opt.eval(&mut c, &p), EvalStatus::Match, "flag absent -> MATCH (M_NOT)");
    // flag present -> NO_MATCH.
    let p2 = FlagsEvalReadFace { has_tcph: true, th_flags: R_SYN };
    assert_eq!(opt.eval(&mut c, &p2), EvalStatus::NoMatch, "flag present -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r10: eval M_ANY — any flag set -> MATCH (cc:151-:156).
// ----------------------------------------------------------------------------
#[test]
fn r10_eval_m_any() {
    let g = ground();
    assert!(g.contains("case M_ANY:"), "M_ANY arm cc:151");
    assert!(g.contains("if ((flagptr->tcp_flags & tcp_flags) != 0)"), "any-set ne cc:152");
    let cfg = TcpFlagCheckData { mode: M_ANY, tcp_flags: R_SYN | R_ACK, tcp_mask: 0 };
    let opt = TcpFlagOption::new(cfg);
    let mut c = Cursor::default();
    // one flag present -> MATCH.
    let p = FlagsEvalReadFace { has_tcph: true, th_flags: R_SYN };
    assert_eq!(opt.eval(&mut c, &p), EvalStatus::Match, "any flag -> MATCH (M_ANY)");
    // none present -> NO_MATCH.
    let p2 = FlagsEvalReadFace { has_tcph: true, th_flags: R_FIN };
    assert_eq!(opt.eval(&mut c, &p2), EvalStatus::NoMatch, "none -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r11: eval — the cc:125 mask leg `th_flags & (0xFF ^ tcp_mask)` strips the
// masked bits BEFORE the mode switch.
// ----------------------------------------------------------------------------
#[test]
fn r11_eval_mask_leg() {
    let g = ground();
    assert!(g.contains("uint8_t tcp_flags = p->ptrs.tcph->th_flags & (0xFF ^"),
        "mask leg cc:125");
    // M_NORMAL SYN, mask strips ACK: a SYN+ACK packet still matches because
    // the ACK bit is masked out.
    let cfg = TcpFlagCheckData { mode: M_NORMAL, tcp_flags: R_SYN, tcp_mask: R_ACK };
    let opt = TcpFlagOption::new(cfg);
    let mut c = Cursor::default();
    let p = FlagsEvalReadFace { has_tcph: true, th_flags: R_SYN | R_ACK };
    assert_eq!(opt.eval(&mut c, &p), EvalStatus::Match,
        "masked ACK bit ignored -> SYN-only match (cc:125)");
}

// ----------------------------------------------------------------------------
// r12: flags_parse_test — the letter cascade (cc:186-:230) + the '0' clear
// arm (cc:216-:218) + the THREE mode modifiers (cc:232-:243).
// ----------------------------------------------------------------------------
#[test]
fn r12_parse_test_cascade() {
    let g = ground();
    assert!(g.contains("idx->mode = M_NORMAL;"), "default mode cc:180");
    assert!(g.contains("idx->tcp_flags |= R_FIN;"), "FIN arm cc:188");
    assert!(g.contains("idx->tcp_flags |= R_CWR;"), "CWR arm cc:223");
    assert!(g.contains("idx->tcp_flags |= R_ECE;"), "ECE arm cc:229");
    assert!(g.contains("idx->tcp_flags = 0;"), "clear arm cc:217");
    assert!(g.contains("idx->mode = M_NOT;"), "M_NOT arm cc:234");
    assert!(g.contains("idx->mode = M_ANY;"), "M_ANY arm cc:238");
    assert!(g.contains("idx->mode = M_ALL;"), "M_ALL arm cc:242");
    // the letters OR into the seat.
    let mut d = TcpFlagCheckData::default();
    flags_parse_test("fsra", &mut d);
    assert_eq!(d.tcp_flags, R_FIN | R_SYN | R_RST | R_ACK);
    assert_eq!(d.mode, M_NORMAL, "default mode M_NORMAL");
    // the '0' clear arm wipes the seat.
    let mut d2 = TcpFlagCheckData { tcp_flags: 0xFF, ..Default::default() };
    flags_parse_test("0", &mut d2);
    assert_eq!(d2.tcp_flags, 0, "'0' clears the seat (cc:217)");
    // the mode modifiers.
    let mut d3 = TcpFlagCheckData::default();
    flags_parse_test("!sf", &mut d3);
    assert_eq!(d3.mode, M_NOT);
    let mut d4 = TcpFlagCheckData::default();
    flags_parse_test("*sf", &mut d4);
    assert_eq!(d4.mode, M_ANY);
    let mut d5 = TcpFlagCheckData::default();
    flags_parse_test("+sf", &mut d5);
    assert_eq!(d5.mode, M_ALL);
}

// ----------------------------------------------------------------------------
// r13: flags_parse_test — the bad-flag leg (cc:244-:250) keeps the flags
// accumulated up to the bad byte (the ground early-return posture).
// ----------------------------------------------------------------------------
#[test]
fn r13_parse_test_bad_flag() {
    let g = ground();
    assert!(g.contains("ParseError("), "ParseError throw cc:245");
    assert!(g.contains("bad TCP flag = '%c'"), "bad-flag message cc:246");
    assert!(g.contains("Valid options: UAPRSFCE"), "valid-options message cc:247");
    // a bad byte early-returns, keeping the prior letters.
    let mut d = TcpFlagCheckData::default();
    flags_parse_test("sf!", &mut d); // 'sf' valid, '!' sets M_NOT
    assert_eq!(d.tcp_flags, R_FIN | R_SYN);
    // an UNKNOWN byte ('x') is not a valid flag -> early return keeps prior.
    // "sfx": 's' ORs R_SYN, 'f' ORs R_FIN, then 'x' hits the bad-flag default
    // and early-returns -> the seat keeps R_FIN | R_SYN (left=3, the ground
    // early-return posture).
    let mut d2 = TcpFlagCheckData::default();
    flags_parse_test("sfx", &mut d2);
    assert_eq!(d2.tcp_flags, R_FIN | R_SYN, "bad byte 'x' early-returns, keeps prior letters");
    // a leading bad byte leaves the seat untouched (zero face).
    let mut d3 = TcpFlagCheckData::default();
    flags_parse_test("xsf", &mut d3);
    assert_eq!(d3.tcp_flags, 0, "leading bad byte -> seat untouched");
}

// ----------------------------------------------------------------------------
// r14: flags_parse_mask — the SAME cascade into tcp_mask, WITHOUT the '0'
// clear arm and WITHOUT the mode modifiers (cc:257-:321).
// ----------------------------------------------------------------------------
#[test]
fn r14_parse_mask() {
    let g = ground();
    assert!(g.contains("idx->tcp_mask |= R_FIN;"), "mask FIN arm cc:275");
    assert!(g.contains("idx->tcp_mask |= R_CWR;"), "mask CWR arm cc:306");
    assert!(g.contains("idx->tcp_mask |= R_ECE;"), "mask ECE arm cc:312");
    // the letters OR into tcp_mask.
    let mut d = TcpFlagCheckData::default();
    flags_parse_mask("fsr", &mut d);
    assert_eq!(d.tcp_mask, R_FIN | R_SYN | R_RST);
    // NO '0' clear arm in the mask cascade: '0' hits the bad-flag default.
    let mut d2 = TcpFlagCheckData { tcp_mask: 0xFF, ..Default::default() };
    flags_parse_mask("0", &mut d2);
    assert_eq!(d2.tcp_mask, 0xFF, "'0' has NO clear arm in the mask cascade");
    // NO mode modifiers in the mask cascade: '!' hits the bad-flag default.
    let mut d3 = TcpFlagCheckData::default();
    flags_parse_mask("!", &mut d3);
    assert_eq!(d3.mode, 0, "'!' has NO mode arm in the mask cascade");
}

// ----------------------------------------------------------------------------
// r15: module begin() resets the config seat (cc:359-:363) + set() dispatches
// the two parse cascades (cc:365-:374).
// ----------------------------------------------------------------------------
#[test]
fn r15_module_begin_set() {
    let g = ground();
    assert!(g.contains("memset(&data, 0, sizeof(data));"), "begin memset cc:361");
    assert!(g.contains("flags_parse_test(v."), "test dispatch cc:368");
    assert!(g.contains("flags_parse_mask(v."), "mask dispatch cc:371");
    let mut m = FlagsModule::new();
    // dirty the seat, then begin() must reset it.
    m.data.tcp_flags = 0xAB;
    m.data.mode = M_ALL;
    assert!(m.begin("flags", 0));
    assert_eq!(m.data.tcp_flags, 0, "begin resets tcp_flags");
    assert_eq!(m.data.mode, 0, "begin resets mode");
    // set() ~test_flags dispatches flags_parse_test.
    let mut v = Value::from_str("sa");
    v.set_param(&FLAGS_S_PARAMS[0]);
    assert!(m.set("flags", &mut v));
    assert_eq!(m.data.tcp_flags, R_SYN | R_ACK, "~test_flags writes tcp_flags");
    // set() ~mask_flags dispatches flags_parse_mask.
    let mut v2 = Value::from_str("fr");
    v2.set_param(&FLAGS_S_PARAMS[1]);
    assert!(m.set("flags", &mut v2));
    assert_eq!(m.data.tcp_mask, R_FIN | R_RST, "~mask_flags writes tcp_mask");
}

// ----------------------------------------------------------------------------
// r16: the flags_api record + the one-entry table. flags_api (cc:401-:424)
// opts DETECTION + `-1, PROTO_BIT__TCP,` (cc:416 — the SECOND -1 seat after
// row 47 rpc); the table carries the single record.
// ----------------------------------------------------------------------------
#[test]
fn r16_api_record() {
    let g = ground();
    assert!(g.contains("PT_IPS_OPTION"), "ptype cc:404");
    assert!(g.contains("PLUGIN_SO_RELOAD"), "features cc:408");
    assert!(g.contains("API_OPTIONS"), "options cc:409");
    assert!(g.contains("OPT_TYPE_DETECTION"), "opt_type cc:415");
    assert!(g.contains("-1, PROTO_BIT__TCP,"), "max_per_rule/protos cc:416");
    assert!(g.contains("flags_ctor,"), "ctor cc:421");
    assert!(g.contains("flags_dtor,"), "dtor cc:422");
    // the landed record mirrors the ground.
    assert_eq!(FLAGS_API.ptype, PT_IPS_OPTION);
    assert_eq!(FLAGS_API.name, FLAGS_S_NAME);
    assert_eq!(FLAGS_API.features, PLUGIN_SO_RELOAD);
    assert_eq!(FLAGS_API.opt_type,
        snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(FLAGS_API.max_per_rule, -1, "max_per_rule -1 (cc:416)");
    assert_eq!(FLAGS_API.protos, snort3::detection::rtn_checks::PROTO_BIT__TCP,
        "protos PROTO_BIT__TCP (cc:416)");
    assert!(FLAGS_API.ctor && FLAGS_API.dtor, "ctor+dtor TRUE");
    assert!(FLAGS_API.mod_ctor && FLAGS_API.mod_dtor, "mod_ctor+mod_dtor TRUE");
    // the api table carries the single record.
    assert_eq!(IPS_FLAGS_API_TABLE.len(), 1);
    // the flags_ctor copies the module's resolved data.
    let m = FlagsModule::new();
    let otn = std::rc::Rc::new(std::cell::RefCell::new(
        snort3::detection::treenodes::OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = flags_ctor(&m, &mut info).expect("flags_ctor -> Some");
    assert_eq!(opt.base().get_name(), FLAGS_S_NAME);
    // the mod_ctor face constructs the module.
    let _m2 = mod_ctor();
    mod_dtor(_m2);
    flags_dtor(opt);
    // get_usage -> DETECT (cc:352-:353), reached through the ModuleVirt
    // trait face WITHOUT importing the trait (the row-41 hijack law).
    assert_eq!(<FlagsModule as snort3::framework::module::ModuleVirt>::get_usage(&m),
        C_USAGE_DETECT);
}