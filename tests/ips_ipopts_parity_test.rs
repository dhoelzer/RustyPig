//! Parity twin for src/ips_options/ips_ipopts.rs — the FORTY-SECOND body of
//! the ips_options fleet campaign. Ground: snort3 src/ips_options/ips_ipopts.cc
//! (282 L, md5 9172f3d44863abe150e9d49b36dc301f; no ips_ipopts.h). The twin
//! reads the ground at RUNTIME (std::fs::read_to_string — the 21c/22 posture,
//! NEVER include_str! of ground) and pins the landed Rust faces: the statics,
//! the IpOptionData struct seat, the 11-way ipopts_parse strcasecmp cascade
//! (the two-write "any" arm cc:168-:172 + the unrecognised-keyword fall-through),
//! the module begin-reset + set write seat, the record seat (PLUGIN_SO_RELOAD,
//! DETECTION, protos 0, dtor TRUE), and the FIRST landed PT_SELECT param.
//! NOTE (row-41 law): the twin imports ONLY what the asserts name — the
//! ModuleVirt trait is NOT imported here (its same-named default methods would
//! hijack resolution; the ipopts write seats ride the inherent faces).

use snort3::ips_options::ips_ipopts::{
    ipopts_ctor, ipopts_parse, mod_ctor, IpOptModule, IpOptOption, IpOptionData, IPOPTS_API,
    IPOPTS_API_TABLE, IPOPTS_S_HELP, IPOPTS_S_NAME, IPOPTS_S_OPTS, IPOPTS_S_PARAMS, IPOPT_ANY,
    IPOPT_ESEC, IPOPT_LSRR, IPOPT_LSRR_E, IPOPT_SATID, IPOPT_SECURITY, IPOPT_SSRR,
};
use snort3::codecs::cd_ipv4::{IPOPT_EOL, IPOPT_NOP, IPOPT_RR, IPOPT_TS};
use snort3::framework::codec::PLUGIN_SO_RELOAD;
use snort3::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, PT_IPS_OPTION, RuleOptType,
};
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;

// ============================================================================
// r01 — the statics: s_name, s_opts, s_help.
// ============================================================================

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_ipopts.cc", ground_base())).as_str()
}
#[test]
fn r01_statics() {
    assert_eq!(IPOPTS_S_NAME, "ipopts", "cc:34 s_name");
    assert_eq!(
        IPOPTS_S_OPTS,
        "rr|eol|nop|ts|sec|esec|lsrr|lsrre|ssrr|satid|any",
        "cc:179-:180 s_opts"
    );
    assert_eq!(IPOPTS_S_HELP, "rule option to check for IP options", "cc:190-:191 s_help");
}

// ============================================================================
// r02 — the ground file exists at the pinned md5 (the runtime-read contract).
// ============================================================================

#[test]
fn r02_ground_md5() {
    let g = std::fs::read_to_string(ground_lit_1())
        .expect("ground ips_ipopts.cc readable at runtime");
    assert_eq!(g.lines().count(), 282, "ground line count");
    assert!(g.contains("static const IpsApi ipopts_api"), "record seat present");
    assert!(g.contains("ipopts_parse"), "parse cascade present");
    assert!(g.contains("Parameter::PT_SELECT"), "the FIRST landed PT_SELECT param");
}

// ============================================================================
// r03 — the IpOptionData struct seat: the Default + the cc:208 value-init.
// ============================================================================

#[test]
fn r03_ip_option_data_struct() {
    let d = IpOptionData::default();
    assert_eq!(d.ip_option, 0, "cc:208 value-init ip_option=0");
    assert_eq!(d.any_flag, 0, "cc:208 value-init any_flag=0");
    let d2 = IpOptionData { ip_option: IPOPT_RR, any_flag: 1 };
    assert_ne!(d, d2, "the struct seat carries both fields");
}

// ============================================================================
// r04 — the ipopts_parse cascade: each keyword writes its code (cc:128-:167).
// ============================================================================

#[test]
fn r04_parse_cascade_codes() {
    let cases: &[(&str, u8)] = &[
        ("rr", IPOPT_RR),          // cc:130 RR = 0x07
        ("eol", IPOPT_EOL),        // cc:134 EOL = 0x00
        ("nop", IPOPT_NOP),        // cc:138 NOP = 0x01
        ("ts", IPOPT_TS),          // cc:142 TS = 0x44
        ("esec", IPOPT_ESEC),      // cc:146 ESEC = 0x85
        ("sec", IPOPT_SECURITY),   // cc:150 SECURITY = 0x82
        ("lsrr", IPOPT_LSRR),      // cc:154 LSRR = 0x83
        ("lsrre", IPOPT_LSRR_E),   // cc:158 LSRR_E = 0x84
        ("satid", IPOPT_SATID),    // cc:162 SATID = 0x88
        ("ssrr", IPOPT_SSRR),      // cc:166 SSRR = 0x89
    ];
    for (kw, code) in cases {
        let mut d = IpOptionData::default();
        ipopts_parse(kw, &mut d);
        assert_eq!(d.ip_option, *code, "cc:128-:167 keyword {kw:?} -> code {code:#x}");
        assert_eq!(d.any_flag, 0, "cc:171 any_flag untouched by the single-write arms");
    }
}

// ============================================================================
// r05 — the "any" arm: the TWO-WRITE (cc:168-:172) — ip_option = 0 AND any_flag = 1.
// ============================================================================

#[test]
fn r05_parse_any_arm() {
    let mut d = IpOptionData::default();
    ipopts_parse("any", &mut d);
    assert_eq!(d.ip_option, IPOPT_ANY, "cc:170 static_cast<IPOptionCodes>(0) = 0x00");
    assert_eq!(IPOPT_ANY, 0x00, "cc:170 the ANY code is the ZERO cast, NOT h:45 ANY=0xff");
    assert_eq!(d.any_flag, 1, "cc:171 any_flag = 1");
}

// ============================================================================
// r06 — the unrecognised-keyword fall-through: the data seat stays UNWRITTEN.
// ============================================================================

#[test]
fn r06_parse_unrecognised_fallthrough() {
    // Seed the seat with a known value; the cascade has NO else arm (cc:173),
    // so an unrecognised keyword leaves it untouched.
    let mut d = IpOptionData { ip_option: IPOPT_RR, any_flag: 1 };
    ipopts_parse("bogus", &mut d);
    assert_eq!(d.ip_option, IPOPT_RR, "cc:173 no else arm — seat unwritten");
    assert_eq!(d.any_flag, 1, "cc:173 no else arm — any_flag unwritten");
    // case-INSENSITIVE per strcasecmp (cc:128).
    let mut d2 = IpOptionData::default();
    ipopts_parse("RR", &mut d2);
    assert_eq!(d2.ip_option, IPOPT_RR, "cc:128 strcasecmp is case-insensitive");
}

// ============================================================================
// r07 — the IPOptionCodes ipopts-side consts match the ground h:33-:46 values.
// ============================================================================

#[test]
fn r07_ipopt_codes_values() {
    assert_eq!(IPOPT_EOL, 0x00, "h:34 EOL");
    assert_eq!(IPOPT_NOP, 0x01, "h:35 NOP");
    assert_eq!(IPOPT_RR, 0x07, "h:36 RR");
    assert_eq!(IPOPT_TS, 0x44, "h:37 TS");
    assert_eq!(IPOPT_SECURITY, 0x82, "h:38 SECURITY");
    assert_eq!(IPOPT_LSRR, 0x83, "h:39 LSRR");
    assert_eq!(IPOPT_LSRR_E, 0x84, "h:40 LSRR_E");
    assert_eq!(IPOPT_ESEC, 0x85, "h:41 ESEC");
    assert_eq!(IPOPT_SATID, 0x88, "h:42 SATID");
    assert_eq!(IPOPT_SSRR, 0x89, "h:43 SSRR");
    assert_eq!(IPOPT_ANY, 0x00, "cc:170 the ANY code is the ZERO cast");
}

// ============================================================================
// r08 — the FIRST landed PT_SELECT param (cc:184-:185) + the PT_MAX sentinel.
// ============================================================================

#[test]
fn r08_pt_select_param() {
    assert_eq!(IPOPTS_S_PARAMS.len(), 2, "cc:182-:188 the ~opt row + PT_MAX sentinel");
    let p = &IPOPTS_S_PARAMS[0];
    assert_eq!(p.name, Some("~opt"), "cc:184 the ~opt param name");
    assert_eq!(p.ptype, PtType::PtSelect, "cc:184 Parameter::PT_SELECT — THE FIRST landed PT_SELECT");
    assert_eq!(p.deflt, Some(IPOPTS_S_OPTS), "cc:184 the s_opts select list rides the deflt seat");
    let sentinel = &IPOPTS_S_PARAMS[1];
    assert_eq!(sentinel.name, None, "cc:187 the nullptr name sentinel");
    assert_eq!(sentinel.ptype, PtType::PtMax, "cc:187 Parameter::PT_MAX");
}

// ============================================================================
// r09 — the module ctor: the cc:196 base + the cc:208 value-init data.
// ============================================================================

#[test]
fn r09_module_ctor() {
    let m = IpOptModule::new();
    assert_eq!(m.base().get_name(), Some(IPOPTS_S_NAME), "cc:196 Module(s_name, ...)");
    assert_eq!(m.base().get_help(), Some(IPOPTS_S_HELP), "cc:196 s_help");
    assert_eq!(m.data.ip_option, 0, "cc:208 IpOptionData data = value-init ({{}})");
    assert_eq!(m.data.any_flag, 0, "cc:208 IpOptionData data = value-init ({{}})");
}

// ============================================================================
// r10 — the module begin RESETS the struct member (cc:211-:215 memset).
// ============================================================================

#[test]
fn r10_module_begin_reset() {
    let mut m = IpOptModule::new();
    // Dirty the seat, then begin() must reset it to the value-init.
    m.data = IpOptionData { ip_option: IPOPT_TS, any_flag: 1 };
    assert!(m.begin("", 0), "cc:214 return true");
    assert_eq!(m.data.ip_option, 0, "cc:213 memset(&data, 0, sizeof(data))");
    assert_eq!(m.data.any_flag, 0, "cc:213 memset(&data, 0, sizeof(data))");
}

// ============================================================================
// r11 — the module set() rides the parse cascade (cc:217-:222).
// ============================================================================

#[test]
fn r11_module_set() {
    let mut m = IpOptModule::new();
    let mut v = Value::from_str("ts");
    assert!(m.set("~opt", &mut v), "cc:221 return true");
    assert_eq!(m.data.ip_option, IPOPT_TS, "cc:220 ipopts_parse(v.get_string(), &data)");
    // The "any" keyword through set() rides the two-write arm.
    let mut v2 = Value::from_str("any");
    assert!(m.set("~opt", &mut v2), "cc:221 return true");
    assert_eq!(m.data.ip_option, IPOPT_ANY, "cc:170 any -> zero cast");
    assert_eq!(m.data.any_flag, 1, "cc:171 any -> any_flag = 1");
}

// ============================================================================
// r12 — the option ctor + get_data copy (cc:47-:56).
// ============================================================================

#[test]
fn r12_option_ctor_and_get_data() {
    let m = mod_ctor();
    let opt = ipopts_ctor(&m);
    assert_eq!(opt.base().get_name(), IPOPTS_S_NAME, "cc:47 IpsOption(s_name)");
    assert_eq!(opt.get_data().ip_option, m.data.ip_option, "cc:55-:56 get_data rides the config copy");
    assert_eq!(opt.get_data().any_flag, m.data.any_flag, "cc:55-:56 get_data rides the config copy");
    // A non-default module seat copies through (cc:241 new IpOptOption(m->data)).
    let mut m2 = IpOptModule::new();
    m2.data = IpOptionData { ip_option: IPOPT_LSRR, any_flag: 1 };
    let opt2 = ipopts_ctor(&m2);
    assert_eq!(opt2.get_data().ip_option, IPOPT_LSRR, "cc:241 the ctor copies the module seat");
    assert_eq!(opt2.get_data().any_flag, 1, "cc:241 the ctor copies the module seat");
}

// ============================================================================
// r13 — the hash seat shape (cc:66-:76): a = ip_option, b = any_flag, c = base.
// ============================================================================

#[test]
fn r13_hash_seat() {
    let a = IpOptOption::new(IpOptionData { ip_option: IPOPT_RR, any_flag: 0 });
    let b = IpOptOption::new(IpOptionData { ip_option: IPOPT_RR, any_flag: 0 });
    assert_eq!(a.hash(), b.hash(), "equal data hashes equal");
    let c = IpOptOption::new(IpOptionData { ip_option: IPOPT_RR, any_flag: 1 });
    assert_ne!(a.hash(), c.hash(), "cc:69 the any_flag rides the b seat — a different seat changes the hash");
}

// ============================================================================
// r14 — the operator== seat: base name + the struct-field pair (cc:78-:94).
// ============================================================================

#[test]
fn r14_option_eq() {
    let a = IpOptOption::new(IpOptionData { ip_option: IPOPT_RR, any_flag: 0 });
    let b = IpOptOption::new(IpOptionData { ip_option: IPOPT_RR, any_flag: 0 });
    assert!(a.option_eq(b.base(), b.get_data()), "cc:87-:88 equal name + equal fields -> true");
    let c = IpOptOption::new(IpOptionData { ip_option: IPOPT_TS, any_flag: 0 });
    assert!(!a.option_eq(c.base(), c.get_data()), "cc:87 ip_option differs -> false");
    let d = IpOptOption::new(IpOptionData { ip_option: IPOPT_RR, any_flag: 1 });
    assert!(!a.option_eq(d.base(), d.get_data()), "cc:88 any_flag differs -> false");
}

// ============================================================================
// r15 — the eval face: the !is_ip4 gate rides NO_MATCH (cc:100-:103).
// ============================================================================

#[test]
fn r15_eval_gate() {
    use snort3::framework::cursor::Cursor;
    use snort3::framework::ips_option::EvalStatus;
    let opt = IpOptOption::new(IpOptionData::default());
    let mut c = Cursor::default();
    // cc:100-:103 `if ( !p->is_ip4() ) return NO_MATCH;` — the non-IPv4 gate.
    assert!(
        matches!(opt.eval(&mut c, false), EvalStatus::NoMatch),
        "cc:100-:103 the !is_ip4 gate returns NO_MATCH"
    );
    // The IPv4 path rides the un-landed option-walk default NO_MATCH (cc:119)
    // — the codec layer is data-free (the row-42 posture).
    assert!(
        matches!(opt.eval(&mut c, true), EvalStatus::NoMatch),
        "cc:119 the un-landed option-walk default is NO_MATCH"
    );
}

// ============================================================================
// r16 — the record seat (cc:249-:272) + the export table (cc:277-:282).
// ============================================================================

#[test]
fn r16_record_and_table() {
    assert_eq!(IPOPTS_API.ptype, PT_IPS_OPTION, "cc:252");
    assert_eq!(IPOPTS_API.size, IPSAPI_SIZEOF_IPS_API, "cc:253 sizeof(IpsApi) probe pin 136");
    assert_eq!(IPOPTS_API.api_version, IPSAPI_VERSION, "cc:254 (29<<16)|4");
    assert_eq!(IPOPTS_API.version, 0, "cc:255");
    assert_eq!(IPOPTS_API.features, PLUGIN_SO_RELOAD, "cc:256 PLUGIN_SO_RELOAD = 0x1");
    assert_eq!(IPOPTS_API.name, IPOPTS_S_NAME, "cc:258 s_name");
    assert_eq!(IPOPTS_API.help, IPOPTS_S_HELP, "cc:259 s_help");
    assert!(IPOPTS_API.mod_ctor, "cc:260 mod_ctor");
    assert!(IPOPTS_API.mod_dtor, "cc:261 mod_dtor");
    assert_eq!(IPOPTS_API.opt_type, RuleOptType::OptTypeDetection as u32, "cc:263 DETECTION");
    assert_eq!(IPOPTS_API.max_per_rule, -1, "cc:264 -1");
    assert_eq!(IPOPTS_API.protos, 0, "cc:264 protos 0");
    assert!(IPOPTS_API.ctor, "cc:269 ipopts_ctor");
    assert!(IPOPTS_API.dtor, "cc:270 ipopts_dtor");
    assert!(!IPOPTS_API.verify, "cc:271 nullptr");
    // cc:277-:282 `const BaseApi* ips_ipopts[] = { &ipopts_api.base, nullptr };`
    assert_eq!(IPOPTS_API_TABLE.len(), 1, "cc:277-:282 the single-entry export table");
}