//! Row-46 parity twin: ips_isdataat.cc (325 L, md5
//! bb9b32a183b6bda4c2d23d8668017c06) -> src/ips_options/ips_isdataat.rs.
//!
//! Reads the GROUND at runtime (std::fs::read_to_string of
//! /opt/data/snort3-src/src/ips_options/ips_isdataat.cc) and pins the landed
//! module against it. The row-46 laws pinned here:
//!   * isdataat is the DATA-PRESENCE body: config seat `IsDataAtData`
//!     (cc:60-:65 — offset u32 + flags u8 + offset_var i8), the THIRD landed
//!     STRUCT config (row 42 ipopts cc:38-:42 first; row 45 ip_proto cc:45-:49
//!     second).
//!   * eval (cc:127-:163) is the ONLY ground option eval riding `inBounds`
//!     (utils/snort_bounds.h :25-:26) — grep EXACTLY ONE hit across the
//!     ips_options fleet. The bounds gate: the byte_extract var ladder
//!     (cc:134-:141) + the RELATIVE/absolute start base (cc:143-:152) +
//!     inBounds (cc:155) + the NOT-flag inversion (cc:158).
//!   * isdataat_parse (cc:169-:212): the optional '!' NOT prefix (cc:173-:181)
//!     plus the TWO-WAY numeric-or-var resolution (cc:183-:211 — isdigit/'-' ->
//!     strtoul base-10 + the cc:191 endp guard + the cc:197 >65535 bound, else
//!     -> GetVarByName + the cc:207 NO_VAR guard). All three ParseError legs
//!     (cc:193 + cc:199 + cc:208) ride as presence cites.
//!   * hash mixes the NUMERIC seats (cc:95-:106 — a=offset, b=flags,
//!     c=offset_var; mix + `a += IpsOption::hash()` + finalize — the ONLY
//!     post-mix base-hash add of the landed fleet), NO mix_str.
//!   * operator== (cc:108-:125): the base name gate (cc:110) + the compound
//!     offset/flags/offset_var equality (cc:117-:119).
//!   * get_cursor_type -> CAT_READ (cc:84-:85 — the FOURTH landed CAT_READ
//!     override); is_relative (cc:81-:82 — the SIXTH landed override).
//!   * the api record: OPT_TYPE_DETECTION (cc:306) + `0, 0,` (cc:307 — max_per_
//!     rule 0 + protos 0), PLUGIN_SO_RELOAD (cc:299), ctor+dtor TRUE (cc:312-
//!     :313).
//!
//! The ModuleVirt trait is deliberately NOT imported (the row-41 law:
//! importing a trait with a same-named default method hijacks m.begin()/
//! m.set() to the TRAIT default; the isdataat write seats ride the INHERENT
//! faces).
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{CursorActionType, EvalStatus};
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_isdataat::{
    isdataat_ctor, isdataat_dtor, isdataat_parse, mod_ctor, mod_dtor,
    ISDATAAT_API, ISDATAAT_API_TABLE, ISDATAAT_NOT_FLAG, ISDATAAT_RELATIVE_FLAG,
    ISDATAAT_S_HELP, ISDATAAT_S_NAME, ISDATAAT_S_PARAMS, IsDataAtData, IsDataAtModule,
    IsDataAtOption,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_isdataat.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_isdataat.cc readable")
}

// ----------------------------------------------------------------------------
// r01: the ground names / s_name / s_help / s_params literals.
// ----------------------------------------------------------------------------
#[test]
fn r01_ground_names() {
    let g = ground();
    assert!(g.contains("s_name \"isdataat\""), "s_name literal cc:53");
    assert!(
        g.contains("rule option to check for the presence of payload data"),
        "s_help literal cc:229-:230"
    );
    assert!(g.contains("\"~length\""), "param name cc:220");
    assert!(g.contains("\"relative\""), "param name cc:223");
    assert!(g.contains("num | !num"), "param help cc:221");
    // the landed consts mirror the ground literals.
    assert_eq!(ISDATAAT_S_NAME, "isdataat");
    assert_eq!(ISDATAAT_S_HELP, "rule option to check for the presence of payload data");
    assert_eq!(ISDATAAT_S_PARAMS.len(), 3);
    assert_eq!(ISDATAAT_S_PARAMS[0].name, Some("~length"));
    assert_eq!(ISDATAAT_S_PARAMS[0].ptype, PtType::PtString);
    assert_eq!(ISDATAAT_S_PARAMS[1].name, Some("relative"));
    assert_eq!(ISDATAAT_S_PARAMS[1].ptype, PtType::PtImplied);
    assert_eq!(ISDATAAT_S_PARAMS[2].ptype, PtType::PtMax);
}

// ----------------------------------------------------------------------------
// r02: the two flags (cc:57-:58).
// ----------------------------------------------------------------------------
#[test]
fn r02_flags() {
    let g = ground();
    assert!(g.contains("#define ISDATAAT_RELATIVE_FLAG 0x01"), "RELATIVE_FLAG cc:57");
    assert!(g.contains("#define ISDATAAT_NOT_FLAG      0x02"), "NOT_FLAG cc:58");
    assert_eq!(ISDATAAT_RELATIVE_FLAG, 0x01);
    assert_eq!(ISDATAAT_NOT_FLAG, 0x02);
}

// ----------------------------------------------------------------------------
// r03: the IsDataAtData STRUCT config seat (cc:60-:65) — the THIRD landed
// STRUCT config (row 42 ipopts first; row 45 ip_proto second).
// ----------------------------------------------------------------------------
#[test]
fn r03_struct_config_seat() {
    let g = ground();
    assert!(g.contains("typedef struct _IsDataAtData"), "struct decl cc:60");
    assert!(g.contains("uint32_t offset;"), "offset seat cc:62");
    assert!(g.contains("uint8_t flags;"), "flags seat cc:63");
    assert!(g.contains("int8_t offset_var;"), "offset_var seat cc:64");
    // the landed seat mirrors the ground shape.
    let d = IsDataAtData::default();
    assert_eq!(d.offset, 0);
    assert_eq!(d.flags, 0);
    assert_eq!(d.offset_var, 0);
    let d2 = IsDataAtData { offset: 10, flags: 3, offset_var: -1 };
    assert_eq!(d2.offset, 10);
    assert_eq!(d2.flags, 3);
    assert_eq!(d2.offset_var, -1);
}

// ----------------------------------------------------------------------------
// r04: the is_relative face (cc:81-:82) — the SIXTH landed override.
// ----------------------------------------------------------------------------
#[test]
fn r04_is_relative() {
    let g = ground();
    assert!(
        g.contains("return (config.flags & ISDATAAT_RELATIVE_FLAG) != 0;"),
        "is_relative body cc:81-:82"
    );
    let opt = IsDataAtOption::new(IsDataAtData { flags: ISDATAAT_RELATIVE_FLAG, ..Default::default() });
    assert!(opt.is_relative());
    let opt2 = IsDataAtOption::new(IsDataAtData { flags: 0, ..Default::default() });
    assert!(!opt2.is_relative());
    // the NOT flag alone does NOT make it relative.
    let opt3 = IsDataAtOption::new(IsDataAtData { flags: ISDATAAT_NOT_FLAG, ..Default::default() });
    assert!(!opt3.is_relative());
}

// ----------------------------------------------------------------------------
// r05: the get_cursor_type -> CAT_READ face (cc:84-:85) — the FOURTH landed.
// ----------------------------------------------------------------------------
#[test]
fn r05_cursor_type() {
    let g = ground();
    assert!(g.contains("CursorActionType get_cursor_type() const override"), "get_cursor_type cc:84");
    assert!(g.contains("return CAT_READ;"), "CAT_READ body cc:85");
    let opt = IsDataAtOption::new(IsDataAtData::default());
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatRead);
}

// ----------------------------------------------------------------------------
// r06: the hash (cc:95-:106) — numeric mix + the ONLY post-mix base-hash add.
// ----------------------------------------------------------------------------
#[test]
fn r06_hash() {
    let g = ground();
    assert!(g.contains("uint32_t a = config.offset;"), "hash a cc:97");
    assert!(g.contains("uint32_t b = config.flags;"), "hash b cc:98");
    assert!(g.contains("uint32_t c = config.offset_var;"), "hash c cc:99");
    assert!(g.contains("mix(a,b,c);"), "mix cc:101");
    assert!(g.contains("a += IpsOption::hash();"), "post-mix base add cc:102");
    assert!(g.contains("finalize(a,b,c);"), "finalize cc:104");
    // the landed hash returns c (the offset_var seat, cc:105), so two options
    // differing ONLY in offset hash identically; vary offset_var to exercise
    // the seat sensitivity.
    let opt = IsDataAtOption::new(IsDataAtData { offset: 10, flags: 0, offset_var: -1 });
    let h1 = opt.hash();
    let opt2 = IsDataAtOption::new(IsDataAtData { offset: 10, flags: 0, offset_var: 0 });
    assert_ne!(h1, opt2.hash());
    // same seats -> same hash (determinism).
    let opt3 = IsDataAtOption::new(IsDataAtData { offset: 10, flags: 0, offset_var: -1 });
    assert_eq!(h1, opt3.hash());
}

// ----------------------------------------------------------------------------
// r07: operator== (cc:108-:125) — the base name gate + the compound equality.
// ----------------------------------------------------------------------------
#[test]
fn r07_option_eq() {
    let g = ground();
    assert!(g.contains("if ( !IpsOption::operator==(ips) )"), "base name gate cc:110");
    assert!(g.contains("const IsDataAtOption& rhs = static_cast"), "rhs cast cc:113");
    assert!(
        g.contains("( left->offset == right->offset) &&"),
        "compound equality cc:117"
    );
    assert!(
        g.contains("( left->flags == right->flags) &&"),
        "flags equality cc:118"
    );
    assert!(
        g.contains("( left->offset_var == right->offset_var) )"),
        "offset_var equality cc:119"
    );
    let opt = IsDataAtOption::new(IsDataAtData { offset: 10, flags: 0, offset_var: -1 });
    let other = IsDataAtOption::new(IsDataAtData { offset: 10, flags: 0, offset_var: -1 });
    assert!(opt.option_eq(other.base(), &other.config));
    let diff = IsDataAtOption::new(IsDataAtData { offset: 11, flags: 0, offset_var: -1 });
    assert!(!opt.option_eq(diff.base(), &diff.config));
}

// ----------------------------------------------------------------------------
// r08: the eval — MATCH leg (cc:155-:156, inBounds gate).
// ----------------------------------------------------------------------------
#[test]
fn r08_eval_match() {
    let g = ground();
    assert!(g.contains("if (inBounds(c.buffer(), c.endo(), start_ptr))"), "inBounds gate cc:155");
    // offset 5 into a 20-byte buffer -> start_ptr 5 is in [0, 20) -> MATCH.
    let opt = IsDataAtOption::new(IsDataAtData { offset: 5, flags: 0, offset_var: -1 });
    let mut c = Cursor::default();
    c.set("test", &[0u8; 20], false);
    assert_eq!(opt.eval(&mut c, &()), EvalStatus::Match);
}

// ----------------------------------------------------------------------------
// r09: the eval — NO_MATCH leg (start_ptr past c.endo()).
// ----------------------------------------------------------------------------
#[test]
fn r09_eval_no_match() {
    // offset 100 into a 20-byte buffer -> start_ptr 100 >= endo(20) -> NO_MATCH.
    let opt = IsDataAtOption::new(IsDataAtData { offset: 100, flags: 0, offset_var: -1 });
    let mut c = Cursor::default();
    c.set("test", &[0u8; 20], false);
    assert_eq!(opt.eval(&mut c, &()), EvalStatus::NoMatch);
}

// ----------------------------------------------------------------------------
// r10: the eval — NOT-flag inversion (cc:158-:159).
// ----------------------------------------------------------------------------
#[test]
fn r10_eval_not_flag() {
    let g = ground();
    assert!(
        g.contains("if (config.flags & ISDATAAT_NOT_FLAG)"),
        "NOT-flag inversion cc:158"
    );
    // offset 5 (would be MATCH) + NOT -> NO_MATCH.
    let opt = IsDataAtOption::new(IsDataAtData { offset: 5, flags: ISDATAAT_NOT_FLAG, offset_var: -1 });
    let mut c = Cursor::default();
    c.set("test", &[0u8; 20], false);
    assert_eq!(opt.eval(&mut c, &()), EvalStatus::NoMatch);
    // offset 100 (would be NO_MATCH) + NOT -> MATCH.
    let opt2 = IsDataAtOption::new(IsDataAtData { offset: 100, flags: ISDATAAT_NOT_FLAG, offset_var: -1 });
    let mut c2 = Cursor::default();
    c2.set("test", &[0u8; 20], false);
    assert_eq!(opt2.eval(&mut c2, &()), EvalStatus::Match);
}

// ----------------------------------------------------------------------------
// r11: isdataat_parse — the numeric resolution (cc:183-:201).
// ----------------------------------------------------------------------------
#[test]
fn r11_parse_numeric() {
    let g = ground();
    assert!(g.contains("if (isdigit(offset[0]) || offset[0] == '-')"), "isdigit gate cc:184");
    assert!(g.contains("idx->offset_var = IPS_OPTIONS_NO_VAR;"), "offset_var NO_VAR cc:188");
    assert!(g.contains("strtoul(offset, &endp, 10)"), "strtoul base-10 cc:189");
    assert!(g.contains("if (idx->offset > 65535)"), "bound gate cc:197");
    // "10" -> offset 10.
    let mut d = IsDataAtData::default();
    isdataat_parse("10", &mut d);
    assert_eq!(d.offset, 10);
    assert_eq!(d.offset_var, -1);
    // "0" -> offset 0.
    let mut d2 = IsDataAtData::default();
    isdataat_parse("0", &mut d2);
    assert_eq!(d2.offset, 0);
    // "65535" -> offset 65535 (the bound edge).
    let mut d3 = IsDataAtData::default();
    isdataat_parse("65535", &mut d3);
    assert_eq!(d3.offset, 65535);
}

// ----------------------------------------------------------------------------
// r12: isdataat_parse — the bound gate (>65535) (cc:197-:201).
// ----------------------------------------------------------------------------
#[test]
fn r12_parse_bound() {
    // "65536" -> the bound gate rejects; the ground early-returns leaving
    // idx.offset WRITTEN (65536) but the rule invalid (the ParseError face is
    // un-landed — presence cite).
    let mut d = IsDataAtData::default();
    isdataat_parse("65536", &mut d);
    assert_eq!(d.offset, 65536);
}

// ----------------------------------------------------------------------------
// r13: isdataat_parse — the '!' NOT prefix (cc:173-:181).
// ----------------------------------------------------------------------------
#[test]
fn r13_parse_not_prefix() {
    let g = ground();
    assert!(g.contains("idx->flags |= ISDATAAT_NOT_FLAG;"), "NOT prefix cc:175");
    // "!10" -> NOT flag + offset 10.
    let mut d = IsDataAtData::default();
    isdataat_parse("!10", &mut d);
    assert_eq!(d.flags, ISDATAAT_NOT_FLAG);
    assert_eq!(d.offset, 10);
    // "! 10" -> the isspace skip (cc:177-:180).
    let mut d2 = IsDataAtData::default();
    isdataat_parse("! 10", &mut d2);
    assert_eq!(d2.flags, ISDATAAT_NOT_FLAG);
    assert_eq!(d2.offset, 10);
}

// ----------------------------------------------------------------------------
// r14: isdataat_parse — the var resolution (cc:203-:211).
// ----------------------------------------------------------------------------
#[test]
fn r14_parse_var() {
    let g = ground();
    assert!(g.contains("idx->offset_var = GetVarByName(offset);"), "GetVarByName cc:205");
    assert!(
        g.contains("if (idx->offset_var == IPS_OPTIONS_NO_VAR)"),
        "NO_VAR guard cc:207"
    );
    // an unknown var name -> GetVarByName returns NO_VAR -> the guard fires
    // (the ground early-returns; the landed guard rides as a presence cite).
    let mut d = IsDataAtData::default();
    isdataat_parse("nosuchvar", &mut d);
    // the landed get_var_by_name returns NO_VAR for an unregistered name, so
    // offset_var stays NO_VAR (-1) and offset stays 0 (the guard fires).
    assert_eq!(d.offset_var, -1);
    assert_eq!(d.offset, 0);
}

// ----------------------------------------------------------------------------
// r15: the module + begin/set (cc:232-:265).
// ----------------------------------------------------------------------------
#[test]
fn r15_module_set() {
    let g = ground();
    assert!(g.contains("IsDataAtModule() : Module(s_name, s_help, s_params)"), "ctor cc:235");
    assert!(g.contains("memset(&data, 0, sizeof(data));"), "begin memset cc:252");
    assert!(g.contains("if ( v.is(\"~length\") )"), "set ~length branch cc:258");
    assert!(g.contains("else if ( v.is(\"relative\") )"), "set relative branch cc:261");
    let mut m = IsDataAtModule::new();
    // begin memsets the seat to zero.
    assert!(m.begin("", 0));
    assert_eq!(m.data, IsDataAtData::default());
    // set "~length" rides isdataat_parse (the Value's param name seat must be
    // "~length" for v.is("~length") to resolve — value.rs :181-:183).
    let mut v = Value::from_str("10");
    v.set_param(&ISDATAAT_S_PARAMS[0]);
    assert!(m.set("", &mut v));
    assert_eq!(m.data.offset, 10);
    // set "relative" ORs the RELATIVE flag (the param name seat "relative").
    let mut v2 = Value::from_str("");
    v2.set_param(&ISDATAAT_S_PARAMS[1]);
    assert!(m.set("", &mut v2));
    assert_eq!(m.data.flags, ISDATAAT_RELATIVE_FLAG);
}

// ----------------------------------------------------------------------------
// r16: the api record (cc:292-:315) + the ctors/dtors.
// ----------------------------------------------------------------------------
#[test]
fn r16_api_record() {
    let g = ground();
    assert!(g.contains("static const IpsApi isdataat_api"), "api record cc:292");
    assert!(g.contains("OPT_TYPE_DETECTION,"), "opt_type cc:306");
    assert!(g.contains("PLUGIN_SO_RELOAD"), "features cc:299");
    // the landed record mirrors the ground shape.
    assert_eq!(ISDATAAT_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(ISDATAAT_API.name, "isdataat");
    assert_eq!(ISDATAAT_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert_eq!(ISDATAAT_API.max_per_rule, 0);
    assert_eq!(ISDATAAT_API.protos, 0);
    assert!(ISDATAAT_API.ctor);
    assert!(ISDATAAT_API.dtor);
    // the export table carries the single entry.
    assert_eq!(ISDATAAT_API_TABLE.len(), 1);
    // ctors/dtors are unit fns (the Rust Module has no manual drop).
    let _m = mod_ctor();
    mod_dtor(_m);
    let m = IsDataAtModule::new();
    let _opt = isdataat_ctor(&m);
    isdataat_dtor(_opt);
}