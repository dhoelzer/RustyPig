//! Row-51 parity twin: ips_fragbits.cc (451 L, md5
//! 670f3b5fc57a8cd0dc59482a5fbbbe28) -> src/ips_options/ips_fragbits.rs.
//!
//! Reads the GROUND at runtime (std::fs::read_to_string of
//! /opt/data/snort3-src/src/ips_options/ips_fragbits.cc) and pins the landed
//! module against it. The row-51 laws pinned here:
//!   * FragBitsData (cc:66-:114) is the FIRST HELPER-CLASS data seat of the
//!     fleet (NOT an IpsOption config seat like rows 42-50 ipopts/ip_proto/
//!     isdataat/rpc/base64/flags/flow): the cc:95 `enum MODE { NORMAL, PLUS,
//!     ANY, NOT}` -> the FRAGBITS_MODE_* consts; the cc:97-:100 BITMASK
//!     0xE000 / RESERVED 0x8000 / DONT_FRAG 0x4000 / MORE_FRAG 0x2000 static
//!     consts; the cc:103-:105 PLUS_FLAG '+' / ANY_FLAG '*' / NOT_FLAG '!'
//!     char consts; the cc:112-:113 `uint8_t mode; uint16_t frag_bits;`
//!     private seats.
//!   * the eval (cc:316-:330) gates on cc:320 `!p->has_ip()` (SHARED ground
//!     with id cc:80 + fragoffset) then delegates to FragBitsData::is_match
//!     (cc:142-:169) which reads the ip_api off_w_flags u16 (cc:144), masks
//!     it with BITMASK (cc:147), then switches on get_mode() -> the four
//!     check_* faces (cc:172-:210). The Packet/IpApi owners are NOT landed
//!     (KNOWN DEVIATIONS :642) -> the FragBitsEvalReadFace rides the
//!     has_ip + off_w_flags seats.
//!   * hash (cc:286-:296) rides ONE mix (cc:292) + ONE finalize (cc:293),
//!     a=mode, b=frag_bits, c=IpsOption::hash(), returning c. NO mix_str,
//!     NO post-mix adds.
//!   * operator== (cc:298-:314): the base name gate (cc:300-:301) + the
//!     mode/frag_bits equality (cc:307-:308).
//!   * parse_fragbits (cc:213-:261): the letter cascade (d/D DF, m/M MF,
//!     r/R RB, '!' NOT, '*' ANY, '+' PLUS) + the cc:223 isspace skip + the
//!     cc:256 default ParseError leg (the ParseError face un-landed, rides a
//!     presence cite + early return).
//!   * s_params (cc:336-:342): "~flags" PT_STRING + PT_MAX sentinel.
//!   * FragBitsModule (cc:347-:365): get_fragBits_data returns a COPY
//!     (cc:368-:371); begin resets the seat (cc:373-:377); set() parses
//!     v.get_string() (cc:381-:386); get_usage -> DETECT (cc:360-:361).
//!   * fragbits_ctor (cc:402-:406): reads get_fragBits_data() + builds the
//!     option.
//!   * fragbits_api (cc:413-:440): PT_IPS_OPTION, PLUGIN_SO_RELOAD,
//!     OPT_TYPE_DETECTION, `-1, 0,` (cc:431-:432 — max_per_rule -1 seat
//!     after rows 25 dsize / 47 rpc / 49 flags / 50 flow; protos 0 =
//!     PROTO_BIT__NONE, the 20b zero-mask posture).
//!
//! The ModuleVirt trait is deliberately NOT imported (the row-41 law:
//! importing a trait with a same-named default method hijacks m.begin()/
//! m.set() to the TRAIT default; the fragbits write seats ride the INHERENT
//! faces — the get_usage probe below reaches the trait method through a
//! local alias).
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{EvalStatus, PT_IPS_OPTION};
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_fragbits::{
    fragbits_ctor, fragbits_dtor, mod_ctor, mod_dtor, FragBitsData, FragBitsEvalReadFace,
    FragBitsModule, FragBitsOption, IPS_FRAGBITS_API_TABLE, FRAGBITS_API, FRAGBITS_BITMASK,
    FRAGBITS_DONT_FRAG_BIT, FRAGBITS_MORE_FRAG_BIT, FRAGBITS_RESERVED_BIT, FRAGBITS_S_HELP,
    FRAGBITS_S_NAME, FRAGBITS_S_PARAMS, FRAGBITS_MODE_NORMAL, FRAGBITS_MODE_PLUS,
    FRAGBITS_MODE_ANY, FRAGBITS_MODE_NOT,
};
use snort3::codecs::codec_module::C_USAGE_DETECT;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_fragbits.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_fragbits.cc readable")
}

// ----------------------------------------------------------------------------
// r01: the ground names / s_name / s_help / s_params literals.
// ----------------------------------------------------------------------------
#[test]
fn r01_ground_names() {
    let g = ground();
    assert!(g.contains("#define s_name \"fragbits\""), "s_name literal cc:263");
    assert!(g.contains("rule option to test IP frag flags"), "s_help literal cc:344-:345");
    assert!(g.contains("\"~flags\""), "param name cc:338");
    assert!(g.contains("these flags are tested"), "param help cc:339");
    // the landed consts mirror the ground literals.
    assert_eq!(FRAGBITS_S_NAME, "fragbits");
    assert_eq!(FRAGBITS_S_HELP, "rule option to test IP frag flags");
    assert_eq!(FRAGBITS_S_PARAMS.len(), 2);
    assert_eq!(FRAGBITS_S_PARAMS[0].name, Some("~flags"));
    assert_eq!(FRAGBITS_S_PARAMS[0].ptype, PtType::PtString);
    assert_eq!(FRAGBITS_S_PARAMS[1].name, None);
    assert_eq!(FRAGBITS_S_PARAMS[1].ptype, PtType::PtMax);
}

// ----------------------------------------------------------------------------
// r02: the mode enum + bit-mask constants (cc:95-:105).
// ----------------------------------------------------------------------------
#[test]
fn r02_constants() {
    let g = ground();
    assert!(g.contains("enum MODE { NORMAL, PLUS, ANY, NOT};"), "MODE enum cc:95");
    assert!(g.contains("static const uint16_t BITMASK = 0xE000;"), "BITMASK cc:97");
    assert!(g.contains("static const uint16_t RESERVED_BIT = 0x8000;"), "RESERVED_BIT cc:98");
    assert!(g.contains("static const uint16_t DONT_FRAG_BIT = 0x4000;"), "DONT_FRAG_BIT cc:99");
    assert!(g.contains("static const uint16_t MORE_FRAG_BIT = 0x2000;"), "MORE_FRAG_BIT cc:100");
    assert!(g.contains("static const char PLUS_FLAG = '+';"), "PLUS_FLAG cc:103");
    assert!(g.contains("static const char ANY_FLAG = '*';"), "ANY_FLAG cc:104");
    assert!(g.contains("static const char NOT_FLAG = '!';"), "NOT_FLAG cc:105");
    // the enum values ride the FRAGBITS_MODE_* consts.
    assert_eq!(FRAGBITS_MODE_NORMAL, 0);
    assert_eq!(FRAGBITS_MODE_PLUS, 1);
    assert_eq!(FRAGBITS_MODE_ANY, 2);
    assert_eq!(FRAGBITS_MODE_NOT, 3);
    assert_eq!(FRAGBITS_BITMASK, 0xE000);
    assert_eq!(FRAGBITS_RESERVED_BIT, 0x8000);
    assert_eq!(FRAGBITS_DONT_FRAG_BIT, 0x4000);
    assert_eq!(FRAGBITS_MORE_FRAG_BIT, 0x2000);
}

// ----------------------------------------------------------------------------
// r03: the FragBitsData data seat (cc:66-:114) — the FIRST helper-class data
// seat (Default == the cc:69 reset()).
// ----------------------------------------------------------------------------
#[test]
fn r03_data_seat() {
    let g = ground();
    assert!(g.contains("class FragBitsData"), "class decl cc:66");
    assert!(g.contains("uint8_t mode;"), "mode seat cc:112");
    assert!(g.contains("uint16_t frag_bits;"), "frag_bits seat cc:113");
    assert!(g.contains("void reset()"), "reset face cc:72");
    // the landed seat mirrors the ground shape (Default == the cc:69/cc:74
    // zero face).
    let d = FragBitsData::default();
    assert_eq!(d.mode, 0);
    assert_eq!(d.frag_bits, 0);
    let d2 = FragBitsData { mode: FRAGBITS_MODE_PLUS, frag_bits: FRAGBITS_DONT_FRAG_BIT };
    assert_eq!(d2.mode, FRAGBITS_MODE_PLUS);
    assert_eq!(d2.frag_bits, FRAGBITS_DONT_FRAG_BIT);
}

// ----------------------------------------------------------------------------
// r04: the FragBitsData setters (cc:123-:139) + getters (cc:117-:121).
// ----------------------------------------------------------------------------
#[test]
fn r04_setters_getters() {
    let g = ground();
    assert!(g.contains("void set_dont_fragment_bit()"), "set_dont_fragment_bit cc:123");
    assert!(g.contains("void set_more_fragment_bit()"), "set_more_fragment_bit cc:126");
    assert!(g.contains("void set_reserved_bit()"), "set_reserved_bit cc:129");
    assert!(g.contains("void set_any_mode()"), "set_any_mode cc:132");
    assert!(g.contains("void set_plus_mode()"), "set_plus_mode cc:135");
    assert!(g.contains("void set_not_mode()"), "set_not_mode cc:138");
    let mut d = FragBitsData::default();
    d.set_dont_fragment_bit();
    assert_eq!(d.frag_bits & FRAGBITS_DONT_FRAG_BIT, FRAGBITS_DONT_FRAG_BIT);
    d.set_more_fragment_bit();
    assert_eq!(d.frag_bits & FRAGBITS_MORE_FRAG_BIT, FRAGBITS_MORE_FRAG_BIT);
    d.set_reserved_bit();
    assert_eq!(d.frag_bits & FRAGBITS_RESERVED_BIT, FRAGBITS_RESERVED_BIT);
    assert_eq!(d.frag_bits, FRAGBITS_DONT_FRAG_BIT | FRAGBITS_MORE_FRAG_BIT | FRAGBITS_RESERVED_BIT);
    d.set_plus_mode();
    assert_eq!(d.get_mode(), FRAGBITS_MODE_PLUS);
    d.set_any_mode();
    assert_eq!(d.get_mode(), FRAGBITS_MODE_ANY);
    d.set_not_mode();
    assert_eq!(d.get_mode(), FRAGBITS_MODE_NOT);
}

// ----------------------------------------------------------------------------
// r05: hash (cc:286-:296) — the ONE-mix numeric mix returning c.
// ----------------------------------------------------------------------------
#[test]
fn r05_hash() {
    let g = ground();
    assert!(g.contains("uint32_t a = fragBitsData.get_mode();"), "a=mode cc:288");
    assert!(g.contains("uint32_t b = fragBitsData.get_frag_bits();"), "b=frag_bits cc:289");
    assert!(g.contains("uint32_t c = IpsOption::hash();"), "c base hash cc:290");
    assert!(g.contains("mix(a,b,c);"), "mix cc:292");
    assert!(g.contains("finalize(a,b,c);"), "finalize cc:293");
    assert!(g.contains("return c;"), "return c cc:295");
    // the hash varies with the mode seat (a).
    let a = FragBitsOption::new(FragBitsData { mode: FRAGBITS_MODE_NORMAL, frag_bits: FRAGBITS_DONT_FRAG_BIT });
    let b = FragBitsOption::new(FragBitsData { mode: FRAGBITS_MODE_PLUS, frag_bits: FRAGBITS_DONT_FRAG_BIT });
    assert_ne!(a.hash(), b.hash(), "mode seat varies the hash (a)");
    // and with the frag_bits seat (b).
    let c = FragBitsOption::new(FragBitsData { mode: FRAGBITS_MODE_NORMAL, frag_bits: FRAGBITS_MORE_FRAG_BIT });
    assert_ne!(a.hash(), c.hash(), "frag_bits seat varies the hash (b)");
    // determinism.
    let a2 = FragBitsOption::new(FragBitsData { mode: FRAGBITS_MODE_NORMAL, frag_bits: FRAGBITS_DONT_FRAG_BIT });
    assert_eq!(a.hash(), a2.hash());
}

// ----------------------------------------------------------------------------
// r06: operator== (cc:298-:314) — the base name gate + compound equality.
// ----------------------------------------------------------------------------
#[test]
fn r06_option_eq() {
    let g = ground();
    assert!(g.contains("IpsOption::operator==(ips)"), "base gate cc:300");
    assert!(g.contains("(left->get_mode() == right->get_mode())"), "mode eq cc:307");
    assert!(g.contains("(left->get_frag_bits() == right->get_frag_bits())"), "frag_bits eq cc:308");
    let cfg = FragBitsData { mode: FRAGBITS_MODE_PLUS, frag_bits: FRAGBITS_DONT_FRAG_BIT };
    let a = FragBitsOption::new(cfg);
    assert!(a.option_eq(a.base(), &cfg), "identical config -> option_eq true");
    // differing frag_bits -> unequal.
    let cfg_diff = FragBitsData { mode: FRAGBITS_MODE_PLUS, frag_bits: FRAGBITS_MORE_FRAG_BIT };
    let d = FragBitsOption::new(cfg_diff);
    assert!(!a.option_eq(d.base(), &cfg_diff), "differing frag_bits -> option_eq false");
}

// ----------------------------------------------------------------------------
// r07: eval — the cc:320 `!p->has_ip()` gate -> NO_MATCH.
// ----------------------------------------------------------------------------
#[test]
fn r07_eval_has_ip_gate() {
    let g = ground();
    assert!(g.contains("if ( !p->has_ip() )"), "has_ip gate cc:320");
    // no IP header -> NO_MATCH.
    let cfg = FragBitsData { mode: FRAGBITS_MODE_NORMAL, frag_bits: FRAGBITS_DONT_FRAG_BIT };
    let opt = FragBitsOption::new(cfg);
    let mut c = Cursor::default();
    let p = FragBitsEvalReadFace { has_ip: false, off_w_flags: 0 };
    let st = opt.eval(&mut c, &p);
    assert_eq!(st, EvalStatus::NoMatch, "!has_ip -> NO_MATCH (cc:320-:321)");
}

// ----------------------------------------------------------------------------
// r08: eval M_NORMAL — exact match -> MATCH (cc:172-:179); mismatch ->
// NO_MATCH.
// ----------------------------------------------------------------------------
#[test]
fn r08_eval_m_normal() {
    let g = ground();
    assert!(g.contains("case NORMAL:"), "NORMAL arm cc:154");
    assert!(g.contains("if (get_frag_bits() == packet_fragbits)"), "exact eq cc:174");
    let cfg = FragBitsData { mode: FRAGBITS_MODE_NORMAL, frag_bits: FRAGBITS_DONT_FRAG_BIT };
    let opt = FragBitsOption::new(cfg);
    let mut c = Cursor::default();
    // exact -> MATCH.
    let p = FragBitsEvalReadFace { has_ip: true, off_w_flags: FRAGBITS_DONT_FRAG_BIT };
    assert_eq!(opt.eval(&mut c, &p), EvalStatus::Match, "exact flags -> MATCH");
    // a superset -> NO_MATCH (M_NORMAL is exact).
    let p2 = FragBitsEvalReadFace { has_ip: true, off_w_flags: FRAGBITS_DONT_FRAG_BIT | FRAGBITS_MORE_FRAG_BIT };
    assert_eq!(opt.eval(&mut c, &p2), EvalStatus::NoMatch, "superset -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r09: eval M_PLUS — any specified flag set -> MATCH (cc:182-:189).
// ----------------------------------------------------------------------------
#[test]
fn r09_eval_m_plus() {
    let g = ground();
    assert!(g.contains("case PLUS:"), "PLUS arm cc:160");
    assert!(g.contains("if ( (get_frag_bits() &  packet_fragbits ) != 0)"), "plus-set ne cc:184");
    let cfg = FragBitsData { mode: FRAGBITS_MODE_PLUS, frag_bits: FRAGBITS_DONT_FRAG_BIT };
    let opt = FragBitsOption::new(cfg);
    let mut c = Cursor::default();
    // one specified flag present -> MATCH.
    let p = FragBitsEvalReadFace { has_ip: true, off_w_flags: FRAGBITS_DONT_FRAG_BIT };
    assert_eq!(opt.eval(&mut c, &p), EvalStatus::Match, "specified flag -> MATCH (M_PLUS)");
    // none present -> NO_MATCH.
    let p2 = FragBitsEvalReadFace { has_ip: true, off_w_flags: FRAGBITS_MORE_FRAG_BIT };
    assert_eq!(opt.eval(&mut c, &p2), EvalStatus::NoMatch, "none -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r10: eval M_ANY — any flag set -> MATCH (cc:193-:200, same logic as PLUS).
// ----------------------------------------------------------------------------
#[test]
fn r10_eval_m_any() {
    let g = ground();
    assert!(g.contains("case ANY:"), "ANY arm cc:157");
    assert!(g.contains("if ( (get_frag_bits() & packet_fragbits ) != 0)"), "any-set ne cc:195");
    let cfg = FragBitsData { mode: FRAGBITS_MODE_ANY, frag_bits: FRAGBITS_DONT_FRAG_BIT };
    let opt = FragBitsOption::new(cfg);
    let mut c = Cursor::default();
    // one flag overlapping -> MATCH.
    let p = FragBitsEvalReadFace { has_ip: true, off_w_flags: FRAGBITS_DONT_FRAG_BIT };
    assert_eq!(opt.eval(&mut c, &p), EvalStatus::Match, "overlapping flag -> MATCH (M_ANY)");
    // no overlap -> NO_MATCH (check_any is an intersection, not any-flag).
    let p2 = FragBitsEvalReadFace { has_ip: true, off_w_flags: FRAGBITS_RESERVED_BIT };
    assert_eq!(opt.eval(&mut c, &p2), EvalStatus::NoMatch, "no overlap -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r11: eval M_NOT — none of the flags set -> MATCH (cc:203-:210).
// ----------------------------------------------------------------------------
#[test]
fn r11_eval_m_not() {
    let g = ground();
    assert!(g.contains("case NOT:"), "NOT arm cc:163");
    assert!(g.contains("if ( (get_frag_bits() & packet_fragbits ) == 0)"), "none-set eq cc:205");
    let cfg = FragBitsData { mode: FRAGBITS_MODE_NOT, frag_bits: FRAGBITS_DONT_FRAG_BIT };
    let opt = FragBitsOption::new(cfg);
    let mut c = Cursor::default();
    // flag absent -> MATCH.
    let p = FragBitsEvalReadFace { has_ip: true, off_w_flags: FRAGBITS_MORE_FRAG_BIT };
    assert_eq!(opt.eval(&mut c, &p), EvalStatus::Match, "flag absent -> MATCH (M_NOT)");
    // flag present -> NO_MATCH.
    let p2 = FragBitsEvalReadFace { has_ip: true, off_w_flags: FRAGBITS_DONT_FRAG_BIT };
    assert_eq!(opt.eval(&mut c, &p2), EvalStatus::NoMatch, "flag present -> NO_MATCH");
}

// ----------------------------------------------------------------------------
// r12: is_match — the cc:147 BITMASK strip masks the offset bits BEFORE the
// mode switch (off_w_flags 0xFFFF -> stripped to 0xE000).
// ----------------------------------------------------------------------------
#[test]
fn r12_bitmask_strip() {
    let g = ground();
    assert!(g.contains("packet_fragbits &= BITMASK;"), "BITMASK strip cc:147");
    // 0xFFFF & 0xE000 = 0xE000 (DF|MF|RB all set); with M_ANY + DF
    // frag_bits the intersection is non-zero -> MATCH.
    let mut c = Cursor::default();
    let cfg_any = FragBitsData { mode: FRAGBITS_MODE_ANY, frag_bits: FRAGBITS_DONT_FRAG_BIT };
    let opt_any = FragBitsOption::new(cfg_any);
    let p = FragBitsEvalReadFace { has_ip: true, off_w_flags: 0xFFFF };
    assert_eq!(opt_any.eval(&mut c, &p), EvalStatus::Match,
        "0xFFFF stripped to 0xE000 -> DF present -> MATCH (cc:147)");
}

// ----------------------------------------------------------------------------
// r13: parse_fragbits — the letter cascade (cc:228-:253) + the three mode
// modifiers (cc:243-:253).
// ----------------------------------------------------------------------------
#[test]
fn r13_parse_fragbits_cascade() {
    let g = ground();
    assert!(g.contains("case 'd':"), "d arm cc:228");
    assert!(g.contains("case 'D':"), "D arm cc:229");
    assert!(g.contains("case 'm':"), "m arm cc:233");
    assert!(g.contains("case 'r':"), "r arm cc:238");
    assert!(g.contains("case NOT_FLAG:"), "NOT_FLAG arm cc:243");
    assert!(g.contains("case ANY_FLAG:"), "ANY_FLAG arm cc:247");
    assert!(g.contains("case PLUS_FLAG:"), "PLUS_FLAG arm cc:251");
    let mut d = FragBitsData::default();
    d.parse_fragbits("D");
    assert_eq!(d.frag_bits & FRAGBITS_DONT_FRAG_BIT, FRAGBITS_DONT_FRAG_BIT, "D -> DF bit");
    let mut d2 = FragBitsData::default();
    d2.parse_fragbits("m");
    assert_eq!(d2.frag_bits & FRAGBITS_MORE_FRAG_BIT, FRAGBITS_MORE_FRAG_BIT, "m -> MF bit");
    let mut d3 = FragBitsData::default();
    d3.parse_fragbits("R");
    assert_eq!(d3.frag_bits & FRAGBITS_RESERVED_BIT, FRAGBITS_RESERVED_BIT, "R -> RB bit");
    let mut d4 = FragBitsData::default();
    d4.parse_fragbits("!");
    assert_eq!(d4.mode, FRAGBITS_MODE_NOT, "! -> NOT mode");
    let mut d5 = FragBitsData::default();
    d5.parse_fragbits("*");
    assert_eq!(d5.mode, FRAGBITS_MODE_ANY, "* -> ANY mode");
    let mut d6 = FragBitsData::default();
    d6.parse_fragbits("+");
    assert_eq!(d6.mode, FRAGBITS_MODE_PLUS, "+ -> PLUS mode");
    // combined: "!DM" -> NOT mode + DF|MF bits.
    let mut d7 = FragBitsData::default();
    d7.parse_fragbits("!DM");
    assert_eq!(d7.mode, FRAGBITS_MODE_NOT, "!DM -> NOT mode");
    assert_eq!(d7.frag_bits, FRAGBITS_DONT_FRAG_BIT | FRAGBITS_MORE_FRAG_BIT, "!DM -> DF|MF bits");
}

// ----------------------------------------------------------------------------
// r14: parse_fragbits — the cc:223 isspace skip + the cc:256 default
// ParseError leg (early return, no panic).
// ----------------------------------------------------------------------------
#[test]
fn r14_parse_space_and_bad_leg() {
    let g = ground();
    assert!(g.contains("isspace"), "isspace skip cc:223");
    assert!(g.contains("ParseError"), "ParseError leg cc:256");
    // spaces are skipped: " D " -> DF bit.
    let mut d = FragBitsData::default();
    d.parse_fragbits(" D ");
    assert_eq!(d.frag_bits & FRAGBITS_DONT_FRAG_BIT, FRAGBITS_DONT_FRAG_BIT, "spaces skipped -> DF bit");
    // bad char -> early return (no panic; the ParseError face is un-landed).
    let mut d2 = FragBitsData::default();
    d2.parse_fragbits("X");
    assert_eq!(d2.mode, FRAGBITS_MODE_NORMAL, "bad char -> early return, mode unchanged");
    assert_eq!(d2.frag_bits, 0, "bad char -> early return, no bits set");
}

// ----------------------------------------------------------------------------
// r15: FragBitsModule begin/set — begin resets the seat (cc:373-:377); set()
// parses v.get_string() (cc:381-:386).
// ----------------------------------------------------------------------------
#[test]
fn r15_module_begin_set() {
    let g = ground();
    assert!(g.contains("bool FragBitsModule::begin"), "begin face cc:373");
    assert!(g.contains("bool FragBitsModule::set"), "set face cc:381");
    assert!(g.contains("assert(v.is(\"~flags\"))"), "assert ~flags cc:383");
    assert!(g.contains("fragBitsData.parse_fragbits(v.get_string())"), "parse get_string cc:384");
    let mut m = FragBitsModule::new();
    // seed the seat via set().
    let mut v = Value::from_str("D");
    v.set_param(&FRAGBITS_S_PARAMS[0]);
    assert!(m.set("~flags", &mut v), "set ~flags -> true");
    assert_eq!(m.frag_bits_data.frag_bits & FRAGBITS_DONT_FRAG_BIT, FRAGBITS_DONT_FRAG_BIT,
        "set ~flags D -> DF bit");
    // begin resets the seat.
    assert!(m.begin("", 0), "begin -> true");
    assert_eq!(m.frag_bits_data.mode, 0, "begin resets mode");
    assert_eq!(m.frag_bits_data.frag_bits, 0, "begin resets frag_bits");
}

// ----------------------------------------------------------------------------
// r16: the api record — PT_IPS_OPTION, OPT_TYPE_DETECTION, `-1, 0,` (cc:431-
// :432) + the export table (cc:442-:451).
// ----------------------------------------------------------------------------
#[test]
fn r16_api_record() {
    let g = ground();
    assert!(g.contains("PT_IPS_OPTION"), "PT_IPS_OPTION cc:417");
    assert!(g.contains("OPT_TYPE_DETECTION"), "OPT_TYPE_DETECTION cc:430");
    assert!(g.contains("-1,//max per rule"), "max_per_rule -1 cc:431");
    assert!(g.contains("0,                  //IpsOptFunc protos"), "protos 0 cc:432");
    assert_eq!(FRAGBITS_API.ptype, PT_IPS_OPTION);
    assert_eq!(FRAGBITS_API.max_per_rule, -1);
    assert_eq!(FRAGBITS_API.protos, 0);
    assert_eq!(FRAGBITS_API.options, 0);
    assert_eq!(FRAGBITS_API.name, FRAGBITS_S_NAME);
    assert_eq!(FRAGBITS_API.help, FRAGBITS_S_HELP);
    assert!(FRAGBITS_API.mod_ctor);
    assert!(FRAGBITS_API.mod_dtor);
    assert!(FRAGBITS_API.ctor);
    assert!(FRAGBITS_API.dtor);
    assert!(!FRAGBITS_API.pinit);
    assert!(!FRAGBITS_API.pterm);
    assert!(!FRAGBITS_API.tinit);
    assert!(!FRAGBITS_API.tterm);
    assert!(!FRAGBITS_API.verify);
    assert_eq!(IPS_FRAGBITS_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_FRAGBITS_API_TABLE[0], &FRAGBITS_API));
}

// ----------------------------------------------------------------------------
// r17: the mod_ctor/mod_dtor/fragbits_ctor/fragbits_dtor faces (cc:392-:411)
// + the ModuleVirt trait faces (get_usage -> DETECT, get_profile -> true).
// ----------------------------------------------------------------------------
#[test]
fn r17_ctor_dtor_and_trait_faces() {
    let g = ground();
    assert!(g.contains("static Module* mod_ctor()"), "mod_ctor cc:392");
    assert!(g.contains("static void mod_dtor(Module* m)"), "mod_dtor cc:397");
    assert!(g.contains("static IpsOption* fragbits_ctor(Module* p, IpsInfo&)"), "fragbits_ctor cc:402");
    assert!(g.contains("static void fragbits_dtor(IpsOption* p)"), "fragbits_dtor cc:408");
    assert!(g.contains("return new FragBitsModule;"), "mod_ctor body cc:394");
    assert!(g.contains("return new FragBitsOption( fragBitsModule->get_fragBits_data() );"),
        "fragbits_ctor body cc:405");
    // the ctor faces land.
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(FRAGBITS_S_NAME));
    let opt = fragbits_ctor(&m);
    assert!(opt.is_some(), "fragbits_ctor -> Some");
    mod_dtor(m);
    if let Some(o) = opt {
        fragbits_dtor(o);
    }
    // the ModuleVirt trait faces (get_usage -> DETECT, get_profile -> true).
    use snort3::framework::module::ModuleVirt as _ModuleVirt;
    let m2 = FragBitsModule::new();
    assert_eq!(<FragBitsModule as _ModuleVirt>::get_usage(&m2), C_USAGE_DETECT);
    assert!(<FragBitsModule as _ModuleVirt>::get_profile(&m2), "get_profile -> true (cc:355-:356)");
}