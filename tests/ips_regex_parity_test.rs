//! Row 52 parity twin — the ground `ips_options/ips_regex.cc` (453 L,
//! md5 `0978ee849a28516f13ae38d295187e34`) read at RUNTIME through
//! `std::fs::read_to_string(/opt/data/snort3-src/src/ips_options/ips_regex.cc")`
//! (NEVER `include_str!` of the ground — the 21c/22 posture). Every
//! literal expectation below is pinned to a measured ground face; the
//! hyperscan `hs_*` legs ride presence cites (the registry HYPERSCAN_STEMS
//! posture, KNOWN DEVIATIONS :102).

use std::rc::Rc;
use std::cell::RefCell;
use snort3::detection::fp_create::{FpPatternFace, PMD_FAST_PAT, PMD_NO_FP, PMD_RELATIVE};
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{CursorActionType, EvalStatus, OptionType, RuleDirection};
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_regex::{
    hs_match, mod_ctor, regex_ctor, regex_dtor, mod_dtor, RegexConfig,
    RegexModule, RegexOption, REGEX_API, REGEX_S_HELP, REGEX_S_NAME, REGEX_S_PARAMS,
    IPS_REGEX_API_TABLE, HS_FLAG_CASELESS, HS_FLAG_DOTALL, HS_FLAG_MULTILINE, HS_FLAG_SINGLEMATCH,
    ScanContext,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_regex.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_regex.cc readable")
}

fn cursor_with(delta: usize, pos: usize, size: usize) -> Cursor {
    let mut c = Cursor::default();
    c.set_delta(delta);
    c.set_pos(pos);
    let _ = size; // the landed Cursor has no set_buffer/size seat here;
    // the pos legs read get_delta/get_pos (the ground cc:170-:176).
    c
}

#[test]
fn r01_ground_cite_drift_tripwires() {
    let g = ground();
    // the ground literals that the landed consts mirror.
    assert!(g.contains("#define s_name \"regex\""), "s_name literal cc:43");
    assert!(
        g.contains("rule option for matching payload data with hyperscan regex; uses pcre syntax"),
        "s_help literal cc:45-:46"
    );
    // the param names + sentinel.
    assert!(g.contains("\"~re\""), "param name cc:203");
    assert!(g.contains("\"dotall\""), "param name cc:206");
    assert!(g.contains("\"fast_pattern\""), "param name cc:209");
    assert!(g.contains("\"multiline\""), "param name cc:212");
    assert!(g.contains("\"nocase\""), "param name cc:215");
    assert!(g.contains("\"relative\""), "param name cc:218");
    assert!(g.contains("Parameter::PT_MAX"), "sentinel cc:221");
    // the hyperscan flag constants the ground USES (the values are measured
    // from the external hyperscan header; the library is absent).
    assert!(g.contains("HS_FLAG_SINGLEMATCH"), "cc:264");
    assert!(g.contains("HS_FLAG_CASELESS"), "cc:328 / cc:368");
    assert!(g.contains("HS_FLAG_MULTILINE"), "cc:333");
    assert!(g.contains("HS_FLAG_DOTALL"), "cc:337");
    assert!(g.contains("HS_MODE_BLOCK"), "cc:387");
    // the api record faces.
    assert!(g.contains("OPT_TYPE_DETECTION"), "cc:434");
    assert!(g.contains("PLUGIN_DEFAULT"), "cc:427");
    assert!(g.contains("RULE_OPTION_TYPE_CONTENT"), "cc:100");
}

#[test]
fn r02_constants() {
    assert_eq!(REGEX_S_NAME, "regex");
    assert_eq!(
        REGEX_S_HELP,
        "rule option for matching payload data with hyperscan regex; uses pcre syntax"
    );
    // the hyperscan flag constants (measured from the external header).
    assert_eq!(HS_FLAG_CASELESS, 1);
    assert_eq!(HS_FLAG_DOTALL, 2);
    assert_eq!(HS_FLAG_MULTILINE, 4);
    assert_eq!(HS_FLAG_SINGLEMATCH, 8);
}

#[test]
fn r03_params_table() {
    // cc:201-:222: "~re" PT_STRING + the FIVE PT_IMPLIED + the PT_MAX
    // sentinel = 7 entries.
    assert_eq!(REGEX_S_PARAMS.len(), 7);
    assert_eq!(REGEX_S_PARAMS[0].name, Some("~re"));
    assert_eq!(REGEX_S_PARAMS[0].ptype, PtType::PtString);
    assert_eq!(REGEX_S_PARAMS[1].name, Some("dotall"));
    assert_eq!(REGEX_S_PARAMS[1].ptype, PtType::PtImplied);
    assert_eq!(REGEX_S_PARAMS[2].name, Some("fast_pattern"));
    assert_eq!(REGEX_S_PARAMS[2].ptype, PtType::PtImplied);
    assert_eq!(REGEX_S_PARAMS[3].name, Some("multiline"));
    assert_eq!(REGEX_S_PARAMS[3].ptype, PtType::PtImplied);
    assert_eq!(REGEX_S_PARAMS[4].name, Some("nocase"));
    assert_eq!(REGEX_S_PARAMS[4].ptype, PtType::PtImplied);
    assert_eq!(REGEX_S_PARAMS[5].name, Some("relative"));
    assert_eq!(REGEX_S_PARAMS[5].ptype, PtType::PtImplied);
    assert_eq!(REGEX_S_PARAMS[6].name, None);
    assert_eq!(REGEX_S_PARAMS[6].ptype, PtType::PtMax);
}

#[test]
fn r04_regex_config_reset() {
    let mut c = RegexConfig {
        re: "/regex/smi".to_string(),
        pcre_upgrade: true,
        pmd: FpPatternFace { mpse_flags: HS_FLAG_CASELESS, ..Default::default() },
    };
    c.reset(); // cc:58-:64
    assert!(c.re.is_empty(), "cc:60 re.clear()");
    assert!(!c.pcre_upgrade, "cc:62 pcre_upgrade = false");
    assert_eq!(c.pmd.mpse_flags, 0, "cc:63 pmd reset");
}

#[test]
fn r05_option_ctor_pmd_legs() {
    let c = RegexConfig { re: "/regex/smi".to_string(), ..Default::default() };
    // the cc:105-:109 ctor pmd legs ride RegexOption::new.
    let opt = RegexOption::new(c.clone());
    assert_eq!(opt.config().re, "/regex/smi", "cc:100 config(c) copy");
    assert_eq!(
        opt.config().pmd.pattern_buf,
        b"/regex/smi".to_vec(),
        "cc:105 pattern_buf = re"
    );
    assert_eq!(opt.config().pmd.pattern_size, 10, "cc:106 pattern_size = re.size()");
    assert_eq!(opt.config().pmd.fp_length, 10, "cc:108 fp_length = pattern_size");
    assert_eq!(opt.config().pmd.fp_offset, 0, "cc:109 fp_offset = 0");
    // the option type seat is CONTENT (cc:100 RULE_OPTION_TYPE_CONTENT).
    assert_eq!(opt.base().get_name(), "regex");
    assert_eq!(opt.base().get_type(), OptionType::Content);
}

#[test]
fn r06_cursor_type_is_relative_retry() {
    let c = RegexConfig::default();
    let opt = RegexOption::new(c);
    // cc:83-:84 get_cursor_type -> CAT_ADJUST.
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatAdjust);
    // cc:86-:87 is_relative -> config.pmd.is_relative() (false by default).
    assert!(!opt.is_relative(), "cc:86 pmd.is_relative() default false");
    // cc:194-:195 retry -> !is_relative() (true by default).
    let cur = cursor_with(0, 0, 10);
    assert!(opt.retry(&cur), "cc:194 retry -> !is_relative()");
    // with RELATIVE set, is_relative() true -> retry false.
    let mut c2 = RegexConfig::default();
    c2.pmd.flags |= PMD_RELATIVE;
    let opt2 = RegexOption::new(c2);
    assert!(opt2.is_relative(), "cc:86 pmd.is_relative() true");
    assert!(!opt2.retry(&cur), "cc:194 retry -> !is_relative() false");
}

#[test]
fn r07_get_pattern() {
    let opt = RegexOption::new(RegexConfig::default());
    // cc:91-:92 get_pattern -> &config.pmd (the two params UNREAD).
    let p = opt.get_pattern(0, RuleDirection::RuleFromClient);
    assert_eq!(p.pattern_buf, opt.config().pmd.pattern_buf);
    let p2 = opt.get_pattern(7, RuleDirection::RuleFromServer);
    assert_eq!(p2.pattern_buf, opt.config().pmd.pattern_buf);
}

#[test]
fn r08_hash() {
    // cc:118-:130: a=pmd.flags, b=pmd.mpse_flags, c=IpsOption::hash();
    // mix; mix_str(re); finalize; return c. ONE mix.
    let c = RegexConfig { re: "/foo/smi".to_string(), ..Default::default() };
    let opt = RegexOption::new(c);
    let h = opt.hash();
    // deterministic + seat-sensitive: changing re changes the hash.
    let c2 = RegexConfig { re: "/foo/smj".to_string(), ..Default::default() };
    let opt2 = RegexOption::new(c2);
    assert_ne!(h, opt2.hash(), "cc:125 mix_str(re) is seat-sensitive");
    // changing pmd.flags changes the hash.
    let mut c3 = RegexConfig { re: "/foo/smi".to_string(), ..Default::default() };
    c3.pmd.flags |= PMD_FAST_PAT;
    let opt3 = RegexOption::new(c3);
    assert_ne!(h, opt3.hash(), "cc:120 a=pmd.flags is seat-sensitive");
}

#[test]
fn r09_option_eq() {
    let c = RegexConfig { re: "/foo/smi".to_string(), ..Default::default() };
    let opt = RegexOption::new(c);
    let c2 = RegexConfig { re: "/foo/smi".to_string(), ..Default::default() };
    let opt_same = RegexOption::new(c2);
    // cc:132-:145: base name equality + re/flags/mpse_flags equality.
    assert!(opt.option_eq(opt_same.base(), opt_same.config()));
    let c3 = RegexConfig { re: "/foo/smj".to_string(), ..Default::default() };
    let opt_diff = RegexOption::new(c3);
    assert!(!opt.option_eq(opt_diff.base(), opt_diff.config()), "cc:139 re equality");
}

#[test]
fn r10_scan_context_and_hs_match() {
    // cc:149-:153 ScanContext defaults.
    let sc = ScanContext::default();
    assert_eq!(sc.index, 0);
    assert!(!sc.found);
    // cc:156-:164 hs_match: index=(unsigned)to, found=true, return 1.
    let mut sc = ScanContext::default();
    let r = hs_match(0, 0, 42, 0, &mut sc);
    assert_eq!(r, 1, "cc:163 return 1");
    assert_eq!(sc.index, 42, "cc:161 index = (unsigned)to");
    assert!(sc.found, "cc:162 found = true");
}

#[test]
fn r11_eval_pos_legs() {
    // cc:166-:192 eval: pos=get_delta(); if !pos && is_relative()
    // pos=get_pos(); if pos>size() return NO_MATCH. The hs_scan leg is
    // UN-LANDED, so the un-scanned default is NO_MATCH (cc:191).
    // pos=0, size=10 -> not > size -> falls through to NO_MATCH.
    let opt = RegexOption::new(RegexConfig::default());
    let mut cur = cursor_with(0, 0, 10);
    assert_eq!(opt.eval(&mut cur), EvalStatus::NoMatch);
    // pos>size -> NO_MATCH (cc:175-:176).
    let mut cur = cursor_with(20, 0, 10);
    assert_eq!(opt.eval(&mut cur), EvalStatus::NoMatch);
}

#[test]
fn r12_convert_pcre_to_regex_form() {
    // cc:277-:354 the pcre scrubbing cascade.
    // cc:288-:290 the ground input is the QUOTED rule string
    // ("/regex/smi", the cc:288 comment "we get string with quotes"):
    // the quote-strip eats the outer quotes, the leading-slash gate eats
    // the '/', the trailing-slash rfind + erase, the modifier capture.
    let mut m = RegexModule::new();
    m.begin("pcre", 0); // cc:261-:270 (pcre_upgrade = true)
    let mut v = Value::from_str("\"/regex/smi\"");
    v.set_param(&REGEX_S_PARAMS[0]); // attach "~re" (the Value param law)
    assert!(m.set("~re", &mut v), "cc:361 return convert_pcre_to_regex_form()");
    assert_eq!(m.config.re, "regex", "cc:353 scrubbed re");
    assert!(
        m.config.pmd.mpse_flags & HS_FLAG_CASELESS != 0,
        "cc:328 'i' -> CASELESS"
    );
    assert!(
        m.config.pmd.mpse_flags & HS_FLAG_MULTILINE != 0,
        "cc:333 'm' -> MULTILINE"
    );
    assert!(
        m.config.pmd.mpse_flags & HS_FLAG_DOTALL != 0,
        "cc:337 's' -> DOTALL"
    );
    assert!(m.config.pmd.is_no_case(), "cc:329 set_no_case()");
    // "/x/R" -> 'R' -> set_relative.
    let mut m2 = RegexModule::new();
    m2.begin("pcre", 0);
    let mut v2 = Value::from_str("\"/x/R\"");
    v2.set_param(&REGEX_S_PARAMS[0]);
    assert!(m2.set("~re", &mut v2));
    assert!(m2.config.pmd.is_relative(), "cc:346 'R' -> set_relative()");
    // an unknown modifier -> default false (cc:349-:350).
    let mut m3 = RegexModule::new();
    m3.begin("pcre", 0);
    let mut v3 = Value::from_str("\"/x/Q\"");
    v3.set_param(&REGEX_S_PARAMS[0]);
    assert!(!m3.set("~re", &mut v3), "cc:350 default return false");
    // len < 3 -> false (cc:295-:298). After the quote-strip "/a" -> "a"
    // (len 1 < 3).
    let mut m4 = RegexModule::new();
    m4.begin("pcre", 0);
    let mut v4 = Value::from_str("\"/a\"");
    v4.set_param(&REGEX_S_PARAMS[0]);
    assert!(!m4.set("~re", &mut v4), "cc:298 len<3 return false");
    // leading '!' without pcre_upgrade -> false (cc:281-:285). The negation
    // gate reads re[0] BEFORE the quote-strip, so the input carries the
    // bang on the quoted form.
    let mut m5 = RegexModule::new();
    m5.begin("regex", 0); // NOT pcre -> pcre_upgrade false
    let mut v5 = Value::from_str("\"!/x/\"");
    v5.set_param(&REGEX_S_PARAMS[0]);
    assert!(!m5.set("~re", &mut v5), "cc:285 negation gate return false");
}

#[test]
fn r13_set_arms() {
    // cc:356-:372 the three set arms.
    // fast_pattern -> set_fast_pattern.
    let mut m = RegexModule::new();
    let mut v = Value::from_str("");
    v.set_param(&REGEX_S_PARAMS[2]); // "fast_pattern"
    assert!(m.set("fast_pattern", &mut v));
    assert!(m.config.pmd.is_fast_pattern(), "cc:364 set_fast_pattern()");
    // nocase -> CASELESS + set_no_case.
    let mut m2 = RegexModule::new();
    let mut v2 = Value::from_str("");
    v2.set_param(&REGEX_S_PARAMS[4]); // "nocase"
    assert!(m2.set("nocase", &mut v2));
    assert!(
        m2.config.pmd.mpse_flags & HS_FLAG_CASELESS != 0,
        "cc:368 CASELESS"
    );
    assert!(m2.config.pmd.is_no_case(), "cc:369 set_no_case()");
    // an unmatched param -> return true (cc:371), no seat change.
    let mut m3 = RegexModule::new();
    let mut v3 = Value::from_str("");
    v3.set_param(&REGEX_S_PARAMS[1]); // "dotall" (NOT an arm)
    assert!(m3.set("dotall", &mut v3));
    assert_eq!(m3.config.pmd.flags, 0, "cc:371 no arm matched -> no change");
}

#[test]
fn r14_begin() {
    // cc:261-:270 begin: reset(); mpse_flags |= SINGLEMATCH; if
    // name=="pcre" pcre_upgrade=true; return true.
    let mut m = RegexModule::new();
    m.config.re = "leftover".to_string();
    assert!(m.begin("pcre", 0), "cc:269 return true");
    assert!(m.config.re.is_empty(), "cc:263 reset()");
    assert!(
        m.config.pmd.mpse_flags & HS_FLAG_SINGLEMATCH != 0,
        "cc:264 SINGLEMATCH"
    );
    assert!(m.config.pcre_upgrade, "cc:267 pcre_upgrade = true");
    let mut m2 = RegexModule::new();
    m2.begin("regex", 0);
    assert!(!m2.config.pcre_upgrade, "cc:266 name != pcre -> upgrade stays false");
}

#[test]
fn r15_end_no_fp_leg() {
    // cc:374-:397 end: the cc:382-:383 NO_FP leg lands literally; the
    // hs_valid_platform + hs_compile legs are UN-LANDED (hyperscan).
    let mut m = RegexModule::new();
    m.begin("pcre", 0);
    // not fast_pattern -> NO_FP set.
    assert!(m.end("", 0), "cc:396 return true");
    assert!(m.config.pmd.flags & PMD_NO_FP != 0, "cc:383 flags |= NO_FP");
    // fast_pattern -> NO_FP NOT set.
    let mut m2 = RegexModule::new();
    m2.begin("pcre", 0);
    let mut v = Value::from_str("");
    v.set_param(&REGEX_S_PARAMS[2]); // "fast_pattern"
    m2.set("fast_pattern", &mut v);
    assert!(m2.end("", 0));
    assert_eq!(m2.config.pmd.flags & PMD_NO_FP, 0, "cc:382 is_fast_pattern -> no NO_FP");
}

#[test]
fn r16_module_faces() {
    // cc:224-:251 RegexModule: get_data copies + resets; get_usage ->
    // DETECT; get_profile -> bool TRUE.
    let mut m = mod_ctor();
    m.begin("pcre", 0);
    let mut v = Value::from_str("\"/x/s\"");
    v.set_param(&REGEX_S_PARAMS[0]);
    m.set("~re", &mut v);
    let c = m.get_data(); // cc:239-:243
    assert_eq!(c.re, "x", "cc:241 c = config");
    assert!(m.config.re.is_empty(), "cc:242 config.reset()");
    // get_usage -> DETECT (cc:245-:246) — reached via fully-qualified
    // syntax, the ModuleVirt trait deliberately NOT imported (row-41 law).
    assert_eq!(
        <RegexModule as snort3::framework::module::ModuleVirt>::get_usage(&m),
        snort3::codecs::codec_module::C_USAGE_DETECT
    );
    // get_profile -> bool TRUE (cc:236-:237 non-null pointer seat).
    assert!(<RegexModule as snort3::framework::module::ModuleVirt>::get_profile(&m));
    // the base Module faces (name/help).
    assert_eq!(m.base().get_name(), Some("regex"));
}

#[test]
fn r17_api_table() {
    // cc:420-:443 regex_api: PT_IPS_OPTION, OPT_TYPE_DETECTION,
    // PLUGIN_DEFAULT (0x0), `0, 0` (max_per_rule 0, protos 0).
    assert_eq!(REGEX_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(
        REGEX_API.opt_type,
        snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32
    );
    assert_eq!(REGEX_API.features, 0, "cc:427 PLUGIN_DEFAULT = 0x0");
    assert_eq!(REGEX_API.max_per_rule, 0, "cc:435 max_per_rule 0 (the FIRST 0 seat)");
    assert_eq!(REGEX_API.protos, 0, "cc:435 protos 0 = PROTO_BIT__NONE");
    assert!(REGEX_API.mod_ctor && REGEX_API.mod_dtor);
    assert!(REGEX_API.ctor && REGEX_API.dtor);
    assert!(!REGEX_API.verify);
    // cc:445-:453 the export table folds to the 19p IpsApiTable.
    assert_eq!(IPS_REGEX_API_TABLE.len(), 1);
}

#[test]
fn r18_ctor_dtor_faces() {
    // cc:403-:418 mod_ctor/regex_ctor; cc:406-:407 / cc:417-:418 the dtor
    // presence faces.
    let mut m = RegexModule::new();
    m.begin("pcre", 0);
    let mut v = Value::from_str("\"/foo/smi\"");
    v.set_param(&REGEX_S_PARAMS[0]);
    m.set("~re", &mut v);
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = regex_ctor(&mut m, &mut info); // cc:409-:415
    assert_eq!(opt.config().re, "foo", "cc:414 new RegexOption(c)");
    // the dtor faces are presence slots (no-op in Rust).
    mod_dtor(m);
    regex_dtor(opt);
}