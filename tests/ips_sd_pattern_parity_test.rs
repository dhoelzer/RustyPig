// tests/ips_sd_pattern_parity_test.rs — row 53 parity twin (ips_sd_pattern.cc
// 533 L + sd_credit_card.cc 136 L @ fe29cbe). Every face mirrors the
// landed src/ips_options/ips_sd_pattern.rs + src/ips_options/sd_credit_card.rs.
// The hyperscan legs (hs_valid_platform / hs_compile / scratcher) are
// UN-LANDED (path-1 posture, KNOWN DEVIATIONS :102 precedent); the pure
// validation / config / hash / api faces pin literally.
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{CursorActionType, EvalStatus, RuleDirection};
use snort3::framework::value::Value;
use snort3::ips_options::ips_sd_pattern::{
    sd_pattern_ctor, validate_us_ssn, validate_us_ssn_nodashes, SdPatternConfig, SdPatternModule,
    SdPatternOption, SD_CREDIT_PATTERN_ALL, SD_EMAIL_PATTERN, SD_PEGS, SD_PATTERN_S_HELP,
    SD_PATTERN_S_NAME, SD_PATTERN_S_PARAMS, SD_SOCIAL_NODASHES_PATTERN, SD_SOCIAL_PATTERN,
    SD_US_PHONE_PATTERN, IPS_SD_PATTERN_API_TABLE,
};
use snort3::ips_options::sd_credit_card::sd_luhn_algorithm;

fn cursor_for(buf: &[u8], delta: usize, pos: usize) -> Cursor {
    let mut c = Cursor::default();
    c.set_delta(delta);
    c.set_pos(pos);
    let _ = buf; // the landed Cursor owns its buffer; the twin pins the
    // window faces (start/length/name) via the delta/pos seats.
    c
}

fn mod_ctor() -> SdPatternModule {
    SdPatternModule::new()
}

fn option_with(pii: &str, threshold: u32) -> SdPatternOption {
    let mut m = mod_ctor();
    m.begin("", 0);
    let mut v = Value::from_str(pii);
    v.set_param(&SD_PATTERN_S_PARAMS[0]); // "~pattern"
    m.set("~pattern", &mut v);
    let mut t = Value::from_str("");
    t.set_i64(threshold as i64);
    t.set_param(&SD_PATTERN_S_PARAMS[1]); // "threshold"
    m.set("threshold", &mut t);
    let _ = m.end("", 0);
    sd_pattern_ctor(&m, &mut IpsInfo::new(
        std::rc::Rc::new(std::cell::RefCell::new(snort3::detection::treenodes::OptTreeNode::new())),
        None,
    ))
}

#[test]
fn r01_statics() {
    // cc:47-:48 s_name / s_help.
    assert_eq!(SD_PATTERN_S_NAME, "sd_pattern", "cc:47");
    assert_eq!(
        SD_PATTERN_S_HELP,
        "rule option for detecting sensitive data",
        "cc:48"
    );
}

#[test]
fn r02_pii_patterns() {
    // cc:50-:54 the five pii pattern macros.
    assert_eq!(SD_SOCIAL_PATTERN, r"([0-8]\d{2}-\d{2}-\d{4})", "cc:50");
    assert_eq!(SD_SOCIAL_NODASHES_PATTERN, r"([0-8]\d{8})", "cc:51");
    assert_eq!(
        SD_CREDIT_PATTERN_ALL,
        r"(\d{4}\D?\d{4}\D?\d{2}\D?\d{2}\D?\d{3,4})",
        "cc:52"
    );
    assert_eq!(SD_EMAIL_PATTERN, r"([a-zA-Z0-9!#$%&'*+\/=?^_`{|}~-]+(?:\.[a-zA-Z0-9!#$%&'*+\/=?^_`{|}~-]+)*@(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)", "cc:53");
    assert_eq!(SD_US_PHONE_PATTERN, r"((?:\+?1[-\.\s]?)?\(?([2-9][0-8]\d)\)?[-\.\s]([2-9]\d{2})[-\.\s](\d{4}))", "cc:54");
}

#[test]
fn r03_pegs() {
    // cc:65-:71 sd_pegs[]: SUM below_threshold, SUM pattern_not_found,
    // SUM terminated, END sentinel.
    assert_eq!(SD_PEGS.len(), 4, "cc:65-:71 four entries");
    assert_eq!(SD_PEGS[0].name, "below_threshold", "cc:67");
    assert_eq!(SD_PEGS[1].name, "pattern_not_found", "cc:68");
    assert_eq!(SD_PEGS[2].name, "terminated", "cc:69");
}

#[test]
fn r04_config_defaults() {
    // cc:75-:101 SdPatternConfig: threshold default 1; validate None;
    // can_be_obfuscated / forced_boundary false.
    let c = SdPatternConfig::default();
    assert_eq!(c.threshold, 1, "cc:81 threshold = 1");
    assert!(c.validate.is_none(), "cc:84 validate = nullptr");
    assert!(!c.can_be_obfuscated, "cc:82 false");
    assert!(!c.forced_boundary, "cc:83 false");
    assert!(c.pii.is_empty(), "cc:80 pii empty");
}

#[test]
fn r05_validate_us_ssn() {
    // cc:142-:153 validate_us_ssn: len != 11 -> false; the area/group/
    // serial cascade (the dash seats are NOT compared).
    assert!(!validate_us_ssn(b"123-45-6789x", 12), "cc:144 len != 11");
    // area 000 -> false (cc:147-:148)
    assert!(!validate_us_ssn(b"000-45-6789", 11), "cc:147 area 000");
    // area 666 -> false (cc:150-:151)
    assert!(!validate_us_ssn(b"666-45-6789", 11), "cc:150 area 666");
    // group 00 -> false (cc:152-:153 region)
    assert!(!validate_us_ssn(b"123-00-6789", 11), "group 00");
    // a valid SSN -> true
    assert!(validate_us_ssn(b"123-45-6789", 11), "valid SSN");
}

#[test]
fn r06_validate_us_ssn_nodashes() {
    // cc:129-:140 validate_us_ssn_nodashes: len != 9 -> false; area/group/
    // serial cascade.
    assert!(!validate_us_ssn_nodashes(b"123456789x", 10), "cc:130 len != 9");
    assert!(!validate_us_ssn_nodashes(b"000456789", 9), "cc:131 area 000");
    assert!(!validate_us_ssn_nodashes(b"666456789", 9), "cc:131 area 666");
    assert!(validate_us_ssn_nodashes(b"123456789", 9), "valid SSN");
}

#[test]
fn r07_luhn() {
    // sd_credit_card.cc :68 SdLuhnAlgorithm. buflen < 15 -> false; first
    // byte not digit or > '6' -> false; the Luhn sum % 10 gate.
    assert!(!sd_luhn_algorithm(b"123", 3), "cc:73 buflen < MIN_CC_BUF_LEN");
    assert!(!sd_luhn_algorithm(b"x234567890123456", 17), "cc:74 first not digit");
    assert!(!sd_luhn_algorithm(b"7234567890123456", 16), "cc:74 first > '6'");
    // a valid Visa test number (passes issuer + length + Luhn).
    assert!(sd_luhn_algorithm(b"4111111111111111", 16), "valid Visa");
    assert!(sd_luhn_algorithm(b"4111-1111-1111-1111", 19), "dashed Visa");
}

#[test]
fn r08_option_ctor_pmd_legs() {
    // cc:187-:190 ctor body: pattern_buf = pii bytes; pattern_size =
    // pii.len(); fp_length = pattern_size; fp_offset = 0.
    let opt = option_with("12345", 1);
    let cfg = opt.config();
    assert_eq!(cfg.pmd.pattern_buf, b"12345", "cc:187 pattern_buf");
    assert_eq!(cfg.pmd.pattern_size, 5, "cc:188 pattern_size");
    assert_eq!(cfg.pmd.fp_length, 5, "cc:189 fp_length");
    assert_eq!(cfg.pmd.fp_offset, 0, "cc:190 fp_offset");
}

#[test]
fn r09_option_base_name() {
    // cc:182 IpsOption(s_name) — the ONE-arg base ctor.
    let opt = option_with("x", 1);
    assert_eq!(opt.base().get_name(), "sd_pattern", "cc:182 base name");
}

#[test]
fn r10_cursor_type_read() {
    // cc:173-:174 get_cursor_type -> CAT_READ (the row-52 CAT_ADJUST
    // difference).
    let opt = option_with("x", 1);
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatRead, "cc:174 CAT_READ");
}

#[test]
fn r11_pattern_face() {
    // cc:168-:169 get_pattern -> &config.pmd (the PatternMatchData seat).
    let opt = option_with("x", 1);
    let pmd = opt.get_pattern(0, RuleDirection::RuleWoDir);
    assert_eq!(pmd.pattern_size, 1, "cc:168-:169 pmd pattern_size");
}

#[test]
fn r12_hash() {
    // cc:199-:213 hash: a = pattern_size; b = IpsOption::hash();
    // c = threshold; ONE mix; mix_str(pii); finalize; return c.
    let a = option_with("12345", 3);
    let b = option_with("12345", 3);
    assert_eq!(a.hash(), b.hash(), "deterministic for identical config");
    let c = option_with("99999", 3);
    assert_ne!(a.hash(), c.hash(), "different pii -> different hash");
    let d = option_with("12345", 7);
    assert_ne!(a.hash(), d.hash(), "different threshold -> different hash");
}

#[test]
fn r13_option_eq() {
    // cc:215-:226 operator==: base name equal AND pii equal (the landed
    // option_eq takes &IpsOption + &SdPatternConfig).
    let a = option_with("abc", 1);
    let b = option_with("abc", 1);
    assert!(a.option_eq(a.base(), b.config()), "cc:87 same pii+threshold -> eq");
    let c = option_with("abc", 5);
    assert!(!a.option_eq(c.base(), c.config()), "cc:87 same pii diff threshold -> not eq");
    let d = option_with("xyz", 1);
    assert!(!a.option_eq(d.base(), d.config()), "different pii -> not eq");
}

#[test]
fn r14_eval_threshold() {
    // cc:337-:353 eval: the hyperscan scan is UN-LANDED (path-1), so the
    // match count is 0 -> the cc:350-:352 nomatch face. threshold 1: 0
    // matches < 1 -> NoMatch.
    let opt = option_with("12345", 1);
    let mut c = cursor_for(b"12345", 0, 0);
    let mut p = snort3::ips_options::ips_sd_pattern::ObfSeat::default();
    let r = opt.eval(&mut c, &mut p);
    assert_eq!(r, EvalStatus::NoMatch, "cc:350-:352 0 matches < threshold");
}

#[test]
fn r15_module_begin_reset() {
    // cc:402-:412 begin: hs_valid_platform gate UN-LANDED; config.reset()
    // + return true land literally.
    let mut m = mod_ctor();
    m.config.pii = "leftover".to_string();
    assert!(m.begin("", 0), "cc:411 return true");
    assert!(m.config.pii.is_empty(), "cc:410 config.reset()");
}

#[test]
fn r16_module_set_arms() {
    // cc:414-:422 set: "~pattern" -> pii = get_unquoted_string();
    // "threshold" -> threshold = get_uint32(); return true.
    let mut m = mod_ctor();
    m.begin("", 0);
    let mut v = Value::from_str("credit_card");
    v.set_param(&SD_PATTERN_S_PARAMS[0]);
    assert!(m.set("~pattern", &mut v), "cc:421 return true");
    assert_eq!(m.config.pii, "credit_card", "cc:417 pii");
    let mut t = Value::from_str("");
    t.set_i64(5);
    t.set_param(&SD_PATTERN_S_PARAMS[1]);
    assert!(m.set("threshold", &mut t));
    assert_eq!(m.config.threshold, 5, "cc:419 threshold");
}

#[test]
fn r17_module_end_aliases() {
    // cc:424-:470 end: the five pii alias arms. email has NO
    // forced_boundary (the ground difference).
    let mut m = mod_ctor();
    m.begin("", 0);
    let mut v = Value::from_str("credit_card");
    v.set_param(&SD_PATTERN_S_PARAMS[0]);
    m.set("~pattern", &mut v);
    assert!(m.end("", 0), "cc:469 return true");
    assert_eq!(m.config.pii, SD_CREDIT_PATTERN_ALL, "cc:428 credit_card alias");
    assert!(m.config.validate.is_some(), "cc:429 validate set");
    assert!(m.config.can_be_obfuscated, "cc:430");
    assert!(m.config.forced_boundary, "cc:431");
    // email arm: NO forced_boundary.
    let mut m2 = mod_ctor();
    m2.begin("", 0);
    let mut v2 = Value::from_str("email");
    v2.set_param(&SD_PATTERN_S_PARAMS[0]);
    m2.set("~pattern", &mut v2);
    assert!(m2.end("", 0));
    assert_eq!(m2.config.pii, SD_EMAIL_PATTERN, "cc:449 email alias");
    assert!(m2.config.can_be_obfuscated, "cc:450");
    assert!(!m2.config.forced_boundary, "cc:447-:451 email NO forced_boundary");
}

#[test]
fn r18_module_faces() {
    // cc:383-:396 get_pegs / get_counts / get_profile / get_usage /
    // get_data (NO reset — the cc:392-:393 ground difference).
    let mut m = mod_ctor();
    m.begin("", 0);
    let mut v = Value::from_str("us_social");
    v.set_param(&SD_PATTERN_S_PARAMS[0]);
    m.set("~pattern", &mut v);
    // get_data copies WITHOUT reset.
    let c = m.get_data();
    assert_eq!(c.pii, "us_social", "cc:393 c = config");
    assert_eq!(m.config.pii, "us_social", "cc:392 NO reset");
    // get_usage -> DETECT (fully-qualified, ModuleVirt NOT imported).
    assert_eq!(
        <SdPatternModule as snort3::framework::module::ModuleVirt>::get_usage(&m),
        snort3::codecs::codec_module::C_USAGE_DETECT
    );
    // get_profile -> bool TRUE (cc:389-:390 non-null pointer seat).
    assert!(<SdPatternModule as snort3::framework::module::ModuleVirt>::get_profile(&m));
    // get_pegs -> Some(SD_PEGS) (cc:383-:384).
    assert!(<SdPatternModule as snort3::framework::module::ModuleVirt>::get_pegs(&m).is_some());
    // base name.
    assert_eq!(m.base().get_name(), Some("sd_pattern"));
}

#[test]
fn r19_api_record() {
    // cc:499-:533 sd_pattern_api + export table.
    let api = &snort3::ips_options::ips_sd_pattern::SD_PATTERN_API;
    assert_eq!(api.name, SD_PATTERN_S_NAME, "cc:508");
    assert_eq!(api.help, SD_PATTERN_S_HELP, "cc:509");
    assert!(api.opt_type == 1, "cc:513 OPT_TYPE_DETECTION");
    assert_eq!(IPS_SD_PATTERN_API_TABLE.len(), 1, "cc:530 one entry");
}
