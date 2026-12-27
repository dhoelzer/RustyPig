//! row 59 parity twin — `ips_content.cc` (900 L) -> `ips_options/ips_content.rs`
//! (1108 L). Every ground face below is read AT RUNTIME from the checkout —
//! never include_str! of ground (the row-26 law).
//!
//! The searcher leg rides the crate's owned `LiteralSearchImpl` enum via
//! `instantiate` (the RAII-vs-explicit-teardown deviation is pinned in
//! KNOWN DEVIATIONS.md row 59). The module lifecycle is begin -> set -> end,
//! matching the ground `ContentModule` ctor/begin/set/end seats.

use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{EvalStatus, IpsOption, IPSAPI_VERSION, OptionType};
use snort3::framework::parameter::Parameter;
use snort3::framework::value::Value;
use snort3::ips_options::ips_content::*;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

fn ground(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", SRC())).expect("ground checkout missing")
}

fn pcc() -> String {
    ground("ips_options/ips_content.cc")
}

// ---------------------------------------------------------------------------
// r01 — ground identity + md5-class anchor faces
// ---------------------------------------------------------------------------
#[test]
fn r01_ground_identity() {
    let g = pcc();
    let lines = g.lines().count();
    // The ground file is the 900-line ips_content.cc from fe29cbe7403a.
    assert!(lines >= 890, "ground line count {lines} < 890");
    assert!(g.contains("class ContentOption : public IpsOption"));
    assert!(g.contains("class ContentModule : public Module"));
    assert!(g.contains("static const IpsApi content_api ="));
    assert!(g.contains("const BaseApi* ips_content[] ="));
    assert!(g.contains("#define s_name \"content\""));
    assert!(g.contains("contentPerfStats"));
}

// ---------------------------------------------------------------------------
// r02 — constant faces (the #define seats)
// ---------------------------------------------------------------------------
#[test]
fn r02_constant_faces() {
    let g = pcc();
    assert!(g.contains("#define s_name \"content\""));
    assert!(g.contains("#define MAX_PATTERN_SIZE 2048"));
    assert!(g.contains("CMF_DISTANCE = 0x1, CMF_WITHIN = 0x2, CMF_OFFSET = 0x4, CMF_DEPTH = 0x8"));
    assert!(g.contains("#define BAD_DISTANCE (CMF_DISTANCE | CMF_OFFSET | CMF_DEPTH)"));
    assert!(g.contains("#define BAD_WITHIN (CMF_WITHIN | CMF_OFFSET | CMF_DEPTH)"));
    assert!(g.contains("#define BAD_OFFSET (CMF_OFFSET | CMF_DISTANCE | CMF_WITHIN)"));
    assert!(g.contains("#define BAD_DEPTH (CMF_DEPTH | CMF_DISTANCE | CMF_WITHIN)"));

    // The crate constants ride the same values.
    assert_eq!(MAX_PATTERN_SIZE, 2048);
    assert_eq!(CMF_DISTANCE, 0x1);
    assert_eq!(CMF_WITHIN, 0x2);
    assert_eq!(CMF_OFFSET, 0x4);
    assert_eq!(CMF_DEPTH, 0x8);
    assert_eq!(S_NAME, "content");
    assert_eq!(S_HELP, "payload rule option for basic pattern matching");
}

// ---------------------------------------------------------------------------
// r03 — the s_params[] table (cc:646-664) rides as S_PARAMS
// ---------------------------------------------------------------------------
#[test]
fn r03_param_table() {
    let g = pcc();
    assert!(g.contains("static const Parameter s_params[] ="));
    assert!(g.contains("PT_MAX"));
    // The eleven named params ride in ground order.
    let names: Vec<&str> = S_PARAMS.iter().filter_map(|p| p.name).collect();
    assert_eq!(
        names,
        vec![
            "~data",
            "nocase",
            "fast_pattern",
            "fast_pattern_offset",
            "fast_pattern_length",
            "offset",
            "depth",
            "distance",
            "within",
            "width",
            "endian",
        ]
    );
    // width default "8", endian default "big", fast_pattern_offset deflt "0".
    let fp_off = S_PARAMS.iter().find(|p| p.name == Some("fast_pattern_offset")).unwrap();
    assert_eq!(fp_off.deflt, Some("0"));
    let width = S_PARAMS.iter().find(|p| p.name == Some("width")).unwrap();
    assert_eq!(width.deflt, Some("8"));
    let endian = S_PARAMS.iter().find(|p| p.name == Some("endian")).unwrap();
    assert_eq!(endian.deflt, Some("big"));
}

// ---------------------------------------------------------------------------
// r04 — ContentModule base face: name/help/params (cc:668-700 ctor)
// ---------------------------------------------------------------------------
#[test]
fn r04_module_base_face() {
    let g = pcc();
    assert!(g.contains("ContentModule() : Module(s_name, s_help, s_params)"));
    assert!(g.contains("get_profile"));
    assert!(g.contains("contentPerfStats"));

    let m = ContentModule::default();
    assert_eq!(m.base().get_name(), Some("content"));
    assert!(!m.base().is_list());
    assert_eq!(m.base().get_help(), Some("payload rule option for basic pattern matching"));
    assert!(m.base().get_parameters().is_some());
    assert_eq!(m.base().get_parameters().unwrap().len(), S_PARAMS.len());
}

// ---------------------------------------------------------------------------
// r05 — ContentOption::new + get_data round-trip (cc:834-856)
// ---------------------------------------------------------------------------
#[test]
fn r05_option_new_get_data() {
    let cd = ContentData::default();
    let co = ContentOption::new(cd);
    // get_data returns the owned seat.
    let _ = co.get_data();
    // get_pattern returns the pmd face.
    let _ = co.get_pattern();
    // cursor type is CAT_ADJUST (cc:838-839).
    assert!(format!("{:?}", co.get_cursor_type()).contains("CatAdjust"));
    // not relative by default.
    assert!(!co.is_relative());
}

// ---------------------------------------------------------------------------
// r06 — parse_content byte-code legs (cc:470-492)
// ---------------------------------------------------------------------------
#[test]
fn r06_parse_content() {
    let g = pcc();
    assert!(g.contains("static void parse_content(ContentData* cd, const char* rule)"));
    assert!(g.contains("cd->set_max_jump_size();"));

    // literal "abc"
    let mut cd = ContentData::default();
    parse_content(&mut cd, b"\"abc\"");
    assert!(!cd.pmd.is_negated());
    assert!(cd.pmd.is_literal());
    assert_eq!(cd.pmd.pattern_size, 3);
    assert_eq!(&cd.pmd.pattern_buf[..], b"abc");

    // negated !"abc"
    let mut cd2 = ContentData::default();
    parse_content(&mut cd2, b"!\"abc\"");
    assert!(cd2.pmd.is_negated());
    assert_eq!(cd2.pmd.pattern_size, 3);

    // invalid byte-code -> size 0
    let mut cd3 = ContentData::default();
    parse_content(&mut cd3, b"nothex");
    assert_eq!(cd3.pmd.pattern_size, 0);

    // hex literal "|41 42|" wrapped in quotes -> "AB"
    let mut cd4 = ContentData::default();
    parse_content(&mut cd4, b"\"|41 42|\"");
    assert_eq!(cd4.pmd.pattern_size, 2);
    assert_eq!(&cd4.pmd.pattern_buf[..], b"AB");
}

// ---------------------------------------------------------------------------
// r07 — eval match / negated semantics (cc:158-168 + cc:431-441)
// ---------------------------------------------------------------------------
#[test]
fn r07_eval_match() {
    let g = pcc();
    assert!(g.contains("EvalStatus eval(Cursor& c, Packet*) override"));
    assert!(g.contains("return CheckANDPatternMatch(config, c);"));
    assert!(g.contains("found ^= idx->pmd.is_negated();"));

    // plain match
    let mut co = build(&[sv("~data", "\"abc\"")]);
    let mut c = cursor_of(b"xxabcxx");
    assert_eq!(co.eval(&mut c), EvalStatus::Match);
    assert_eq!(c.get_pos(), 5);

    // negated pattern, present in buffer -> NoMatch (XOR flips)
    let mut con = build(&[sv("~data", "!\"abc\"")]);
    let mut cn = cursor_of(b"xxabcxx");
    assert_eq!(con.eval(&mut cn), EvalStatus::NoMatch);

    // negated pattern, absent from buffer -> Match (XOR flips)
    let mut con2 = build(&[sv("~data", "!\"zzz\"")]);
    let mut cn2 = cursor_of(b"xxabcxx");
    assert_eq!(con2.eval(&mut cn2), EvalStatus::Match);
}

// ---------------------------------------------------------------------------
// r08 — nocase leg (cc:106-setter + the no_case match path)
// ---------------------------------------------------------------------------
#[test]
fn r08_nocase() {
    let mut co = build(&[sv("~data", "\"ABC\""), sv("nocase", "")]);
    assert!(co.get_pattern().is_no_case());
    let mut c = cursor_of(b"xxabcxx");
    assert_eq!(co.eval(&mut c), EvalStatus::Match);
    assert_eq!(c.get_pos(), 5);
}

// ---------------------------------------------------------------------------
// r09 — depth leg (cc:528-557 parse_depth + the depth match window)
// ---------------------------------------------------------------------------
#[test]
fn r09_depth() {
    let g = pcc();
    assert!(g.contains("static void parse_depth(ContentData* cd, const char* data)"));

    // P2d RE-PIN (depth-bounded search, ips_content.cc:396-:397
    // `search(search_handle, base, (unsigned)depth)`): ground's BM searchers
    // gate on `while ( buffer_len >= pattern_len )` (boyer_moore_search.cc
    // :58/:75), so depth BOUNDS the window — the pattern must fit fully
    // within [pos, pos+depth). The pre-P2d pin here asserted Match for
    // depth:3 over b"xxabcxx", which encoded the pre-fix UNBOUNDED search
    // (the match starts at 2 and ends at 5, outside the 3-byte window).
    // depth 3 admits only buffer[0..3] = "xxa" -> NoMatch.
    let mut co = build(&[sv("~data", "\"abc\""), sv("depth", "3")]);
    let mut c = cursor_of(b"xxabcxx");
    assert_eq!(co.eval(&mut c), EvalStatus::NoMatch);

    // depth 5 admits the window buffer[0..5] = "xxabc" (abc at 2..5, fully
    // inside) -> Match. Positive coverage the pre-P2d pin lacked.
    let mut co5 = build(&[sv("~data", "\"abc\""), sv("depth", "5")]);
    let mut c5 = cursor_of(b"xxabcxx");
    assert_eq!(co5.eval(&mut c5), EvalStatus::Match);

    // depth 2 does not admit the 3-byte pattern window (cc:392-:393
    // `pattern_size > depth` -> false, unchanged by the fix).
    let mut co2 = build(&[sv("~data", "\"abc\""), sv("depth", "2")]);
    let mut c2 = cursor_of(b"xxabcxx");
    assert_eq!(co2.eval(&mut c2), EvalStatus::NoMatch);
}

// ---------------------------------------------------------------------------
// r10 — within leg (cc:591+ parse_within)
// ---------------------------------------------------------------------------
#[test]
fn r10_within() {
    let g = pcc();
    assert!(g.contains("static void parse_within(ContentData* cd, const char* data)"));

    // P2d RE-PIN (depth-bounded search, ips_content.cc:396-:397): within:N
    // writes pmd.depth (cc:607) and set_relative()s (cc:620); for a fresh
    // cursor the relative leg reads get_pos()==0, so within:N is the same
    // depth-bounded window as depth:N. within:4 over b"xxabcxx" admits only
    // buffer[0..4] = "xxab" -> the 3-byte pattern does not fit -> NoMatch.
    // The pre-P2d pin here asserted Match, encoding the pre-fix UNBOUNDED
    // search (the match at 2..5 ends outside the 4-byte window).
    let mut co = build(&[sv("~data", "\"abc\""), sv("within", "4")]);
    let mut c = cursor_of(b"xxabcxx");
    assert_eq!(co.eval(&mut c), EvalStatus::NoMatch);

    // within 6 admits buffer[0..6] = "xxabcx" (abc at 2..5, fully inside)
    // -> Match. Positive coverage the pre-P2d pin lacked.
    let mut co6 = build(&[sv("~data", "\"abc\""), sv("within", "6")]);
    let mut c6 = cursor_of(b"xxabcxx");
    assert_eq!(co6.eval(&mut c6), EvalStatus::Match);
}

// ---------------------------------------------------------------------------
// r11 — offset leg (cc:496-527 parse_offset)
// ---------------------------------------------------------------------------
#[test]
fn r11_offset() {
    let g = pcc();
    assert!(g.contains("static void parse_offset(ContentData* cd, const char* data)"));

    // offset 3 skips the abc at pos 2.
    let mut co = build(&[sv("~data", "\"abc\""), sv("offset", "3")]);
    let mut c = cursor_of(b"xxabcxx");
    assert_eq!(co.eval(&mut c), EvalStatus::NoMatch);
}

// ---------------------------------------------------------------------------
// r12 — option_eq (cc:247-272 operator== + same_buffers cc:221+)
// ---------------------------------------------------------------------------
#[test]
fn r12_option_eq() {
    let g = pcc();
    assert!(g.contains("bool ContentOption::operator==(const IpsOption& ips) const"));
    assert!(g.contains("if ( !IpsOption::operator==(ips) )"));
    assert!(g.contains("static bool same_buffers("));

    let a = build(&[sv("~data", "\"abc\"")]);
    let b = build(&[sv("~data", "\"abc\"")]);
    let d = build(&[sv("~data", "\"abd\"")]);
    let other = IpsOption::new("content", OptionType::Content);
    assert!(a.option_eq(&other, b.get_data()));
    assert!(!a.option_eq(&other, d.get_data()));

    // The base gate is name-only (ground IpsOption::operator== is strcmp),
    // so a same-name option with a different type still passes the base
    // gate; the flowbit seat is equal here by design.
    let flowbit = IpsOption::new("content", OptionType::Flowbit);
    assert!(a.option_eq(&flowbit, b.get_data()));
    // a different NAME fails the base gate.
    let other_name = IpsOption::new("ftp_command", OptionType::Content);
    assert!(!a.option_eq(&other_name, b.get_data()));
}

// ---------------------------------------------------------------------------
// r13 — hash determinism (cc:190+ ContentOption::hash)
// ---------------------------------------------------------------------------
#[test]
fn r13_hash() {
    let g = pcc();
    assert!(g.contains("uint32_t ContentOption::hash() const"));

    let h1 = build(&[sv("~data", "\"abc\"")]).hash();
    let h2 = build(&[sv("~data", "\"abc\"")]).hash();
    assert_eq!(h1, h2);

    // different content -> different hash (not asserted strictly, but the
    // two known-distinct patterns must not collide on these inputs).
    let h3 = build(&[sv("~data", "\"abd\"")]).hash();
    assert_ne!(h1, h3);
}

// ---------------------------------------------------------------------------
// r14 — retry face (cc:170-183 free retry + cc:185 ContentOption::retry)
// ---------------------------------------------------------------------------
#[test]
fn r14_retry_face() {
    let g = pcc();
    assert!(g.contains("static inline bool retry(const PatternMatchData& pmd, const Cursor& c)"));
    assert!(g.contains("bool ContentOption::retry(Cursor& c)"));
    assert!(g.contains("if ( pmd.is_negated() )"));
    assert!(g.contains("if ( !pmd.depth )"));

    // plain content, cursor inside buffer -> retry true.
    let co = build(&[sv("~data", "\"abc\"")]);
    let c = cursor_of(b"xxabcxx");
    assert!(co.retry(&c));

    // negated content -> retry false (cc:171-172).
    let con = build(&[sv("~data", "!\"abc\"")]);
    let cn = cursor_of(b"xxabcxx");
    assert!(!con.retry(&cn));

    // cursor past end -> retry false (cc:175-176).
    let mut past = cursor_of(b"");
    past.set_pos(5);
    assert!(!co.retry(&past));
}

// ---------------------------------------------------------------------------
// r15 — ContentModule lifecycle: begin -> set -> end (cc:699-860)
// ---------------------------------------------------------------------------
#[test]
fn r15_module_lifecycle() {
    let g = pcc();
    assert!(g.contains("ContentData* ContentModule::get_data()"));
    assert!(g.contains("bool ContentModule::end(const char*, int, SnortConfig*)"));
    assert!(g.contains("bool ContentModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(g.contains("cd->setup_bm();"));

    let mut m = ContentModule::default();
    assert!(ContentModule::begin(&mut m));
    let mut v = str_val("~data", "\"abc\"");
    assert!(ContentModule::set(&mut m, &mut v));
    assert!(ContentModule::end(&mut m));
    let cd = m.get_data();
    assert!(cd.is_some());
    // get_data takes the seat (cc:699-703: tmp = cd; cd = nullptr).
    assert!(m.get_data().is_none());
}

// ---------------------------------------------------------------------------
// r16 — fast_pattern gates (cc:716-730 ParseError return-false legs)
// ---------------------------------------------------------------------------
#[test]
fn r16_fast_pattern_gates() {
    // fp_offset=5 >= pattern_size=2 -> end false (cc:716-722).
    let mut m = ContentModule::default();
    assert!(ContentModule::begin(&mut m));
    let mut v = str_val("~data", "\"ab\"");
    assert!(ContentModule::set(&mut m, &mut v));
    let mut v2 = num_val("fast_pattern_offset", 5);
    assert!(ContentModule::set(&mut m, &mut v2));
    assert!(!ContentModule::end(&mut m));

    // fp_length=5 > pattern_size=2 -> end false (cc:723-730).
    let mut m2 = ContentModule::default();
    assert!(ContentModule::begin(&mut m2));
    let mut v = str_val("~data", "\"ab\"");
    assert!(ContentModule::set(&mut m2, &mut v));
    let mut v2 = num_val("fast_pattern_length", 5);
    assert!(ContentModule::set(&mut m2, &mut v2));
    assert!(!ContentModule::end(&mut m2));

    // valid fp_length=2 == pattern_size -> end true.
    let mut m3 = ContentModule::default();
    assert!(ContentModule::begin(&mut m3));
    let mut v = str_val("~data", "\"ab\"");
    assert!(ContentModule::set(&mut m3, &mut v));
    let mut v2 = num_val("fast_pattern_length", 2);
    assert!(ContentModule::set(&mut m3, &mut v2));
    assert!(ContentModule::end(&mut m3));
}

// ---------------------------------------------------------------------------
// r17 — content_api record (cc:866-891)
// ---------------------------------------------------------------------------
#[test]
fn r17_content_api() {
    let g = pcc();
    assert!(g.contains("static const IpsApi content_api ="));
    assert!(g.contains("PT_IPS_OPTION"));
    assert!(g.contains("OPT_TYPE_DETECTION"));
    assert!(g.contains("content_ctor"));
    assert!(g.contains("content_dtor"));

    let api = content_api();
    assert_eq!(api.name, "content");
    assert_eq!(api.api_version, IPSAPI_VERSION);
    assert_eq!(api.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(api.ctor);
    assert!(api.dtor);
}

// ---------------------------------------------------------------------------
// r18 — width/endian legs (cc:820-860 set dispatch)
// ---------------------------------------------------------------------------
#[test]
fn r18_width_endian() {
    let g = pcc();
    assert!(g.contains("get_uint8()"));
    assert!(g.contains("char_width"));
    assert!(g.contains("little_endian"));
}

// ---------------------------------------------------------------------------
// r19 — docs rows tripwires: the row-59 faces ride the FOURTH-to-last section
// of KNOWN DEVIATIONS.md (the row-60 + row-61 + row-62 sections are now LAST
// and THIRD/SECOND-to-LAST, the APP-END law; the row-58 pcre precedent) and
// the PORTING_PLAN rider.
// ---------------------------------------------------------------------------
#[test]
fn r19_docs_rows_tripwires() {
    let kd = std::fs::read_to_string("/opt/data/snort3-rust/KNOWN DEVIATIONS.md").unwrap();
    // Row-76 demotion: the row-59 face rides the TWENTY-EIGHTH-to-last section.
    let sections: Vec<&str> = kd.rsplit("## ").collect();
    assert!(sections.len() >= 84, "KNOWN DEVIATIONS must carry >= thirty-three sections");
    // The row-59 section is located BY CONTENT (its title is unique) — a
    // hardcoded positional index rots on every KD append (it had drifted
    // off ips_content), so position() is the drift-proof face.
    let row59 = sections
        .iter()
        .position(|s| s.starts_with("ips_options/ips_content "))
        .expect("the row 59 ips_content section must exist");
    let twenty_seventh_to_last = sections[row59];
    assert!(twenty_seventh_to_last.contains("row 59"), "twenty-ninth-to-last KD section must be row 59");
    assert!(twenty_seventh_to_last.contains("ips_content"), "row 59 section must cite the module name");
    // Hyphen-carrier law: the joined token never rides the docs.
    assert!(!twenty_seventh_to_last.contains("ips-content"), "joined content token must not ride the docs");

    let pp = std::fs::read_to_string("/opt/data/snort3-rust/PORTING_PLAN.md").unwrap();
    assert!(pp.contains("row 59"), "PORTING_PLAN must carry the row-59 rider");
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn param(name: &str) -> &'static Parameter {
    S_PARAMS.iter().find(|p| p.name == Some(name)).unwrap()
}

fn cursor_of(b: &[u8]) -> Cursor {
    let mut c = Cursor::default();
    c.set("", b, false);
    c
}

fn str_val(name: &str, val: &str) -> Value {
    let mut v = Value::from_str(val);
    v.set_param(param(name));
    v
}

fn num_val(name: &str, n: u64) -> Value {
    let mut v = Value::from_u64(n);
    v.set_param(param(name));
    v
}

/// (name, string-value) pair for the build helper.
fn sv(name: &'static str, val: &str) -> (&'static str, Value) {
    (name, str_val(name, val))
}

fn build(specs: &[(&'static str, Value)]) -> ContentOption {
    let mut m = ContentModule::default();
    assert!(ContentModule::begin(&mut m));
    for (name, v) in specs {
        let mut vv = v.clone();
        assert!(ContentModule::set(&mut m, &mut vv), "set {}", name);
    }
    assert!(ContentModule::end(&mut m));
    ContentOption::new(m.get_data().unwrap())
}