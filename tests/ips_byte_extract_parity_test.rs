//! row 61 parity twin — `ips_byte_extract.cc` (1167 L) -> `ips_options/ips_byte_extract.rs`
//!
//! The `byte_extract` integer-variable rule option. The ground has NO
//! `ips_byte_extract.h`; the .cc is SELF-CONTAINED (md5 db1d75f8, ground
//! fe29cbe7403a 2026-11-05). The module face is `ExtractModule`, the option
//! face is `ByteExtractOption` over a `ByteExtractData` seat, and the crate
//! rides the already-landed `src/detection/extract.rs` substrate (`ByteData`,
//! `extract_data`, `set_var_value_by_index`, `add_var_name_to_list`,
//! `num_bytes_in_bitmask`, `set_byte_order`).
//!
//! Every test below reads the ground at RUNTIME via `std::fs::read_to_string`
//! (never `include_str!` ground) and asserts the byte_extract anchors still
//! ride the pinned source; a drift tripwire pins the ground face. The row-61
//! KNOWN DEVIATIONS section rides LAST (the app-end law); the generic
//! last-section walkers flip to row 61 IN-COMMIT (the row-58/59/60 precedent).

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::extract::{
    add_var_name_to_list, clear_ips_options_vars, ExtractCursor, ExtractPacketView, ENDIAN_BIG,
    ENDIAN_LITTLE, IPS_OPTIONS_NO_VAR,
};
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{
    CursorActionType, EvalStatus, IPSAPI_VERSION, PT_IPS_OPTION,
    RuleOptType,
};
use snort3::framework::value::Value;
use snort3::ips_options::ips_byte_extract::*;
use snort3::log::messages::LogEngine;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_byte_extract.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_byte_extract.cc must be readable")
}

// ---------------------------------------------------------------------------
// the Value / cursor / build helpers (the ips_byte_jump.rs twin posture)
// ---------------------------------------------------------------------------

/// Look up the real `S_PARAMS` entry by name — the twin must never hand-build
/// a Parameter, or `Value::is(name)` would compare the wrong param face.
fn param(name: &str) -> &'static snort3::framework::parameter::Parameter {
    S_PARAMS
        .iter()
        .find(|p| p.name == Some(name))
        .unwrap_or_else(|| panic!("param {} not in S_PARAMS", name))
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



/// A numeric seat Value: the C parse path populates BOTH the `.str` seat
/// (which `strtol()` reads, value.rs :323) AND the numeric seat (which
/// `get_uint8/16/32()` reads, value.rs :210-:240). So a numeric Value rides
/// `.str` via `set_str` AND `.unum` via `set_u64` — the C Value carries both
/// seats, never one alone (the row-60 num_val posture).
fn num_val(name: &str, n: u64) -> Value {
    let mut v = Value::from_str(&n.to_string());
    v.set_u64(n);
    v.set_param(param(name));
    v
}

/// begin -> set -> end -> get_data, the cc:313/:373/:380 lifecycle. The end()
/// face takes the LogEngine seat (the ParseError legs).
fn build(specs: &[(&'static str, Value)]) -> ByteExtractData {
    clear_ips_options_vars();
    let mut m = ExtractModule::default();
    assert!(ExtractModule::begin(&mut m));
    for (name, v) in specs {
        let mut vv = v.clone();
        assert!(ExtractModule::set(&mut m, &mut vv), "set {}", name);
    }
    let mut log = LogEngine::default();
    assert!(ExtractModule::end(&mut m, &mut log));
    m.get_data()
}

/// A cursor + extract-packet-view + extract-cursor triple over the same
/// bytes (the ground tests build the cursor straight off p.data/p.dsize).
fn triple_of(b: &[u8]) -> (Cursor, ExtractPacketView<'_>, ExtractCursor) {
    let view = ExtractPacketView::new(b);
    let ec = ExtractCursor::from_packet(&view);
    let c = cursor_of(b);
    (c, view, ec)
}

fn info() -> IpsInfo {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    IpsInfo::new(otn, None)
}

// ---------------------------------------------------------------------------
// r01 — the ground drift tripwire (the byte_extract anchors still ride)
// ---------------------------------------------------------------------------

#[test]
fn r01_ground_drift_tripwires() {
    let g = ground();
    // cc:151 the multiplier seat.
    assert!(g.contains("value *= config.multiplier;"), "cc:151 multiplier");
    // cc:157-:159 the cursor-move tail.
    assert!(g.contains("c.add_pos(config.offset + bytes_read)"), "cc:158 add_pos");
    assert!(g.contains("c.set_pos(config.offset + bytes_read)"), "cc:159 set_pos");
    // cc:168/:172 the alignment arms.
    assert!(g.contains("value + 4 - (value % 4)"), "cc:168 align 4");
    assert!(g.contains("value + 2 - (value % 2)"), "cc:172 align 2");
    // cc:394 the var registration.
    assert!(g.contains("AddVarNameToList(data.name)"), "cc:394 AddVarNameToList");
}

// ---------------------------------------------------------------------------
// r02 — the name + help faces (cc:46, cc:48-:49)
// ---------------------------------------------------------------------------

#[test]
fn r02_name_and_help() {
    assert_eq!(S_NAME, "byte_extract");
    assert_eq!(S_HELP, "rule option to convert data to an integer variable");

    let g = ground();
    assert!(g.contains("#define s_name \"byte_extract\""));
    assert!(g.contains("rule option to convert data to an integer variable"));
}

// ---------------------------------------------------------------------------
// r03 — the s_params[] table (cc:246-:291)
// ---------------------------------------------------------------------------

#[test]
fn r03_s_params_table() {
    // The fourteen params ride the slice length; PT_MAX rides the length.
    assert_eq!(S_PARAMS.len(), 14);

    let names: Vec<&str> = S_PARAMS.iter().filter_map(|p| p.name).collect();
    let expected = [
        "~count", "~offset", "~name", "relative", "multiplier", "align", "big", "little",
        "dce", "string", "dec", "hex", "oct", "bitmask",
    ];
    assert_eq!(names, expected);

    // The type arms: ~count/~offset/multiplier/align/bitmask are PT_INT,
    // ~name is PT_STRING, the rest PT_IMPLIED.
    use snort3::framework::parameter::Type;
    let t = |n: &str| S_PARAMS.iter().find(|p| p.name == Some(n)).unwrap().ptype;
    assert_eq!(t("~count"), Type::PtInt);
    assert_eq!(t("~offset"), Type::PtInt);
    assert_eq!(t("~name"), Type::PtString);
    assert_eq!(t("relative"), Type::PtImplied);
    assert_eq!(t("multiplier"), Type::PtInt);
    assert_eq!(t("align"), Type::PtInt);
    assert_eq!(t("big"), Type::PtImplied);
    assert_eq!(t("little"), Type::PtImplied);
    assert_eq!(t("dce"), Type::PtImplied);
    assert_eq!(t("string"), Type::PtImplied);
    assert_eq!(t("dec"), Type::PtImplied);
    assert_eq!(t("hex"), Type::PtImplied);
    assert_eq!(t("oct"), Type::PtImplied);
    assert_eq!(t("bitmask"), Type::PtInt);

    // The defaults: multiplier "1", align "0".
    let dflt = |n: &str| S_PARAMS.iter().find(|p| p.name == Some(n)).unwrap().deflt;
    assert_eq!(dflt("multiplier"), Some("1"));
    assert_eq!(dflt("align"), Some("0"));

    let g = ground();
    assert!(g.contains("\"~count\""));
    assert!(g.contains("\"~offset\""));
    assert!(g.contains("\"~name\""));
    assert!(g.contains("\"bitmask\""));
    assert!(g.contains("PT_MAX"));
}

// ---------------------------------------------------------------------------
// r04 — the ~count arm (cc:328)
// ---------------------------------------------------------------------------

#[test]
fn r04_count_arm() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v"))]);
    assert_eq!(d.base_data.bytes_to_extract, 4);

    let g = ground();
    assert!(g.contains("data.bytes_to_extract = v.get_uint8()"));
}

// ---------------------------------------------------------------------------
// r05 — the ~offset numeric arm (cc:331)
// ---------------------------------------------------------------------------

#[test]
fn r05_offset_numeric_arm() {
    let d = build(&[("~count", num_val("~count", 4)), ("~offset", num_val("~offset", 16)), ("~name", str_val("~name", "v"))]);
    assert_eq!(d.base_data.offset, 16);

    let g = ground();
    assert!(g.contains("data.offset = v.get_int32()"));
}

// ---------------------------------------------------------------------------
// r06 — the ~name string arm (cc:334)
// ---------------------------------------------------------------------------

#[test]
fn r06_name_arm() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "alpha"))]);
    assert_eq!(d.name, "alpha");

    let g = ground();
    assert!(g.contains("data.name = snort_strdup(v.get_string())"));
}

// ---------------------------------------------------------------------------
// r07 — the relative arm (cc:337)
// ---------------------------------------------------------------------------

#[test]
fn r07_relative_arm() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v")), ("relative", str_val("relative", ""))]);
    assert!(d.base_data.relative_flag);

    let g = ground();
    assert!(g.contains("data.relative_flag = 1"));
}

// ---------------------------------------------------------------------------
// r08 — the align arm (cc:340)
// ---------------------------------------------------------------------------

#[test]
fn r08_align_arm() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v")), ("align", num_val("align", 4))]);
    assert_eq!(d.align, 4);

    let g = ground();
    assert!(g.contains("data.align = v.get_uint8()"));
}

// ---------------------------------------------------------------------------
// r09 — the multiplier arm (cc:343)
// ---------------------------------------------------------------------------

#[test]
fn r09_multiplier_arm() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v")), ("multiplier", num_val("multiplier", 8))]);
    assert_eq!(d.multiplier, 8);

    let g = ground();
    assert!(g.contains("data.multiplier = v.get_uint16()"));
}

// ---------------------------------------------------------------------------
// r10 — the endian arms (cc:346/:349/:352)
// ---------------------------------------------------------------------------

#[test]
fn r10_endian_arms() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v")), ("little", str_val("little", ""))]);
    assert_eq!(d.base_data.endianness, ENDIAN_LITTLE);

    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v")), ("big", str_val("big", ""))]);
    assert_eq!(d.base_data.endianness, ENDIAN_BIG);

    let g = ground();
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_BIG, \"byte_extract\")"));
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_LITTLE, \"byte_extract\")"));
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_FUNC, \"byte_extract\")"));
}

// ---------------------------------------------------------------------------
// r11 — the string/base arms (cc:355-:364)
// ---------------------------------------------------------------------------

#[test]
fn r11_base_arms() {
    // string -> string_convert_flag + base 10.
    let d = build(&[("~count", num_val("~count", 2)), ("~name", str_val("~name", "v")), ("string", str_val("string", ""))]);
    assert!(d.base_data.string_convert_flag);
    assert_eq!(d.base_data.base, 10);

    // hex -> base 16 (the cc:224 gate: base without the string arg fails
    // verify, so the string arg rides FIRST to set the flag, then hex
    // overrides the base to 16 — the ground set-arm order, cc:355 then
    // cc:362).
    let d = build(&[("~count", num_val("~count", 2)), ("~name", str_val("~name", "v")), ("string", str_val("string", "")), ("hex", str_val("hex", ""))]);
    assert_eq!(d.base_data.base, 16);
    assert!(d.base_data.string_convert_flag);

    // oct -> base 8 (same string-first posture).
    let d = build(&[("~count", num_val("~count", 2)), ("~name", str_val("~name", "v")), ("string", str_val("string", "")), ("oct", str_val("oct", ""))]);
    assert_eq!(d.base_data.base, 8);

    let g = ground();
    assert!(g.contains("data.string_convert_flag = 1"));
    assert!(g.contains("data.base = 10"));
    assert!(g.contains("data.base = 16"));
    assert!(g.contains("data.base = 8"));
}

// ---------------------------------------------------------------------------
// r12 — the bitmask arm (cc:367)
// ---------------------------------------------------------------------------

#[test]
fn r12_bitmask_arm() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v")), ("bitmask", num_val("bitmask", 0xff))]);
    assert_eq!(d.base_data.bitmask_val, 0xff);

    let g = ground();
    assert!(g.contains("data.bitmask_val = v.get_uint32()"));
}

// ---------------------------------------------------------------------------
// r13 — the end() default-endian leg (cc:320-:321)
// ---------------------------------------------------------------------------

#[test]
fn r13_end_default_endian() {
    clear_ips_options_vars();
    let mut m = ExtractModule::default();
    assert!(ExtractModule::begin(&mut m));
    let mut c = num_val("~count", 4);
    assert!(ExtractModule::set(&mut m, &mut c));
    let mut n = str_val("~name", "v");
    assert!(ExtractModule::set(&mut m, &mut n));
    // No endian param: end() defaults endianness to ENDIAN_BIG.
    let mut log = LogEngine::default();
    assert!(ExtractModule::end(&mut m, &mut log));
    assert_eq!(m.get_data().base_data.endianness, ENDIAN_BIG);

    let g = ground();
    assert!(g.contains("if (!data.endianness)"));
    assert!(g.contains("data.endianness = ENDIAN_BIG;"));
}

// ---------------------------------------------------------------------------
// r14 — the verify max-bytes gate (cc:184-:189)
// ---------------------------------------------------------------------------

#[test]
fn r14_end_max_bytes_gate() {
    clear_ips_options_vars();
    let mut m = ExtractModule::default();
    assert!(ExtractModule::begin(&mut m));
    // ~count 5 bytes without a string prefix: > MAX_BYTES_TO_GRAB (4) -> false.
    let mut c = num_val("~count", 5);
    assert!(ExtractModule::set(&mut m, &mut c));
    let mut n = str_val("~name", "v");
    assert!(ExtractModule::set(&mut m, &mut n));
    let mut log = LogEngine::default();
    assert!(!ExtractModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("cannot extract more than"));
    assert!(g.contains("MAX_BYTES_TO_GRAB"));
}

// ---------------------------------------------------------------------------
// r15 — the verify string-count gate (cc:191-:196)
// ---------------------------------------------------------------------------

#[test]
fn r15_end_string_count_gate() {
    clear_ips_options_vars();
    let mut m = ExtractModule::default();
    assert!(ExtractModule::begin(&mut m));
    // string conversion with ~count 11: > PARSELEN (10) -> false.
    let mut c = num_val("~count", 11);
    assert!(ExtractModule::set(&mut m, &mut c));
    let mut n = str_val("~name", "v");
    assert!(ExtractModule::set(&mut m, &mut n));
    let mut s = str_val("string", "");
    assert!(ExtractModule::set(&mut m, &mut s));
    let mut log = LogEngine::default();
    assert!(!ExtractModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("cannot process more than"));
    assert!(g.contains("PARSELEN"));
}

// ---------------------------------------------------------------------------
// r16 — the verify align gate (cc:198-:203)
// ---------------------------------------------------------------------------

#[test]
fn r16_end_align_gate() {
    clear_ips_options_vars();
    let mut m = ExtractModule::default();
    assert!(ExtractModule::begin(&mut m));
    let mut c = num_val("~count", 4);
    assert!(ExtractModule::set(&mut m, &mut c));
    let mut n = str_val("~name", "v");
    assert!(ExtractModule::set(&mut m, &mut n));
    // align 3 is invalid (only 0/2/4 ride).
    let mut a = num_val("align", 3);
    assert!(ExtractModule::set(&mut m, &mut a));
    let mut log = LogEngine::default();
    assert!(!ExtractModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("invalid argument"));
    assert!(g.contains("'align'"));
}

// ---------------------------------------------------------------------------
// r17 — the verify name gate (cc:212-:222)
// ---------------------------------------------------------------------------

#[test]
fn r17_end_name_gate() {
    // No name -> false.
    clear_ips_options_vars();
    let mut m = ExtractModule::default();
    assert!(ExtractModule::begin(&mut m));
    let mut c = num_val("~count", 4);
    assert!(ExtractModule::set(&mut m, &mut c));
    let mut log = LogEngine::default();
    assert!(!ExtractModule::end(&mut m, &mut log));

    // A digit-leading name -> false.
    clear_ips_options_vars();
    let mut m = ExtractModule::default();
    assert!(ExtractModule::begin(&mut m));
    let mut c = num_val("~count", 4);
    assert!(ExtractModule::set(&mut m, &mut c));
    let mut n = str_val("~name", "1bad");
    assert!(ExtractModule::set(&mut m, &mut n));
    let mut log = LogEngine::default();
    assert!(!ExtractModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("must include variable name"));
    assert!(g.contains("starts with a digit"));
}

// ---------------------------------------------------------------------------
// r18 — the verify base gate (cc:224-:231)
// ---------------------------------------------------------------------------

#[test]
fn r18_end_base_gate() {
    // base set (hex) without the string arg -> false.
    clear_ips_options_vars();
    let mut m = ExtractModule::default();
    assert!(ExtractModule::begin(&mut m));
    let mut c = num_val("~count", 4);
    assert!(ExtractModule::set(&mut m, &mut c));
    let mut n = str_val("~name", "v");
    assert!(ExtractModule::set(&mut m, &mut n));
    let mut h = str_val("hex", "");
    assert!(ExtractModule::set(&mut m, &mut h));
    let mut log = LogEngine::default();
    assert!(!ExtractModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("string conversion type"));
}

// ---------------------------------------------------------------------------
// r19 — the verify bitmask gate (cc:233-:237)
// ---------------------------------------------------------------------------

#[test]
fn r19_end_bitmask_gate() {
    // bitmask 0xff000000 needs 4 bytes (numBytesInBitmask) but ~count is 3
    // -> the cc:233-:237 gate trips -> false.
    clear_ips_options_vars();
    let mut m = ExtractModule::default();
    assert!(ExtractModule::begin(&mut m));
    let mut c = num_val("~count", 3);
    assert!(ExtractModule::set(&mut m, &mut c));
    let mut n = str_val("~name", "v");
    assert!(ExtractModule::set(&mut m, &mut n));
    let mut bm = num_val("bitmask", 0xff000000);
    assert!(ExtractModule::set(&mut m, &mut bm));
    let mut log = LogEngine::default();
    assert!(!ExtractModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("number of bytes in"));
    assert!(g.contains("bitmask"));
}

// ---------------------------------------------------------------------------
// r20 — the eval absolute-move path (cc:157-:161)
// ---------------------------------------------------------------------------

#[test]
fn r20_eval_absolute() {
    let d = build(&[("~count", num_val("~count", 2)), ("~name", str_val("~name", "v"))]);
    let bytes = b"ABCDEFGH";
    let (mut c, view, ec) = triple_of(bytes);
    let opt = ByteExtractOption::new(d);
    // No offset, no relative: set_pos(0 + bytes_read) lands inside the
    // buffer -> MATCH.
    assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);

    let g = ground();
    assert!(g.contains("c.set_pos(config.offset + bytes_read)"));
}

// ---------------------------------------------------------------------------
// r21 — the eval relative path (cc:158)
// ---------------------------------------------------------------------------

#[test]
fn r21_eval_relative() {
    let d = build(&[("~count", num_val("~count", 2)), ("~name", str_val("~name", "v")), ("relative", str_val("relative", ""))]);
    let bytes = b"ABCDEFGH";
    let (mut c, view, ec) = triple_of(bytes);
    let opt = ByteExtractOption::new(d);
    // relative_flag -> add_pos(offset + bytes_read) lands inside the buffer
    // -> MATCH.
    assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);

    let g = ground();
    assert!(g.contains("config.relative_flag"));
    assert!(g.contains("c.add_pos(config.offset + bytes_read)"));
}

// ---------------------------------------------------------------------------
// r22 — the eval out-of-bounds path (cc:161)
// ---------------------------------------------------------------------------

#[test]
fn r22_eval_out_of_bounds() {
    // offset 64 is past the 8-byte buffer -> the set_pos bounds check fails.
    let d = build(&[("~count", num_val("~count", 2)), ("~offset", num_val("~offset", 64)), ("~name", str_val("~name", "v"))]);
    let bytes = b"ABCDEFGH";
    let (mut c, view, ec) = triple_of(bytes);
    let opt = ByteExtractOption::new(d);
    assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::NoMatch);
}

// ---------------------------------------------------------------------------
// r23 — the eval multiplier + alignment path (cc:151, cc:153)
// ---------------------------------------------------------------------------

#[test]
fn r23_eval_multiplier_alignment() {
    // multiplier 2: the extracted value doubles; alignment 4 rounds up.
    let d = build(&[("~count", num_val("~count", 1)), ("~name", str_val("~name", "v")), ("multiplier", num_val("multiplier", 2)), ("align", num_val("align", 4))]);
    let bytes = b"\x01ABCDEFGH";
    let (mut c, view, ec) = triple_of(bytes);
    let opt = ByteExtractOption::new(d);
    // The extraction reads 0x01 = 1; *2 = 2; align 4 rounds 2 up to 4.
    // The eval still moves the cursor to offset(0)+bytes_read(1) -> MATCH.
    assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);

    let g = ground();
    assert!(g.contains("value *= config.multiplier;"));
    assert!(g.contains("apply_alignment(value);"));
}

// ---------------------------------------------------------------------------
// r24 — the hash determinism (cc:90-:113)
// ---------------------------------------------------------------------------

#[test]
fn r24_hash_determinism() {
    let d = build(&[("~count", num_val("~count", 4)), ("~offset", num_val("~offset", 16)), ("~name", str_val("~name", "v"))]);
    let a = ByteExtractOption::new(d.clone());
    let b = ByteExtractOption::new(d);
    assert_eq!(a.hash(), b.hash());

    // A different config hashes differently (the bit-pack seat differs).
    let d2 = build(&[("~count", num_val("~count", 3)), ("~name", str_val("~name", "v"))]);
    let c = ByteExtractOption::new(d2);
    assert_ne!(a.hash(), c.hash());

    let g = ground();
    assert!(g.contains("uint32_t a = config.bytes_to_extract;"));
    assert!(g.contains("mix(a,b,c);"));
    assert!(g.contains("finalize(a,b,c);"));
}

// ---------------------------------------------------------------------------
// r25 — the operator== equality (cc:115-:139)
// ---------------------------------------------------------------------------

#[test]
fn r25_option_eq() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v"))]);
    let a = ByteExtractOption::new(d.clone());
    let b = ByteExtractOption::new(d.clone());
    // Same config -> the name gate passes + the ten fields match.
    assert!(a.option_eq(b.base(), &d));

    // A differing config -> the ten-field leg fails.
    let d2 = build(&[("~count", num_val("~count", 3)), ("~name", str_val("~name", "v"))]);
    assert!(!a.option_eq(b.base(), &d2));

    let g = ground();
    assert!(g.contains("if (!IpsOption::operator==(ips))"));
    assert!(g.contains("left->bitmask_val == right->bitmask_val"));
}

// ---------------------------------------------------------------------------
// r26 — the cursor-type face (cc:71-:72)
// ---------------------------------------------------------------------------

#[test]
fn r26_cursor_type() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v"))]);
    let opt = ByteExtractOption::new(d);
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatAdjust);

    let g = ground();
    assert!(g.contains("return CAT_ADJUST;"));
}

// ---------------------------------------------------------------------------
// r27 — the is_relative face (cc:74-:75)
// ---------------------------------------------------------------------------

#[test]
fn r27_is_relative() {
    let d = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v")), ("relative", str_val("relative", ""))]);
    let opt = ByteExtractOption::new(d);
    assert!(opt.is_relative());

    let d2 = build(&[("~count", num_val("~count", 4)), ("~name", str_val("~name", "v"))]);
    let opt2 = ByteExtractOption::new(d2);
    assert!(!opt2.is_relative());

    let g = ground();
    assert!(g.contains("return (config.relative_flag == 1);"));
}

// ---------------------------------------------------------------------------
// r28 — the api record (cc:410-:433)
// ---------------------------------------------------------------------------

#[test]
fn r28_api_record() {
    let api = byte_extract_api();
    assert_eq!(api.ptype, PT_IPS_OPTION);
    assert_eq!(api.api_version, IPSAPI_VERSION);
    assert_eq!(api.features, 1); // cc:419 PLUGIN_SO_RELOAD = 0x1
    assert_eq!(api.options, 0); // cc:420 API_OPTIONS = 0
    assert_eq!(api.name, S_NAME);
    assert_eq!(api.help, S_HELP);
    assert_eq!(api.opt_type, RuleOptType::OptTypeDetection as u32);
    assert_eq!(api.max_per_rule, 0);
    assert_eq!(api.protos, 0);
    assert!(api.mod_ctor && api.mod_dtor && api.ctor && api.dtor);
    assert!(!api.verify);

    let g = ground();
    assert!(g.contains("static const IpsApi byte_extract_api"));
    assert!(g.contains("PLUGIN_SO_RELOAD"));
    assert!(g.contains("OPT_TYPE_DETECTION"));
}

// ---------------------------------------------------------------------------
// r29 — the module/option ctors (cc:379-:402)
// ---------------------------------------------------------------------------

#[test]
fn r29_ctors() {
    clear_ips_options_vars();
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(S_NAME));
    // The ctor registers the var name; with a name seat it yields Some.
    // (~count rides because the cc:233 gate trips on bitmask 0 vs count 0:
    // numBytesInBitmask(0) == 1 > 0 — the ground's own gate.)
    let mut mm = ExtractModule::default();
    assert!(ExtractModule::begin(&mut mm));
    let mut c = num_val("~count", 4);
    assert!(ExtractModule::set(&mut mm, &mut c));
    let mut n = str_val("~name", "ctorvar");
    assert!(ExtractModule::set(&mut mm, &mut n));
    let mut log = LogEngine::default();
    assert!(ExtractModule::end(&mut mm, &mut log));
    let opt = byte_extract_ctor(&mm, &info(), &mut log);
    assert!(opt.is_some());
    assert_eq!(opt.unwrap().base().get_name(), S_NAME);

    // The NO_VAR leg rides the TABLE-OVERFLOW posture: the ground ctor only
    // returns nullptr when AddVarNameToList returns IPS_OPTIONS_NO_VAR,
    // which happens when the var table (NUM_IPS_OPTIONS_VARS == 2) is full
    // (extract.cc :82-:89). Fill the table with two names, then ctor a
    // third -> NO_VAR -> None.
    clear_ips_options_vars();
    assert_eq!(add_var_name_to_list("var_a"), 0);
    assert_eq!(add_var_name_to_list("var_b"), 1);
    let mut mm = ExtractModule::default();
    assert!(ExtractModule::begin(&mut mm));
    let mut c = num_val("~count", 4);
    assert!(ExtractModule::set(&mut mm, &mut c));
    let mut n = str_val("~name", "var_c");
    assert!(ExtractModule::set(&mut mm, &mut n));
    let mut log = LogEngine::default();
    assert!(byte_extract_ctor(&mm, &info(), &mut log).is_none());

    let g = ground();
    assert!(g.contains("static Module* mod_ctor()"));
    assert!(g.contains("static IpsOption* byte_extract_ctor(Module* p, IpsInfo&)"));
    assert!(g.contains("Rule has more than %d variables"));
    // The NO_VAR sentinel is the extract substrate's.
    assert_eq!(IPS_OPTIONS_NO_VAR, -1);
}

// ---------------------------------------------------------------------------
// r30 — the docs rows tripwire (the row-61 section rides FIFTH-to-last;
// the row-64 filters/sfthd section appended LAST, the row-63 ips_byte_math
// section FOURTH-to-last, the row-62 ips_byte_test section THIRD-to-last,
// per the app-end law)
// ---------------------------------------------------------------------------

#[test]
fn r30_docs_rows_tripwires() {
    let kd = std::fs::read_to_string("KNOWN DEVIATIONS.md").expect("KD readable");
    // The row-61 section rides FIFTH-to-last (the app-end law; the row-64
    // Row-76 demotion: the row-61 face rides the TWENTY-EIGHTH-to-last section
    // (the row-64 filters/sfthd section THIRTEENTH-to-last, the row-63
    // ips_byte_math section TWELFTH-to-last, the row-62 ips_byte_test
    // section FOURTEENTH-to-last).
    let sections: Vec<&str> = kd.rsplit("## ").collect();
    assert!(sections.len() >= 82, "KD must carry at least thirty-one sections");
    // The row-61 section is located BY CONTENT (its title is unique) — a
    // hardcoded positional index rots on every KD append (it had drifted
    // off ips_byte_extract), so position() is the drift-proof face.
    let row61 = sections
        .iter()
        .position(|s| s.starts_with("ips_options/ips_byte_extract "))
        .expect("the row 61 ips_byte_extract section must exist");
    let twenty_fifth_to_last = sections[row61];
    assert!(twenty_fifth_to_last.contains("row 61"), "twenty-eighth-to-last KD section must be row 61");
    assert!(twenty_fifth_to_last.contains("ips_byte_extract"), "row 61 section must cite the module name");

    let pp = std::fs::read_to_string("PORTING_PLAN.md").expect("PORTING_PLAN readable");
    assert!(pp.contains("row 61"), "PORTING_PLAN must carry the row-61 rider");
}