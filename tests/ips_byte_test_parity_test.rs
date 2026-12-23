// Parity twin for row 62 — src/ips_options/ips_byte_test.cc
// (1200 L @ fe29cbe7403a, md5 3c771f866a1cfe27f8e9ea7045a8e86a).
//
// The ground module face is cc:1-:609; cc:611-:1200 is the CATCH unit-test
// block (#ifdef UNIT_TEST), replaced here by the twin (the row-59/60/61
// posture).
//
// Ground is read at runtime via std::fs::read_to_string (the row-61 law);
// the twin NEVER include_str! the ground.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::extract::{
    add_var_name_to_list, clear_ips_options_vars, set_var_value_by_index, ByteData,
    ExtractCursor, ExtractPacketView, ENDIAN_BIG, ENDIAN_LITTLE, IPS_OPTIONS_NO_VAR,
};
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{
    CursorActionType, EvalStatus, PT_IPS_OPTION, RuleOptType, IPSAPI_VERSION,
};
use snort3::framework::value::Value;
use snort3::ips_options::ips_byte_test::*;
use snort3::log::messages::LogEngine;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_byte_test.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground readable")
}

// ---------------------------------------------------------------------------
// the Value / cursor / build helpers (the row-61 twin posture)
// ---------------------------------------------------------------------------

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

fn num_val(name: &str, n: u64) -> Value {
    let mut v = Value::from_str(&n.to_string());
    v.set_u64(n);
    v.set_param(param(name));
    v
}

/// begin -> set -> end -> get_data, the cc:448/:456/:495 lifecycle. The
/// end() face takes the LogEngine seat (the ParseError legs); the set()
/// face also takes the LogEngine seat (the parse_operator leg).
fn build(specs: &[(&'static str, Value)]) -> ByteTestData {
    clear_ips_options_vars();
    let mut m = ByteTestModule::default();
    assert!(ByteTestModule::begin(&mut m));
    let mut log = LogEngine::default();
    for (name, v) in specs {
        let mut vv = v.clone();
        assert!(ByteTestModule::set(&mut m, &mut vv, &mut log), "set {}", name);
    }
    assert!(ByteTestModule::end(&mut m, &mut log));
    m.get_data()
}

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
// r01 — the ground drift tripwires (the byte_test anchors still ride)
// ---------------------------------------------------------------------------

#[test]
fn r01_ground_drift_tripwires() {
    let g = ground();
    // cc:151 the CHECK_EQ arm.
    assert!(g.contains("success = (val == cmp);"), "cc:151 eq");
    // cc:171 the CHECK_AND arm.
    assert!(g.contains("success = ((val & cmp) > 0);"), "cc:171 and");
    // cc:281 the cmp_value variable seat.
    assert!(g.contains("GetVarValueByIndex(&val, btd->cmp_value_var)"), "cc:281 cmp var");
    // cc:306 the byte_test_check call.
    assert!(g.contains("byte_test_check(btd->opcode, value, cmp_value, btd->not_flag)"), "cc:306 check");
}

// ---------------------------------------------------------------------------
// r02 — the name + help faces (cc:117, cc:424-:425)
// ---------------------------------------------------------------------------

#[test]
fn r02_name_and_help() {
    assert_eq!(S_NAME, "byte_test");
    assert_eq!(S_HELP, "rule option to convert data to integer and compare");

    let g = ground();
    assert!(g.contains("#define s_name \"byte_test\""));
    assert!(g.contains("rule option to convert data to integer and compare"));
}

// ---------------------------------------------------------------------------
// r03 — the s_params[] table (cc:380-:422)
// ---------------------------------------------------------------------------

#[test]
fn r03_s_params_table() {
    // The thirteen params ride the slice length; PT_MAX rides the length.
    assert_eq!(S_PARAMS.len(), 13);

    let names: Vec<&str> = S_PARAMS.iter().filter_map(|p| p.name).collect();
    let expected = [
        "~count", "~operator", "~compare", "~offset", "relative", "big", "little",
        "dce", "string", "hex", "oct", "dec", "bitmask",
    ];
    assert_eq!(names, expected);

    // The type arms: ~count/~operator/~compare/~offset/bitmask are
    // PT_INT/PT_STRING; the flag seats are PT_IMPLIED.
    use snort3::framework::parameter::Type;
    let t = |n: &str| S_PARAMS.iter().find(|p| p.name == Some(n)).unwrap().ptype;
    assert_eq!(t("~count"), Type::PtInt);
    assert_eq!(t("~operator"), Type::PtString);
    assert_eq!(t("~compare"), Type::PtString);
    assert_eq!(t("~offset"), Type::PtString);
    assert_eq!(t("relative"), Type::PtImplied);
    assert_eq!(t("big"), Type::PtImplied);
    assert_eq!(t("little"), Type::PtImplied);
    assert_eq!(t("dce"), Type::PtImplied);
    assert_eq!(t("string"), Type::PtImplied);
    assert_eq!(t("hex"), Type::PtImplied);
    assert_eq!(t("oct"), Type::PtImplied);
    assert_eq!(t("dec"), Type::PtImplied);
    assert_eq!(t("bitmask"), Type::PtInt);

    // No defaults ride the table (the C range strings "1:10"/"0x1:0xFFFFFFFF"
    // have no landed Parameter range face).
    let dflt = |n: &str| S_PARAMS.iter().find(|p| p.name == Some(n)).unwrap().deflt;
    for n in ["~count", "~operator", "~compare", "~offset", "relative", "big",
              "little", "dce", "string", "hex", "oct", "dec", "bitmask"] {
        assert_eq!(dflt(n), None, "no default for {}", n);
    }

    let g = ground();
    assert!(g.contains("\"~count\""));
    assert!(g.contains("\"~operator\""));
    assert!(g.contains("\"~compare\""));
    assert!(g.contains("\"~offset\""));
    assert!(g.contains("\"bitmask\""));
    assert!(g.contains("PT_MAX"));
}

// ---------------------------------------------------------------------------
// r04 — the ~count arm (cc:497-:498)
// ---------------------------------------------------------------------------

#[test]
fn r04_count_arm() {
    let d = build(&[
        ("~count", num_val("~count", 4)),
        ("~compare", str_val("~compare", "0")),
    ]);
    assert_eq!(d.base_data.bytes_to_extract, 4);

    let g = ground();
    assert!(g.contains("data.bytes_to_extract = v.get_uint8()"));
}

// ---------------------------------------------------------------------------
// r05 — the ~offset numeric arm (cc:511-:518)
// ---------------------------------------------------------------------------

#[test]
fn r05_offset_numeric_arm() {
    let d = build(&[
        ("~count", num_val("~count", 4)),
        ("~offset", num_val("~offset", 16)),
        ("~compare", str_val("~compare", "0")),
    ]);
    assert_eq!(d.base_data.offset, 16);

    let g = ground();
    assert!(g.contains("if (v.strtol(n))"));
    assert!(g.contains("data.offset = n"));
}

// ---------------------------------------------------------------------------
// r06 — the ~offset variable-name arm (cc:516-:517)
// ---------------------------------------------------------------------------

#[test]
fn r06_offset_var_arm() {
    clear_ips_options_vars();
    // Register a variable so GetVarByName can find it. NOTE: build()
    // clears the var table first, so the lifecycle is inlined here.
    assert_eq!(add_var_name_to_list("offv"), 0);
    let mut m = ByteTestModule::default();
    assert!(ByteTestModule::begin(&mut m));
    let mut log = LogEngine::default();
    let mut c = num_val("~count", 4);
    assert!(ByteTestModule::set(&mut m, &mut c, &mut log));
    let mut off = str_val("~offset", "offv");
    assert!(ByteTestModule::set(&mut m, &mut off, &mut log));
    let mut cmp = str_val("~compare", "0");
    assert!(ByteTestModule::set(&mut m, &mut cmp, &mut log));
    assert!(ByteTestModule::end(&mut m, &mut log));
    let d = m.get_data();
    assert_eq!(d.base_data.offset, 0); // the var seat resolves to index 0
    // The offset_var seat is the resolved index.
    assert_eq!(d.offset_var, 0);

    let g = ground();
    assert!(g.contains("off_var = v.get_string()"));
}

// ---------------------------------------------------------------------------
// r07 — the ~compare numeric arm (cc:503-:507)
// ---------------------------------------------------------------------------

#[test]
fn r07_compare_numeric_arm() {
    let d = build(&[
        ("~count", num_val("~count", 4)),
        ("~compare", num_val("~compare", 42)),
    ]);
    assert_eq!(d.cmp_value, 42);

    let g = ground();
    assert!(g.contains("if (v.strtoul(n))"));
    assert!(g.contains("data.cmp_value = n"));
}

// ---------------------------------------------------------------------------
// r08 — the ~compare variable-name arm (cc:508-:509)
// ---------------------------------------------------------------------------

#[test]
fn r08_compare_var_arm() {
    clear_ips_options_vars();
    // NOTE: build() clears the var table first, so the lifecycle is
    // inlined here (the r06 posture).
    assert_eq!(add_var_name_to_list("cmpv"), 0);
    let mut m = ByteTestModule::default();
    assert!(ByteTestModule::begin(&mut m));
    let mut log = LogEngine::default();
    let mut c = num_val("~count", 4);
    assert!(ByteTestModule::set(&mut m, &mut c, &mut log));
    let mut cmp = str_val("~compare", "cmpv");
    assert!(ByteTestModule::set(&mut m, &mut cmp, &mut log));
    assert!(ByteTestModule::end(&mut m, &mut log));
    let d = m.get_data();
    assert_eq!(d.cmp_value_var, 0);

    let g = ground();
    assert!(g.contains("cmp_var = v.get_string()"));
}

// ---------------------------------------------------------------------------
// r09 — the relative arm (cc:519-:520)
// ---------------------------------------------------------------------------

#[test]
fn r09_relative_arm() {
    let d = build(&[
        ("~count", num_val("~count", 4)),
        ("~compare", str_val("~compare", "0")),
        ("relative", str_val("relative", "")),
    ]);
    assert!(d.base_data.relative_flag);

    let g = ground();
    assert!(g.contains("data.relative_flag = true"));
}

// ---------------------------------------------------------------------------
// r10 — the endian arms (cc:522-:529)
// ---------------------------------------------------------------------------

#[test]
fn r10_endian_arms() {
    let d = build(&[
        ("~count", num_val("~count", 4)),
        ("~compare", str_val("~compare", "0")),
        ("little", str_val("little", "")),
    ]);
    assert_eq!(d.base_data.endianness, ENDIAN_LITTLE);

    let d = build(&[
        ("~count", num_val("~count", 4)),
        ("~compare", str_val("~compare", "0")),
        ("big", str_val("big", "")),
    ]);
    assert_eq!(d.base_data.endianness, ENDIAN_BIG);

    let g = ground();
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_BIG, \"byte_test\")"));
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_LITTLE, \"byte_test\")"));
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_FUNC, \"byte_test\")"));
}

// ---------------------------------------------------------------------------
// r11 — the string/base arms (cc:531-:543)
// ---------------------------------------------------------------------------

#[test]
fn r11_base_arms() {
    // string -> string_convert_flag + base 10.
    let d = build(&[
        ("~count", num_val("~count", 2)),
        ("~compare", str_val("~compare", "0")),
        ("string", str_val("string", "")),
    ]);
    assert!(d.base_data.string_convert_flag);
    assert_eq!(d.base_data.base, 10);

    // hex -> base 16.
    let d = build(&[
        ("~count", num_val("~count", 2)),
        ("~compare", str_val("~compare", "0")),
        ("string", str_val("string", "")),
        ("hex", str_val("hex", "")),
    ]);
    assert_eq!(d.base_data.base, 16);

    // oct -> base 8.
    let d = build(&[
        ("~count", num_val("~count", 2)),
        ("~compare", str_val("~compare", "0")),
        ("string", str_val("string", "")),
        ("oct", str_val("oct", "")),
    ]);
    assert_eq!(d.base_data.base, 8);

    let g = ground();
    assert!(g.contains("data.string_convert_flag = true"));
    assert!(g.contains("data.base = 10"));
    assert!(g.contains("data.base = 16"));
    assert!(g.contains("data.base = 8"));
}

// ---------------------------------------------------------------------------
// r12 — the bitmask arm (cc:545-:546)
// ---------------------------------------------------------------------------

#[test]
fn r12_bitmask_arm() {
    let d = build(&[
        ("~count", num_val("~count", 4)),
        ("~compare", str_val("~compare", "0")),
        ("bitmask", num_val("bitmask", 0xff)),
    ]);
    assert_eq!(d.base_data.bitmask_val, 0xff);

    let g = ground();
    assert!(g.contains("data.bitmask_val = v.get_uint32()"));
}

// ---------------------------------------------------------------------------
// r13 — the end() default-endian leg (cc:482-:483)
// ---------------------------------------------------------------------------

#[test]
fn r13_end_default_endian() {
    clear_ips_options_vars();
    let mut m = ByteTestModule::default();
    assert!(ByteTestModule::begin(&mut m));
    let mut c = num_val("~count", 4);
    let mut log = LogEngine::default();
    assert!(ByteTestModule::set(&mut m, &mut c, &mut log));
    let mut cmp = str_val("~compare", "0");
    assert!(ByteTestModule::set(&mut m, &mut cmp, &mut log));
    // No endian param: end() defaults endianness to ENDIAN_BIG.
    assert!(ByteTestModule::end(&mut m, &mut log));
    assert_eq!(m.get_data().base_data.endianness, ENDIAN_BIG);

    let g = ground();
    assert!(g.contains("if (!data.endianness)"));
    assert!(g.contains("data.endianness = ENDIAN_BIG;"));
}

// ---------------------------------------------------------------------------
// r14 — the end() off_var undefined-variable gate (cc:458-:469)
// ---------------------------------------------------------------------------

#[test]
fn r14_end_off_var_gate() {
    clear_ips_options_vars();
    let mut m = ByteTestModule::default();
    assert!(ByteTestModule::begin(&mut m));
    // Set an offset variable that is NOT registered -> NO_VAR -> false.
    let mut c = num_val("~count", 4);
    let mut log = LogEngine::default();
    assert!(ByteTestModule::set(&mut m, &mut c, &mut log));
    let mut off = str_val("~offset", "unknown_var");
    assert!(ByteTestModule::set(&mut m, &mut off, &mut log));
    let mut cmp = str_val("~compare", "0");
    assert!(ByteTestModule::set(&mut m, &mut cmp, &mut log));
    assert!(!ByteTestModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("GetVarByName(off_var.c_str())"));
    assert!(g.contains("INVALID_VAR_ERR_STR"));
}

// ---------------------------------------------------------------------------
// r15 — the end() cmp_var undefined-variable gate (cc:470-:481)
// ---------------------------------------------------------------------------

#[test]
fn r15_end_cmp_var_gate() {
    clear_ips_options_vars();
    let mut m = ByteTestModule::default();
    assert!(ByteTestModule::begin(&mut m));
    let mut c = num_val("~count", 4);
    let mut log = LogEngine::default();
    assert!(ByteTestModule::set(&mut m, &mut c, &mut log));
    let mut cmp = str_val("~compare", "unknown_var");
    assert!(ByteTestModule::set(&mut m, &mut cmp, &mut log));
    assert!(!ByteTestModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("GetVarByName(cmp_var.c_str())"));
}

// ---------------------------------------------------------------------------
// r16 — the end() bitmask gate (cc:485-:490)
// ---------------------------------------------------------------------------

#[test]
fn r16_end_bitmask_gate() {
    clear_ips_options_vars();
    let mut m = ByteTestModule::default();
    assert!(ByteTestModule::begin(&mut m));
    // bitmask 0xff000000 needs 4 bytes but ~count is 3 -> gate trips.
    let mut c = num_val("~count", 3);
    let mut log = LogEngine::default();
    assert!(ByteTestModule::set(&mut m, &mut c, &mut log));
    let mut cmp = str_val("~compare", "0");
    assert!(ByteTestModule::set(&mut m, &mut cmp, &mut log));
    let mut bm = num_val("bitmask", 0xff000000);
    assert!(ByteTestModule::set(&mut m, &mut bm, &mut log));
    assert!(!ByteTestModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("number of bytes in"));
    assert!(g.contains("bitmask"));
}

// ---------------------------------------------------------------------------
// r17 — byte_test_check: the seven opcode arms (cc:143-:185)
// ---------------------------------------------------------------------------

#[test]
fn r17_byte_test_check_opcodes() {
    // CHECK_EQ
    assert!(byte_test_check(CHECK_EQ, 5, 5, false));
    assert!(!byte_test_check(CHECK_EQ, 5, 6, false));
    // CHECK_LT
    assert!(byte_test_check(CHECK_LT, 3, 5, false));
    assert!(!byte_test_check(CHECK_LT, 5, 3, false));
    // CHECK_GT
    assert!(byte_test_check(CHECK_GT, 7, 5, false));
    assert!(!byte_test_check(CHECK_GT, 3, 5, false));
    // CHECK_LTE
    assert!(byte_test_check(CHECK_LTE, 5, 5, false));
    assert!(!byte_test_check(CHECK_LTE, 6, 5, false));
    // CHECK_GTE
    assert!(byte_test_check(CHECK_GTE, 5, 5, false));
    assert!(!byte_test_check(CHECK_GTE, 4, 5, false));
    // CHECK_AND
    assert!(byte_test_check(CHECK_AND, 0b1100, 0b1010, false));
    assert!(!byte_test_check(CHECK_AND, 0b1100, 0b0011, false));
    // CHECK_XOR
    assert!(byte_test_check(CHECK_XOR, 0b1100, 0b1010, false));
    assert!(!byte_test_check(CHECK_XOR, 0b1100, 0b1100, false));

    let g = ground();
    assert!(g.contains("success = (val < cmp)"));
    assert!(g.contains("success = (val > cmp)"));
    assert!(g.contains("success = ((val ^ cmp) > 0)"));
}

// ---------------------------------------------------------------------------
// r18 — byte_test_check: the not_flag inversion (cc:179-:182)
// ---------------------------------------------------------------------------

#[test]
fn r18_byte_test_check_not_flag() {
    // not_flag inverts the result.
    assert!(!byte_test_check(CHECK_EQ, 5, 5, true));
    assert!(byte_test_check(CHECK_EQ, 5, 6, true));
    // Out-of-range opcode: success=false, then not_flag flips it to true.
    // (The ground unit test cc:666-:672 pins ByteTestOper(7).)
    assert!(!byte_test_check(ByteTestOper(7), 1, 1, false));
    assert!(byte_test_check(ByteTestOper(7), 1, 1, true));

    let g = ground();
    assert!(g.contains("if (not_flag)"));
    assert!(g.contains("success = !success"));
}

// ---------------------------------------------------------------------------
// r19 — parse_operator: the seven operator forms (cc:316-:374)
// ---------------------------------------------------------------------------

#[test]
fn r19_parse_operator() {
    let mut log = LogEngine::default();
    let mut d = ByteTestData::default();

    // "=" -> CHECK_EQ
    parse_operator("=", &mut d, &mut log);
    assert_eq!(d.opcode, CHECK_EQ);
    assert!(!d.not_flag);

    // "<" -> CHECK_LT
    d = ByteTestData::default();
    parse_operator("<", &mut d, &mut log);
    assert_eq!(d.opcode, CHECK_LT);

    // "<=" -> CHECK_LTE
    d = ByteTestData::default();
    parse_operator("<=", &mut d, &mut log);
    assert_eq!(d.opcode, CHECK_LTE);

    // ">" -> CHECK_GT
    d = ByteTestData::default();
    parse_operator(">", &mut d, &mut log);
    assert_eq!(d.opcode, CHECK_GT);

    // ">=" -> CHECK_GTE
    d = ByteTestData::default();
    parse_operator(">=", &mut d, &mut log);
    assert_eq!(d.opcode, CHECK_GTE);

    // "&" -> CHECK_AND
    d = ByteTestData::default();
    parse_operator("&", &mut d, &mut log);
    assert_eq!(d.opcode, CHECK_AND);

    // "^" -> CHECK_XOR
    d = ByteTestData::default();
    parse_operator("^", &mut d, &mut log);
    assert_eq!(d.opcode, CHECK_XOR);

    let g = ground();
    assert!(g.contains("idx.opcode = CHECK_EQ"));
    assert!(g.contains("idx.opcode = CHECK_LT"));
    assert!(g.contains("idx.opcode = CHECK_GTE"));
}

// ---------------------------------------------------------------------------
// r20 — parse_operator: the not_flag prefix (cc:320-:324, cc:326-:329)
// ---------------------------------------------------------------------------

#[test]
fn r20_parse_operator_not_flag() {
    let mut log = LogEngine::default();
    let mut d = ByteTestData::default();

    // "!=" -> not_flag + CHECK_EQ
    parse_operator("!=", &mut d, &mut log);
    assert!(d.not_flag);
    assert_eq!(d.opcode, CHECK_EQ);

    // "!<" -> not_flag + CHECK_LT
    d = ByteTestData::default();
    parse_operator("!<", &mut d, &mut log);
    assert!(d.not_flag);
    assert_eq!(d.opcode, CHECK_LT);

    // "!" alone -> not_flag + CHECK_EQ (cc:326-:329)
    d = ByteTestData::default();
    parse_operator("!", &mut d, &mut log);
    assert!(d.not_flag);
    assert_eq!(d.opcode, CHECK_EQ);

    let g = ground();
    assert!(g.contains("idx.not_flag = true"));
}

// ---------------------------------------------------------------------------
// r21 — parse_operator: the unknown-operator error leg (cc:365-:372)
// ---------------------------------------------------------------------------

#[test]
fn r21_parse_operator_unknown() {
    let mut log = LogEngine::default();
    let mut d = ByteTestData::default();

    // "x" is not a valid operator head -> ParseError, opcode unchanged.
    parse_operator("x", &mut d, &mut log);
    assert_eq!(d.opcode, ByteTestOper::default()); // unchanged (CHECK_EQ=0)

    // "<4" — the '<' arm consumes '<', then '4' is not '=' so cptr--
    // back, then cptr++ advances past '<', leaving '4' -> strlen>0 ->
    // ParseError. The opcode IS set to CHECK_LT before the error.
    d = ByteTestData::default();
    parse_operator("<4", &mut d, &mut log);
    assert_eq!(d.opcode, CHECK_LT);

    let g = ground();
    assert!(g.contains("byte_test unknown operator"));
}

// ---------------------------------------------------------------------------
// r22 — eval: the absolute-offset match path (cc:269-:310)
// ---------------------------------------------------------------------------

#[test]
fn r22_eval_absolute_match() {
    // Extract 2 bytes from offset 0, compare == 0x4142 ("AB").
    let d = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 2,
            offset: 0,
            endianness: ENDIAN_BIG,
            ..Default::default()
        },
        cmp_value: 0x4142,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    let bytes = b"ABCDEFGH";
    let (_c, view, ec) = triple_of(bytes);
    let opt = ByteTestOption::new(d);
    assert_eq!(opt.eval(&mut cursor_of(bytes), Some(&view), &ec), EvalStatus::Match);

    let g = ground();
    assert!(g.contains("byte_test_check(btd->opcode, value, cmp_value, btd->not_flag)"));
}

// ---------------------------------------------------------------------------
// r23 — eval: the no-match path (cc:306-:309)
// ---------------------------------------------------------------------------

#[test]
fn r23_eval_no_match() {
    // Extract 2 bytes from offset 0, compare == 0x0000 -> NO_MATCH.
    let d = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 2,
            offset: 0,
            endianness: ENDIAN_BIG,
            ..Default::default()
        },
        cmp_value: 0x0000,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    let bytes = b"ABCDEFGH";
    let (_c, view, ec) = triple_of(bytes);
    let opt = ByteTestOption::new(d);
    assert_eq!(opt.eval(&mut cursor_of(bytes), Some(&view), &ec), EvalStatus::NoMatch);
}

// ---------------------------------------------------------------------------
// r24 — eval: the not_flag inversion at runtime (cc:179-:182)
// ---------------------------------------------------------------------------

#[test]
fn r24_eval_not_flag() {
    // Extract 2 bytes from offset 0, compare == 0x0000 with not_flag ->
    // the check returns true (inverted), so MATCH.
    let d = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 2,
            offset: 0,
            endianness: ENDIAN_BIG,
            ..Default::default()
        },
        cmp_value: 0x0000,
        opcode: CHECK_EQ,
        not_flag: true,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    let bytes = b"ABCDEFGH";
    let (_c, view, ec) = triple_of(bytes);
    let opt = ByteTestOption::new(d);
    assert_eq!(opt.eval(&mut cursor_of(bytes), Some(&view), &ec), EvalStatus::Match);
}

// ---------------------------------------------------------------------------
// r25 — eval: the out-of-bounds path (extract_data returns NO_MATCH)
// ---------------------------------------------------------------------------

#[test]
fn r25_eval_out_of_bounds() {
    // offset 64 is past the 8-byte buffer -> extract_data returns NO_MATCH.
    let d = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 2,
            offset: 64,
            endianness: ENDIAN_BIG,
            ..Default::default()
        },
        cmp_value: 0x4142,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    let bytes = b"ABCDEFGH";
    let (_c, view, ec) = triple_of(bytes);
    let opt = ByteTestOption::new(d);
    assert_eq!(opt.eval(&mut cursor_of(bytes), Some(&view), &ec), EvalStatus::NoMatch);
}

// ---------------------------------------------------------------------------
// r26 — eval: the variable-seat path (cc:274-:295)
// ---------------------------------------------------------------------------

#[test]
fn r26_eval_var_seats() {
    clear_ips_options_vars();
    // Register two variables: index 0 = cmp, index 1 = offset.
    assert_eq!(snort3::detection::extract::add_var_name_to_list("vcmp"), 0);
    assert_eq!(snort3::detection::extract::add_var_name_to_list("voff"), 1);
    // Set their values: cmp = 0x4142, offset = 0.
    assert_eq!(set_var_value_by_index(0x4142, 0), 0);
    assert_eq!(set_var_value_by_index(0, 1), 0);

    let d = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 2,
            offset: 0,
            endianness: ENDIAN_BIG,
            ..Default::default()
        },
        cmp_value: 0,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: 0, // reads from var index 0
        offset_var: 1,    // reads from var index 1
    };
    let bytes = b"ABCDEFGH";
    let (_c, view, ec) = triple_of(bytes);
    let opt = ByteTestOption::new(d);
    assert_eq!(opt.eval(&mut cursor_of(bytes), Some(&view), &ec), EvalStatus::Match);

    let g = ground();
    assert!(g.contains("GetVarValueByIndex(&val, btd->cmp_value_var)"));
    assert!(g.contains("GetVarValueByIndex(&val, btd->offset_var)"));
}

// ---------------------------------------------------------------------------
// r27 — hash determinism (cc:211-:239)
// ---------------------------------------------------------------------------

#[test]
fn r27_hash_determinism() {
    let d = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 4,
            offset: 16,
            ..Default::default()
        },
        cmp_value: 42,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    let a = ByteTestOption::new(d.clone());
    let b = ByteTestOption::new(d);
    assert_eq!(a.hash(), b.hash());

    // A different config hashes differently.
    let d2 = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 3,
            ..Default::default()
        },
        cmp_value: 42,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    let c = ByteTestOption::new(d2);
    assert_ne!(a.hash(), c.hash());

    let g = ground();
    assert!(g.contains("uint32_t a = config.bytes_to_extract"));
    assert!(g.contains("mix(a,b,c)"));
    assert!(g.contains("finalize(a,b,c)"));
}

// ---------------------------------------------------------------------------
// r28 — option_eq: the twelve-field equality (cc:241-:267)
// ---------------------------------------------------------------------------

#[test]
fn r28_option_eq() {
    let d = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 4,
            offset: 0,
            ..Default::default()
        },
        cmp_value: 42,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    let a = ByteTestOption::new(d.clone());
    let b = ByteTestOption::new(d.clone());
    // Same config -> the name gate passes + the twelve fields match.
    assert!(a.option_eq(b.base(), &d));

    // A differing config -> the twelve-field leg fails.
    let d2 = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 3,
            ..Default::default()
        },
        cmp_value: 42,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    assert!(!a.option_eq(b.base(), &d2));

    let g = ground();
    assert!(g.contains("if (!IpsOption::operator==(ips))"));
    assert!(g.contains("left->bitmask_val == right->bitmask_val"));
}

// ---------------------------------------------------------------------------
// r29 — the cursor-type + is_relative faces (cc:195-:201)
// ---------------------------------------------------------------------------

#[test]
fn r29_cursor_type_and_is_relative() {
    let d = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 4,
            ..Default::default()
        },
        cmp_value: 0,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    let opt = ByteTestOption::new(d.clone());
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatRead);

    let d2 = ByteTestData {
        base_data: ByteData {
            bytes_to_extract: 4,
            relative_flag: true,
            ..Default::default()
        },
        cmp_value: 0,
        opcode: CHECK_EQ,
        not_flag: false,
        cmp_value_var: IPS_OPTIONS_NO_VAR,
        offset_var: IPS_OPTIONS_NO_VAR,
    };
    let opt2 = ByteTestOption::new(d2);
    assert!(opt2.is_relative());
    assert!(!opt.is_relative());

    let g = ground();
    assert!(g.contains("return CAT_READ;"));
    assert!(g.contains("return config.relative_flag"));
}

// ---------------------------------------------------------------------------
// r30 — the api record (cc:576-:599)
// ---------------------------------------------------------------------------

#[test]
fn r30_api_record() {
    let api = byte_test_api();
    assert_eq!(api.ptype, PT_IPS_OPTION);
    assert_eq!(api.api_version, IPSAPI_VERSION);
    assert_eq!(api.features, 1); // cc:583 PLUGIN_SO_RELOAD = 0x1
    assert_eq!(api.options, 0);  // cc:584 API_OPTIONS = 0
    assert_eq!(api.name, S_NAME);
    assert_eq!(api.help, S_HELP);
    assert_eq!(api.opt_type, RuleOptType::OptTypeDetection as u32);
    assert_eq!(api.max_per_rule, 0);
    assert_eq!(api.protos, 0);
    assert!(api.mod_ctor && api.mod_dtor && api.ctor && api.dtor);
    assert!(!api.verify);

    let g = ground();
    assert!(g.contains("static const IpsApi byte_test_api"));
    assert!(g.contains("PLUGIN_SO_RELOAD"));
    assert!(g.contains("OPT_TYPE_DETECTION"));
}

// ---------------------------------------------------------------------------
// r31 — the module/option ctors (cc:555-:574)
// ---------------------------------------------------------------------------

#[test]
fn r31_ctors() {
    clear_ips_options_vars();
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(S_NAME));

    // The ctor copies m->data into the option; no variable name is
    // registered (byte_test registers NO var name, unlike byte_extract),
    // so the ctor never returns nullptr.
    let mut mm = ByteTestModule::default();
    assert!(ByteTestModule::begin(&mut mm));
    let mut c = num_val("~count", 4);
    let mut log = LogEngine::default();
    assert!(ByteTestModule::set(&mut mm, &mut c, &mut log));
    let mut cmp = str_val("~compare", "0");
    assert!(ByteTestModule::set(&mut mm, &mut cmp, &mut log));
    assert!(ByteTestModule::end(&mut mm, &mut log));
    let opt = byte_test_ctor(&mm, &info());
    assert_eq!(opt.base().get_name(), S_NAME);

    let g = ground();
    assert!(g.contains("static Module* mod_ctor()"));
    assert!(g.contains("static IpsOption* byte_test_ctor(Module* p, IpsInfo&)"));
    // The NO_VAR sentinel is the extract substrate's.
    assert_eq!(IPS_OPTIONS_NO_VAR, -1);
}

// ---------------------------------------------------------------------------
// r32 — the docs rows tripwire (the row-62 section rides FIFTH-to-last)
// ---------------------------------------------------------------------------

#[test]
fn r32_docs_rows_tripwires() {
    let kd = std::fs::read_to_string("KNOWN DEVIATIONS.md").expect("KD readable");
    // The row-62 face rides the TWENTY-EIGHTH-to-last section (demoted at row 87).
    let sections: Vec<&str> = kd.rsplit("## ").collect();
    assert!(sections.len() >= 81, "KD must carry at least thirty sections");
    // The row-62 section is located BY CONTENT (its title is unique) — a
    // hardcoded positional index rots on every KD append (it had drifted
    // off ips_byte_test), so position() is the drift-proof face.
    let row62 = sections
        .iter()
        .position(|s| s.starts_with("ips_options/ips_byte_test "))
        .expect("the row 62 ips_byte_test section must exist");
    let thirty_sixth_to_last = sections[row62];
    assert!(thirty_sixth_to_last.contains("row 62"), "twenty-eighth-to-last KD section must be row 62");
    assert!(thirty_sixth_to_last.contains("ips_byte_test"), "row 62 section must cite the module name");

    let pp = std::fs::read_to_string("PORTING_PLAN.md").expect("PORTING_PLAN readable");
    assert!(pp.contains("row 62"), "PORTING_PLAN must carry the row-62 rider");
}