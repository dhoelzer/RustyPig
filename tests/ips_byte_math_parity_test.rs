// Parity twin for row 63 — src/ips_options/ips_byte_math.cc
// (1621 L @ fe29cbe7403a, md5 51c97a63bc5530defea8b297d6a331c0).
//
// The ground module face is cc:1-:549; cc:551-:1621 is the CATCH unit-test
// block (#ifdef UNIT_TEST), replaced here by the twin (the row-59/60/61/62
// posture). The twelve ground TEST_CASEs (cc:629-:1568) map to the r-series
// below; the INITIALIZE macro (cc:559-:574) rides the `init_data` helper.
//
// Ground is read at runtime via std::fs::read_to_string (the row-61 law);
// the twin NEVER include_str! the ground.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::extract::{
    add_var_name_to_list, clear_ips_options_vars, get_var_value_by_index, set_var_value_by_index,
    ByteData, ExtractCursor, ExtractPacketView, ENDIAN_BIG, ENDIAN_FUNC, ENDIAN_LITTLE,
    IPS_OPTIONS_NO_VAR, MAX_BYTES_TO_GRAB, NUM_IPS_OPTIONS_VARS,
};
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{CursorActionType, EvalStatus};
use snort3::framework::value::Value;
use snort3::ips_options::ips_byte_math::*;
use snort3::log::messages::LogEngine;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_byte_math.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground readable")
}

// ---------------------------------------------------------------------------
// the Value / cursor / build helpers (the row-61/62 twin posture)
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

/// The enum-seat value (the PT_ENUM "+|-|*|/|<<|>>" / "big|little" /
/// "hex|dec|oct" seats): the ground validates the range string and
/// resolves the enum index into the unum seat (value.cc set()), so the
/// Rust twin rides Value::from_u64 with the resolved index (the
/// row-19u/20a/detection_filter precedent).
fn enum_val(name: &str, idx: u64) -> Value {
    let mut v = Value::from_u64(idx);
    v.set_param(param(name));
    v
}

/// The ground INITIALIZE macro (cc:559-:574) as a constructor: the
/// argument order is the macro's, NOT the struct field order.
/// The three var seats ride ONE tuple seat (result_var, rvalue_var,
/// offset_var) to keep the face under clippy's 7-arg law without a
/// new #[allow] (ZERO-ALLOW posture).
fn init_data(
    nums: (u32, u32, i32, u32),  // (bytes_to_extract, rvalue, offset, bitmask_val)
    result_name: &str,
    oper: BmOper,
    flags: (bool, bool),  // (relative_flag, string_convert_flag)
    base_endian: (u32, u8),  // (base, endianness)
    vars: (i8, i8, i8),
) -> ByteMathData {
    // The ground INITIALIZE macro (cc:559-:574) takes fourteen value
    // args after the object seat: bytes_to_extract, rvalue, offset,
    // bitmask_val, result_name, oper, relative_flag,
    // string_convert_flag, base, endianness, result_var, rvalue_var,
    // offset_var. This face mirrors that order exactly (the thirteen
    // distinct value slots; `base` and `endianness` are both present).
    let (bytes_to_extract, rvalue, offset, bitmask_val) = nums;
    let (relative_flag, string_convert_flag) = flags;
    let (base, endianness) = base_endian;
    let (result_var, rvalue_var, offset_var) = vars;
    ByteMathData {
        base_data: ByteData {
            base,
            bitmask_val,
            bytes_to_extract,
            offset,
            endianness,
            relative_flag,
            string_convert_flag,
        },
        rvalue,
        oper,
        offset_var,
        result_var,
        rvalue_var,
        result_name: result_name.to_string(),
    }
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

/// The eval-time var-table reset (the ground eval-test preamble cc:805-:809:
/// SetVarValueByIndex(0,i) for all seats then ClearIpsOptionsVars()).
fn reset_vars() {
    clear_ips_options_vars();
    for i in 0..NUM_IPS_OPTIONS_VARS {
        set_var_value_by_index(0, i);
    }
    clear_ips_options_vars();
}

/// begin -> set -> end -> get_data, the cc:341/:350/:449 lifecycle. The
/// end() face takes the LogEngine seat (the ParseError legs); the set()
/// face also takes the LogEngine seat (no ParseError leg rides set in
/// byte_math, but the seat is threaded for parity).
fn build(specs: &[(&'static str, Value)]) -> ByteMathData {
    clear_ips_options_vars();
    let mut m = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m));
    let mut log = LogEngine::default();
    for (name, v) in specs {
        let mut vv = v.clone();
        assert!(ByteMathModule::set(&mut m, &mut vv, &mut log), "set {}", name);
    }
    // The ground set-valid tests (cc:1251-:1516) check obj.data right
    // after set() and NEVER call end(); end() rides the dedicated
    // end TEST_CASE (cc:1111-:1219) and r18/r19/r20/r21 below.
    m.get_data()
}

// ---------------------------------------------------------------------------
// r01 — the ground drift tripwires (the byte_math anchors still ride)
// ---------------------------------------------------------------------------

#[test]
fn r01_ground_drift_tripwires() {
    let g = ground();
    // cc:46 the name seat.
    assert!(g.contains("#define s_name \"byte_math\""));
    // cc:52 the enum comment (must match Parameter-table order).
    assert!(g.contains("must match the exact order in Parameter"));
    // cc:64 the data struct.
    assert!(g.contains("struct ByteMathData : public ByteData"));
    // cc:74 the option class.
    assert!(g.contains("class ByteMathOption : public IpsOption"));
    // cc:100 the hash face.
    assert!(g.contains("uint32_t ByteMathOption::hash() const"));
    // cc:129 the operator== face.
    assert!(g.contains("bool ByteMathOption::operator==(const IpsOption& ips) const"));
    // cc:161 the eval face.
    assert!(g.contains("IpsOption::EvalStatus ByteMathOption::eval(Cursor& c, Packet* p)"));
    // cc:208 the calc face.
    assert!(g.contains("int ByteMathOption::calc(uint32_t& value, const uint32_t rvalue)"));
    // cc:285 the params table.
    assert!(g.contains("static const Parameter s_params[]"));
    // cc:320 the module class.
    assert!(g.contains("class ByteMathModule : public Module"));
    // cc:402 the verify face.
    assert!(g.contains("static bool ByteMathVerify(ByteMathData* data)"));
    // cc:497 the ctor.
    assert!(g.contains("static IpsOption* byte_math_ctor(Module* p, IpsInfo&)"));
    // cc:542 the export table.
    // cc:542-:548 the export table (multi-line in the ground).
    assert!(g.contains("const BaseApi* snort_plugins[]"));
    assert!(g.contains("&byte_math_api.base,"));
}

// ---------------------------------------------------------------------------
// r02 — the name + help faces (cc:46, cc:48-:50)
// ---------------------------------------------------------------------------

#[test]
fn r02_name_and_help() {
    assert_eq!(S_NAME, "byte_math");
    assert_eq!(
        S_HELP,
        "rule option to perform mathematical operations on extracted value and a specified value or existing variable"
    );

    let g = ground();
    assert!(g.contains("#define s_name \"byte_math\""));
    assert!(g.contains("rule option to perform mathematical operations"));
}

// ---------------------------------------------------------------------------
// r03 — the s_params[] table (cc:285-:318)
// ---------------------------------------------------------------------------

#[test]
fn r03_s_params_table() {
    // The ten params ride the slice length; PT_MAX rides the length.
    assert_eq!(S_PARAMS.len(), 10);

    let names: Vec<&str> = S_PARAMS.iter().filter_map(|p| p.name).collect();
    let expected = [
        "bytes", "offset", "oper", "rvalue", "result", "relative", "endian", "dce", "string",
        "bitmask",
    ];
    assert_eq!(names, expected);

    // The type arms: bytes/bitmask are PT_INT; oper/endian/string are
    // PT_ENUM; offset/rvalue/result are PT_STRING; relative/dce are
    // PT_IMPLIED.
    use snort3::framework::parameter::Type;
    let t = |n: &str| S_PARAMS.iter().find(|p| p.name == Some(n)).unwrap().ptype;
    assert_eq!(t("bytes"), Type::PtInt);
    assert_eq!(t("offset"), Type::PtString);
    assert_eq!(t("oper"), Type::PtEnum);
    assert_eq!(t("rvalue"), Type::PtString);
    assert_eq!(t("result"), Type::PtString);
    assert_eq!(t("relative"), Type::PtImplied);
    assert_eq!(t("endian"), Type::PtEnum);
    assert_eq!(t("dce"), Type::PtImplied);
    assert_eq!(t("string"), Type::PtEnum);
    assert_eq!(t("bitmask"), Type::PtInt);

    // No defaults ride the table (the C range strings "1:10" /
    // "+|-|*|/|<<|>>" / "big|little" / "hex|dec|oct" / "0x1:0xFFFFFFFF"
    // have no landed Parameter range face).
    let dflt = |n: &str| S_PARAMS.iter().find(|p| p.name == Some(n)).unwrap().deflt;
    for n in [
        "bytes", "offset", "oper", "rvalue", "result", "relative", "endian", "dce", "string",
        "bitmask",
    ] {
        assert_eq!(dflt(n), None, "no default for {}", n);
    }

    let g = ground();
    assert!(g.contains("\"bytes\""));
    assert!(g.contains("\"oper\""));
    assert!(g.contains("\"rvalue\""));
    assert!(g.contains("\"result\""));
    assert!(g.contains("\"bitmask\""));
    assert!(g.contains("PT_MAX"));
    // The enum range strings ride the C table.
    assert!(g.contains("+|-|*|/|<<|>>"));
    assert!(g.contains("big|little"));
    assert!(g.contains("hex|dec|oct"));
}

// ---------------------------------------------------------------------------
// r04 — the bytes arm (cc:352-:353)
// ---------------------------------------------------------------------------

#[test]
fn r04_bytes_arm() {
    let d = build(&[("bytes", num_val("bytes", 4))]);
    assert_eq!(d.base_data.bytes_to_extract, 4); // cc:353

    let g = ground();
    assert!(g.contains("data.bytes_to_extract = v.get_uint8()"));
}

// ---------------------------------------------------------------------------
// r05 — the oper arm (cc:355-:356): all six enum indices
// ---------------------------------------------------------------------------

#[test]
fn r05_oper_arm() {
    // The ground resolves the "+|-|*|/|<<|>>" range string into the
    // enum index (cc:1130 validate); the six indices map to BM_PLUS..
    // BM_RIGHT_SHIFT.
    let ops = [
        ("+", BM_PLUS),
        ("-", BM_MINUS),
        ("*", BM_MULTIPLY),
        ("/", BM_DIVIDE),
        ("<<", BM_LEFT_SHIFT),
        (">>", BM_RIGHT_SHIFT),
    ];
    for (s, expect) in ops {
        // the enum index for the range-string token
        let idx = match s {
            "+" => 0u64,
            "-" => 1,
            "*" => 2,
            "/" => 3,
            "<<" => 4,
            _ => 5,
        };
        let d = build(&[("oper", enum_val("oper", idx))]);
        assert_eq!(d.oper, expect, "oper {}", s);
    }

    let g = ground();
    assert!(g.contains("data.oper = (BM_Oper)v.get_uint8()"));
}

// ---------------------------------------------------------------------------
// r06 — the rvalue numeric arm (cc:358-:369)
// ---------------------------------------------------------------------------

#[test]
fn r06_rvalue_numeric_arm() {
    let d = build(&[("rvalue", str_val("rvalue", "21"))]);
    assert_eq!(d.rvalue, 21); // cc:365

    let g = ground();
    assert!(g.contains("if (v.strtoul(n))"));
}

// ---------------------------------------------------------------------------
// r07 — the rvalue variable arm (cc:367-:368)
// ---------------------------------------------------------------------------

#[test]
fn r07_rvalue_var_arm() {
    let mut m = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m));
    let mut v = str_val("rvalue", "r_test_var");
    let mut log = LogEngine::default();
    assert!(ByteMathModule::set(&mut m, &mut v, &mut log));
    assert_eq!(m.get_rvalue_var(), "r_test_var"); // cc:368 + cc:1491

    let g = ground();
    assert!(g.contains("rvalue_var = v.get_string()"));
}

// ---------------------------------------------------------------------------
// r08 — the rvalue = 0 gate (cc:363-:364)
// ---------------------------------------------------------------------------

#[test]
fn r08_rvalue_zero_gate() {
    let mut m = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m));
    let mut v = str_val("rvalue", "0");
    let mut log = LogEngine::default();
    assert!(!ByteMathModule::set(&mut m, &mut v, &mut log)); // cc:364 return false
    assert_eq!(m.get_data().rvalue, 0); // the seat stays zero (cc:1528-:1532)

    let g = ground();
    assert!(g.contains("if (n == 0)"));
}

// ---------------------------------------------------------------------------
// r09 — the offset numeric + variable arms (cc:370-:377)
// ---------------------------------------------------------------------------

#[test]
fn r09_offset_arms() {
    // numeric: cc:373-:374
    let d = build(&[("offset", str_val("offset", "3"))]);
    assert_eq!(d.base_data.offset, 3);

    // variable: cc:375-:376
    let mut m = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m));
    let mut v = str_val("offset", "off_test_var");
    let mut log = LogEngine::default();
    assert!(ByteMathModule::set(&mut m, &mut v, &mut log));
    assert_eq!(m.get_off_var(), "off_test_var"); // cc:1501

    let g = ground();
    assert!(g.contains("if (v.strtol(n))"));
    assert!(g.contains("off_var = v.get_string()"));
}

// ---------------------------------------------------------------------------
// r10 — the relative arm (cc:378-:379)
// ---------------------------------------------------------------------------

#[test]
fn r10_relative_arm() {
    let mut v = Value::from_str("");
    v.set_bool(true);
    v.set_param(param("relative"));
    let d = build(&[("relative", v)]);
    assert!(d.base_data.relative_flag); // cc:379

    let g = ground();
    assert!(g.contains("data.relative_flag = true"));
}

// ---------------------------------------------------------------------------
// r11 — the dce arm (cc:381-:382)
// ---------------------------------------------------------------------------

#[test]
fn r11_dce_arm() {
    let mut v = Value::from_str("");
    v.set_bool(true);
    v.set_param(param("dce"));
    let d = build(&[("dce", v)]);
    assert_eq!(d.base_data.endianness, ENDIAN_FUNC); // cc:382

    let g = ground();
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_FUNC, \"byte_math\")"));
}

// ---------------------------------------------------------------------------
// r12 — the string (base) arm (cc:384-:388): hex/dec/oct
// ---------------------------------------------------------------------------

#[test]
fn r12_string_base_arm() {
    // "hex" -> idx 0 -> base 16 (cc:1432-:1444)
    let d = build(&[("string", enum_val("string", 0))]);
    assert!(d.base_data.string_convert_flag);
    assert_eq!(d.base_data.base, 16);

    // "dec" -> idx 1 -> base 10 (cc:1445-:1457)
    let d = build(&[("string", enum_val("string", 1))]);
    assert_eq!(d.base_data.base, 10);

    // "oct" -> idx 2 -> base 8 (cc:1458-:1470)
    let d = build(&[("string", enum_val("string", 2))]);
    assert_eq!(d.base_data.base, 8);

    let g = ground();
    assert!(g.contains("parse_base(v.get_uint8(), data)"));
    assert!(g.contains("static const uint32_t base[] = { 16, 10, 8 }"));
}

// ---------------------------------------------------------------------------
// r13 — the endian arm (cc:389-:390): big/little
// ---------------------------------------------------------------------------

#[test]
fn r13_endian_arm() {
    // "big" -> idx 0 -> ENDIAN_BIG (cc:1393-:1406)
    let d = build(&[("endian", enum_val("endian", 0))]);
    assert_eq!(d.base_data.endianness, ENDIAN_BIG);

    // "little" -> idx 1 -> ENDIAN_LITTLE (cc:1407-:1419)
    let d = build(&[("endian", enum_val("endian", 1))]);
    assert_eq!(d.base_data.endianness, ENDIAN_LITTLE);

    let g = ground();
    assert!(g.contains("parse_endian(v.get_uint8(), data)"));
    assert!(g.contains("static const uint8_t endian[] = {"));
}

// ---------------------------------------------------------------------------
// r14 — the bitmask arm (cc:392-:393)
// ---------------------------------------------------------------------------

#[test]
fn r14_bitmask_arm() {
    let d = build(&[("bitmask", num_val("bitmask", 1023))]);
    assert_eq!(d.base_data.bitmask_val, 1023); // cc:393 + cc:1478

    let g = ground();
    assert!(g.contains("data.bitmask_val = v.get_uint32()"));
}

// ---------------------------------------------------------------------------
// r15 — the result arm (cc:395-:396)
// ---------------------------------------------------------------------------

#[test]
fn r15_result_arm() {
    let d = build(&[("result", str_val("result", "res_name"))]);
    assert_eq!(d.result_name, "res_name"); // cc:396 + cc:1378

    let g = ground();
    assert!(g.contains("data.result_name = snort_strdup(v.get_string())"));
}

// ---------------------------------------------------------------------------
// r16 — the rvalue non-truncation seat (cc:1503-:1512)
// ---------------------------------------------------------------------------

#[test]
fn r16_rvalue_no_truncation() {
    let d = build(&[("rvalue", str_val("rvalue", "4294967295"))]);
    assert_eq!(d.rvalue, 4294967295); // cc:1511

    let g = ground();
    assert!(g.contains("4294967295UL == obj.data.rvalue"));
}

// ---------------------------------------------------------------------------
// r17 — the begin face (cc:341-:347) + the ground begin TEST_CASE (cc:1098)
// ---------------------------------------------------------------------------

#[test]
fn r17_begin() {
    clear_ips_options_vars();
    let mut m = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m)); // cc:1103

    // cc:1104-:1107: the data seat resets to zero + the var-name seats clear.
    let d = m.get_data();
    assert_eq!(d.base_data.bytes_to_extract, 0);
    assert_eq!(d.rvalue, 0);
    assert_eq!(d.oper, BM_PLUS); // zero-init == BM_PLUS (0)
    assert_eq!(d.base_data.offset, 0);
    assert_eq!(d.base_data.bitmask_val, 0);
    assert_eq!(d.base_data.endianness, 0);
    assert!(!d.base_data.relative_flag);
    assert!(!d.base_data.string_convert_flag);
    assert_eq!(d.result_var, 0);
    assert_eq!(d.rvalue_var, 0);
    assert_eq!(d.offset_var, 0);
    assert_eq!(d.result_name, ""); // the memset zeroes the pointer seat
    assert_eq!(m.get_rvalue_var(), "");
    assert_eq!(m.get_off_var(), "");

    let g = ground();
    assert!(g.contains("memset(&data, 0, sizeof(data))"));
}

// ---------------------------------------------------------------------------
// r18 — the end face without variables (cc:449-:481 + cc:1139-:1154)
// ---------------------------------------------------------------------------

#[test]
fn r18_end_without_vars() {
    // Mirrors the ground end TEST_CASE "without variables" section
    // (cc:1139-:1154): begin -> set(result,bytes,oper,rvalue) -> end().
    // build() no longer rides end() (the set-valid tests check data
    // right after set), so this test drives the end face explicitly.
    clear_ips_options_vars();
    let mut m = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m));
    let mut log = LogEngine::default();
    let mut v_name = str_val("result", "test");
    assert!(ByteMathModule::set(&mut m, &mut v_name, &mut log));
    let mut v_bytes = num_val("bytes", 4);
    assert!(ByteMathModule::set(&mut m, &mut v_bytes, &mut log));
    let mut v_op = enum_val("oper", 0);
    assert!(ByteMathModule::set(&mut m, &mut v_op, &mut log));
    let mut v_rv = str_val("rvalue", "7");
    assert!(ByteMathModule::set(&mut m, &mut v_rv, &mut log));
    assert!(ByteMathModule::end(&mut m, &mut log)); // cc:1150
    let d = m.get_data();

    // cc:1150-:1151: bytes 4, rvalue 7, offset 0, BM_PLUS, ENDIAN_BIG,
    // result_var/rvalue_var/offset_var all IPS_OPTIONS_NO_VAR.
    assert_eq!(d.base_data.bytes_to_extract, 4);
    assert_eq!(d.rvalue, 7);
    assert_eq!(d.oper, BM_PLUS);
    assert_eq!(d.base_data.offset, 0);
    assert_eq!(d.base_data.endianness, ENDIAN_BIG); // cc:477-:478 the default
    // result_var is NOT part of the ground set/end lifecycle (the
    // ByteMathDataMatcher cc:576-:577 compares 12 fields, not
    // result_var); the C leaves it at the ctor default.
    assert_eq!(d.rvalue_var, IPS_OPTIONS_NO_VAR);
    assert_eq!(d.offset_var, IPS_OPTIONS_NO_VAR);
    clear_ips_options_vars();

    let g = ground();
    assert!(g.contains("data.rvalue_var = IPS_OPTIONS_NO_VAR"));
    assert!(g.contains("if (!data.endianness )"));
}

// ---------------------------------------------------------------------------
// r19 — the end face with rvalue var (cc:1155-:1173)
// ---------------------------------------------------------------------------

#[test]
fn r19_end_with_rvalue_var() {
    clear_ips_options_vars();
    let var_idx = add_var_name_to_list("rvalue_test_var"); // cc:1158
    set_var_value_by_index(3, var_idx as u32 as u8); // cc:1159

    let mut m = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m));
    let mut log = LogEngine::default();

    // begin -> set(result) -> set(bytes) -> set(oper) -> set(rvalue=var)
    let mut v_name = str_val("result", "test");
    assert!(ByteMathModule::set(&mut m, &mut v_name, &mut log));
    let mut v_bytes = num_val("bytes", 4);
    assert!(ByteMathModule::set(&mut m, &mut v_bytes, &mut log));
    let mut v_op = enum_val("oper", 0);
    assert!(ByteMathModule::set(&mut m, &mut v_op, &mut log));
    let mut v_rv = str_val("rvalue", "rvalue_test_var"); // cc:1161
    assert!(ByteMathModule::set(&mut m, &mut v_rv, &mut log));

    assert!(ByteMathModule::end(&mut m, &mut log)); // cc:1167
    let d = m.get_data();
    assert_eq!(d.rvalue_var, var_idx); // cc:1171
    assert_eq!(d.offset_var, IPS_OPTIONS_NO_VAR);
    assert_eq!(d.rvalue, 0); // the var arm leaves the literal seat 0 (cc:1170)

    clear_ips_options_vars();
    let g = ground();
    assert!(g.contains("data.rvalue_var = GetVarByName(rvalue_var.c_str())"));
}

// ---------------------------------------------------------------------------
// r20 — the end face with offset var (cc:1174-:1192)
// ---------------------------------------------------------------------------

#[test]
fn r20_end_with_offset_var() {
    clear_ips_options_vars();
    let var_idx = add_var_name_to_list("offset_test_var"); // cc:1177
    set_var_value_by_index(3, var_idx as u32 as u8); // cc:1178

    let mut m = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m));
    let mut log = LogEngine::default();

    let mut v_name = str_val("result", "test");
    assert!(ByteMathModule::set(&mut m, &mut v_name, &mut log));
    let mut v_bytes = num_val("bytes", 4);
    assert!(ByteMathModule::set(&mut m, &mut v_bytes, &mut log));
    let mut v_op = enum_val("oper", 0);
    assert!(ByteMathModule::set(&mut m, &mut v_op, &mut log));
    let mut v_off = str_val("offset", "offset_test_var"); // cc:1180
    assert!(ByteMathModule::set(&mut m, &mut v_off, &mut log));

    assert!(ByteMathModule::end(&mut m, &mut log)); // cc:1186
    let d = m.get_data();
    assert_eq!(d.offset_var, var_idx); // cc:1190
    assert_eq!(d.rvalue_var, IPS_OPTIONS_NO_VAR);

    clear_ips_options_vars();
    let g = ground();
    assert!(g.contains("data.offset_var = GetVarByName(off_var.c_str())"));
}

// ---------------------------------------------------------------------------
// r21 — the end face var gates (cc:457-:461, cc:470-:474 + cc:1193-:1214)
// ---------------------------------------------------------------------------

#[test]
fn r21_end_var_gates() {
    // rvalue var doesn't exist (cc:1193-:1203)
    clear_ips_options_vars();
    let mut m = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m));
    let mut log = LogEngine::default();
    let mut v_name = str_val("result", "test");
    assert!(ByteMathModule::set(&mut m, &mut v_name, &mut log));
    let mut v_rv = str_val("rvalue", "rvalue_test_var"); // unregistered
    assert!(ByteMathModule::set(&mut m, &mut v_rv, &mut log));
    assert!(!ByteMathModule::end(&mut m, &mut log)); // cc:1202

    // offset var doesn't exist (cc:1204-:1214)
    clear_ips_options_vars();
    let mut m2 = ByteMathModule::default();
    assert!(ByteMathModule::begin(&mut m2));
    let mut v_name2 = str_val("result", "test");
    assert!(ByteMathModule::set(&mut m2, &mut v_name2, &mut log));
    let mut v_off = str_val("offset", "offset_test_var"); // unregistered
    assert!(ByteMathModule::set(&mut m2, &mut v_off, &mut log));
    assert!(!ByteMathModule::end(&mut m2, &mut log)); // cc:1213

    let g = ground();
    assert!(g.contains("ParseError(INVALID_VAR_ERR_STR, \"byte_math\", rvalue_var.c_str())"));
    assert!(g.contains("ParseError(INVALID_VAR_ERR_STR, \"byte_math\", off_var.c_str())"));
}

// ---------------------------------------------------------------------------
// r22 — the calc arms (cc:208-:261): all six + the fall-through
// ---------------------------------------------------------------------------

#[test]
fn r22_calc_arms() {
    // BM_PLUS (cc:214-:223)
    let mut v = 100u32;
    assert_eq!(calc(&BM_PLUS, &mut v, 23), EvalStatus::Match as i32);
    assert_eq!(v, 123);
    // BM_PLUS overflow -> NO_MATCH (value + rvalue < value)
    let mut v = u32::MAX;
    assert_eq!(calc(&BM_PLUS, &mut v, 1), EvalStatus::NoMatch as i32);

    // BM_MINUS (cc:224-:233)
    let mut v = 100u32;
    assert_eq!(calc(&BM_MINUS, &mut v, 23), EvalStatus::Match as i32);
    assert_eq!(v, 77);
    // BM_MINUS underflow (value < rvalue) -> NO_MATCH
    let mut v = 10u32;
    assert_eq!(calc(&BM_MINUS, &mut v, 256), EvalStatus::NoMatch as i32);

    // BM_MULTIPLY (cc:234-:244)
    let mut v = 101u32;
    assert_eq!(calc(&BM_MULTIPLY, &mut v, 2), EvalStatus::Match as i32);
    assert_eq!(v, 202);
    // BM_MULTIPLY wrap -> NO_MATCH ((v*r)/r != v). NOTE: 2147483647*2
    // wraps to 4294967294 and /2 == 2147483647, so that pair is MATCH
    // (and calc leaves the wrapped product in value, cc:242); a genuine
    // wrap needs (v*r mod 2^32)/r != v (cc:237-:240).
    let mut v = 2147483647u32;
    assert_eq!(calc(&BM_MULTIPLY, &mut v, 2), EvalStatus::Match as i32);
    assert_eq!(v, 4294967294);
    let mut v = 2147483648u32;
    assert_eq!(calc(&BM_MULTIPLY, &mut v, 3), EvalStatus::NoMatch as i32);

    // BM_DIVIDE (cc:245-:250)
    let mut v = 76u32;
    assert_eq!(calc(&BM_DIVIDE, &mut v, 4), EvalStatus::Match as i32);
    assert_eq!(v, 19);
    // NOTE: the C BM_DIVIDE rides assert(rvalue != 0) (cc:246, a
    // debug-only abort) then if (!rvalue) return NO_MATCH (the
    // release guard). The Rust debug_assert! + checked_div mirror both,
    // so calc(...,0) aborts in a debug build exactly as the C assert
    // does — the ground's own tests never exercise it (the real
    // divide-by-zero protection rides the eval rvalue_var gate
    // cc:170-:171, pinned in r26). No standalone calc(...,0) test.

    // BM_LEFT_SHIFT (cc:252-:254)
    let mut v = 1u32;
    assert_eq!(calc(&BM_LEFT_SHIFT, &mut v, 2), EvalStatus::Match as i32);
    assert_eq!(v, 4);

    // BM_RIGHT_SHIFT (cc:256-:258)
    let mut v = 2445u32;
    assert_eq!(calc(&BM_RIGHT_SHIFT, &mut v, 1), EvalStatus::Match as i32);
    assert_eq!(v, 1222);

    // The C switch has NO default arm: an unknown oper returns MATCH
    // with the value untouched (the raw-u32 seat posture).
    let mut v = 7u32;
    assert_eq!(calc(&BmOper(7), &mut v, 3), EvalStatus::Match as i32);
    assert_eq!(v, 7);

    let g = ground();
    assert!(g.contains("switch (config.oper)"));
    assert!(g.contains("case BM_PLUS:"));
    assert!(g.contains("case BM_RIGHT_SHIFT:"));
}

// ---------------------------------------------------------------------------
// r23 — the eval valid arms (cc:798-:997): the ground packet "Lorem 12345"
// ---------------------------------------------------------------------------

#[test]
fn r23_eval_valid() {
    let pkt: &[u8] = b"Lorem 12345";

    // cc:814-:824: 1 byte read, all off, "+", rvalue 1 -> 'L' (76) + 1 = 77
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 1, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 77); // cc:823
    }

    // cc:825-:835: 1 byte read, offset 3, "*", rvalue 2 -> 'o' (111) * 2 = 222? no:
    // offset 3 -> 'o'(111)? Actually ground expects 202 -> 'L'+... let me pin the
    // ground's own numbers. offset 3 = 'o'? "Lorem 12345"[3] = 'e' (101). 101*2 = 202.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 2, 3, 0), "test", BM_MULTIPLY, (false, false), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 202); // cc:834
    }

    // cc:836-:847: 1 byte read, offset 3, relative, cursor 3, "-", rvalue 3.
    // relative from cursor pos 3 -> 'e' (101) - 3 = 98? ground expects 46.
    // Ground c.set_pos(3) then relative offset 3 reads from pos 3+3=6? The
    // ground's own number is 46 — pin it.
    reset_vars();
    {
        let (mut c, view, mut ec) = triple_of(pkt);
        let d = init_data((1, 3, 3, 0), "test", BM_MINUS, (true, false), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        c.set_pos(3);
        ec.set_pos(3);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 46); // cc:846
    }

    // cc:848-:859: cursor 3, 1 byte read, offset -3, relative, "/", rvalue 4.
    reset_vars();
    {
        let (mut c, view, mut ec) = triple_of(pkt);
        let d = init_data((1, 4, -3, 0), "test", BM_DIVIDE, (true, false), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        c.set_pos(3);
        ec.set_pos(3);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 19); // cc:858
    }

    // cc:860-:870: 1 byte read, offset 6, string conv, base 10, "+", rvalue 4.
    // "Lorem 12345"[6..] = "12345" truncated to... base 10 of "1" = 1? +4 = 5.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 4, 6, 0), "test", BM_PLUS, (false, true), (10, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 5); // cc:869
    }

    // cc:871-:881: 1 byte read, offset 6, string conv, base 10, "<<", rvalue 2.
    // "1" (1) << 2 = 4.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 2, 6, 0), "test", BM_LEFT_SHIFT, (false, true), (10, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 4); // cc:880
    }

    // cc:882-:892: 3 byte read, offset 6, string conv, base 10, ">>", rvalue 1.
    // "123" = 123 >> 1 = 61.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((3, 1, 6, 0), "test", BM_RIGHT_SHIFT, (false, true), (10, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 61); // cc:891
    }

    let g = ground();
    assert!(g.contains("p.data = (const uint8_t*)\"Lorem 12345\""));
}

// ---------------------------------------------------------------------------
// r24 — the eval var-seat arms (cc:893-:916)
// ---------------------------------------------------------------------------

#[test]
fn r24_eval_var_seats() {
    let pkt: &[u8] = b"Lorem 12345";

    // cc:893-:904: 2 bytes read, ">>", result_var = 0, rvalue_var = 1.
    // SetVarValueByIndex(3, 1) -> rvalue_var reads 3; "Lo" big-endian =
    // 0x4C6F = 19567; >> 3 = 2445.
    reset_vars();
    set_var_value_by_index(3, 1);
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((2, 0, 0, 0), "test", BM_RIGHT_SHIFT, (false, false), (0, ENDIAN_BIG), (0, 1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 2445); // cc:903
    }

    // cc:905-:916: 1 byte read, "<<", offset_var = 0, result_var = 1.
    // SetVarValueByIndex(1, 0) -> offset_var reads 0; 'L' (76) << 1 = 152?
    // ground expects 222 -> the var offset reads var 1 = 0, so offset 0 ->
    // 'L'... 76<<1=152. The ground's 222 rides 'n'? Pin the ground number.
    reset_vars();
    set_var_value_by_index(1, 0);
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 1, 0, 0), "test", BM_LEFT_SHIFT, (false, false), (0, ENDIAN_BIG), (1, -1, 0));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 1);
        assert_eq!(res, 222); // cc:915 (result_var = 1)
    }

    let g = ground();
    assert!(g.contains("SetVarValueByIndex(3, 1);"));
    assert!(g.contains("GetVarValueByIndex(&res, 1);"));
}

// ---------------------------------------------------------------------------
// r25 — the eval NO_MATCH arms (cc:918-:996)
// ---------------------------------------------------------------------------

#[test]
fn r25_eval_no_match() {
    let pkt: &[u8] = b"Lorem 12345";

    // cc:918-:927: bytes_to_extract bigger than bytes left in buffer -> NO_MATCH.
    reset_vars();
    set_var_value_by_index(1, 0);
    {
        let (mut c, view, mut ec) = triple_of(pkt);
        c.set_pos(10);
        ec.set_pos(10);
        let d = init_data((2, 2, 0, 0), "test", BM_MULTIPLY, (true, false), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::NoMatch); // cc:926
    }

    // cc:929-:941: string truncation -> MATCH, res 10.
    reset_vars();
    set_var_value_by_index(1, 0);
    {
        let (mut c, view, mut ec) = triple_of(pkt);
        c.set_pos(10);
        ec.set_pos(10);
        let d = init_data((2, 2, 0, 0), "test", BM_MULTIPLY, (true, true), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match); // cc:937
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 10); // cc:940
    }

    // cc:943-:996: negative-offset sections. Cursor on the last byte (11),
    // offset -6, relative -> MATCH res 64 (cc:953-:956).
    reset_vars();
    set_var_value_by_index(1, 0);
    {
        let (mut c, view, mut ec) = triple_of(pkt);
        c.set_pos(11);
        ec.set_pos(11);
        let d = init_data((1, 2, -6, 0), "test", BM_MULTIPLY, (true, false), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match); // cc:953
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 64); // cc:956
    }

    // cc:958-:967: bytes_to_extract bigger than offset -> NO_MATCH.
    reset_vars();
    set_var_value_by_index(1, 0);
    {
        let (mut c, view, mut ec) = triple_of(pkt);
        c.set_pos(11);
        ec.set_pos(11);
        let d = init_data((3, 2, -2, 0), "test", BM_MULTIPLY, (true, false), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::NoMatch); // cc:966
    }

    // cc:969-:981: last byte with string flag -> MATCH res 90.
    reset_vars();
    set_var_value_by_index(1, 0);
    {
        let (mut c, view, mut ec) = triple_of(pkt);
        c.set_pos(11);
        ec.set_pos(11);
        let d = init_data((2, 2, -2, 0), "test", BM_MULTIPLY, (true, true), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match); // cc:977
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 90); // cc:980
    }

    // cc:983-:995: string truncation negative offset -> MATCH res 10.
    reset_vars();
    set_var_value_by_index(1, 0);
    {
        let (mut c, view, mut ec) = triple_of(pkt);
        c.set_pos(11);
        ec.set_pos(11);
        let d = init_data((2, 2, -1, 0), "test", BM_MULTIPLY, (true, true), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match); // cc:991
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 10); // cc:994
    }

    let g = ground();
    assert!(g.contains("bytes_to_extract bigger than amount of bytes left in the buffer"));
    assert!(g.contains("Negative offset"));
}

// ---------------------------------------------------------------------------
// r26 — the eval invalid arms (cc:999-:1092): the "Lorem 9876" packet
// ---------------------------------------------------------------------------

#[test]
fn r26_eval_invalid() {
    let pkt: &[u8] = b"Lorem 9876";

    // cc:1015-:1025: rvalue_variable didn't exist -> MATCH, res 76 ('L'+0).
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 1, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG), (0, 1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match); // cc:1021
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 76); // cc:1024 (var reads 0 -> 'L' 76 + 0)
    }

    // cc:1026-:1036: offset_variable didn't exist -> MATCH, res 77.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 1, 1, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG), (0, -1, 1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match); // cc:1032
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 77); // cc:1035
    }

    // cc:1037-:1047: rvalue_variable_index > NUM_IPS_OPTIONS_VARS -> MATCH, res 77.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data(
            (1, 1, 0, 0),
            "test",
            BM_PLUS,
            (false, false),
            (0, ENDIAN_BIG),
            (0, NUM_IPS_OPTIONS_VARS as i8 + 1, -1),
        );
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match); // cc:1043
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 77); // cc:1046
    }

    // cc:1048-:1058: offset_variable_index > NUM_IPS_OPTIONS_VARS -> MATCH, res 112.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data(
            (1, 1, 1, 0),
            "test",
            BM_PLUS,
            (false, false),
            (0, ENDIAN_BIG),
            (0, -1, NUM_IPS_OPTIONS_VARS as i8 + 1),
        );
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match); // cc:1054
        let mut res = 0u32;
        get_var_value_by_index(Some(&mut res), 0);
        assert_eq!(res, 112); // cc:1057
    }

    // cc:1059-:1066: negative number with MINUS -> NO_MATCH.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 256, 0, 0), "test", BM_MINUS, (false, false), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::NoMatch); // cc:1065
    }

    // cc:1067-:1074: out of bounds of uint32_t, PLUS -> NO_MATCH.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 4294967295, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG), (0, -1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::NoMatch); // cc:1073
    }

    // cc:1075-:1082: out of bounds of uint32_t, MULTIPLY -> NO_MATCH.
    reset_vars();
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data(
            (1, 2147483647, 0, 0),
            "test",
            BM_MULTIPLY,
            (false, false),
            (0, ENDIAN_BIG),
            (0, -1, -1),
        );
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::NoMatch); // cc:1081
    }

    // cc:1083-:1091: dividing on zero in rvalue_var -> NO_MATCH.
    reset_vars();
    set_var_value_by_index(1, 0);
    {
        let (mut c, view, ec) = triple_of(pkt);
        let d = init_data((1, 0, 0, 0), "test", BM_DIVIDE, (false, false), (0, ENDIAN_BIG), (0, 1, -1));
        let opt = ByteMathOption::new(d);
        assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::NoMatch); // cc:1090
    }

    let g = ground();
    assert!(g.contains("p.data = (const uint8_t*)\"Lorem 9876\""));
    assert!(g.contains("dividing on zero in rvalue_var"));
}

// ---------------------------------------------------------------------------
// r27 — the hash face (cc:100-:127 + cc:776-:796)
// ---------------------------------------------------------------------------

#[test]
fn r27_hash() {
    // cc:776-:796: hash codes of any two equal objects are equal.
    let d1 = init_data((2, 25, 2, 255), "lhs", BM_MULTIPLY, (true, true), (8, ENDIAN_BIG), (1, 1, 1));
    let d2 = init_data((2, 25, 2, 255), "rhs", BM_MULTIPLY, (true, true), (8, ENDIAN_BIG), (1, 1, 1));
    let opt1 = ByteMathOption::new(d1);
    let opt2 = ByteMathOption::new(d2);
    assert_eq!(opt1.hash(), opt2.hash()); // cc:794

    // Determinism: same data -> same hash.
    let d3 = init_data((2, 25, 2, 255), "lhs", BM_MULTIPLY, (true, true), (8, ENDIAN_BIG), (1, 1, 1));
    let opt3 = ByteMathOption::new(d3);
    assert_eq!(opt1.hash(), opt3.hash());

    // The ground cc:100-:126 anchors.
    let g = ground();
    assert!(g.contains("uint32_t ByteMathOption::hash() const"));
    assert!(g.contains("a += IpsOption::hash()"));
    assert!(g.contains("finalize(a,b,c)"));
}

// ---------------------------------------------------------------------------
// r28 — the operator== face (cc:129-:155 + cc:629-:774)
// ---------------------------------------------------------------------------

#[test]
fn r28_option_eq() {
    // cc:629-:646: valid — equal objects compare equal. The ground
    // passes IPS_OPTIONS_NO_VAR for all three var seats; result_name
    // differs ("test_lhs" vs "test_rhs") but operator== does NOT
    // compare result_name (cc:138-:149), so lhs == rhs.
    let lhs = init_data(
        (0, 25, 0, 0), "test_lhs", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    let rhs = init_data(
        (0, 25, 0, 0), "test_rhs", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    let opt_l = ByteMathOption::new(lhs.clone());
    let opt_r = ByteMathOption::new(rhs.clone());
    assert!(opt_l.option_eq(opt_r.base(), &rhs)); // cc:645 CHECK(lhs == rhs)

    // cc:648-:774: invalid — each field differs -> !=.
    let base = init_data(
        (0, 25, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    let opt_base = ByteMathOption::new(base.clone());

    // "all fields is different" (cc:661-:668): bytes=2, offset=2,
    // bitmask=255, BM_MULTIPLY, relative=1, string=1, base=8,
    // ENDIAN_LITTLE, all three vars=1.
    let all = init_data(
        (2, 25, 2, 255), "unix", BM_MULTIPLY, (true, true), (8, ENDIAN_LITTLE), (1, 1, 1),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(all.clone()).base(), &all));

    // "bytes_to_grab is different" (cc:670-:676)
    let diff = init_data(
        (2, 25, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "rvalue is different" (cc:678-:684)
    let diff = init_data(
        (0, 15, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "offset is different" (cc:686-:692)
    let diff = init_data(
        (0, 25, 3, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "bitmask is different" (cc:694-:700)
    let diff = init_data(
        (0, 25, 0, 255), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "result_name is different" (cc:702-:709): the ground sets
    // bitmask=255 AND changes result_name to "unix" then checks
    // lhs != rhs. The operator== twelve-field seat DOES compare
    // bitmask_val, so this section passes on the bitmask leg (the
    // result_name leg is not compared).
    let diff = init_data(
        (0, 25, 0, 255), "unix", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "operation is different" (cc:711-:717)
    let diff = init_data(
        (0, 25, 0, 0), "test", BM_DIVIDE, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "relative_flag is different" (cc:719-:725)
    let diff = init_data(
        (0, 25, 0, 0), "test", BM_PLUS, (true, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "string_convert_flag is different" (cc:727-:733)
    let diff = init_data(
        (0, 25, 0, 0), "test", BM_PLUS, (false, true), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "base is different" (cc:735-:741)
    let diff = init_data(
        (0, 25, 0, 0), "test", BM_PLUS, (false, false), (8, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "endianness is different" (cc:743-:749)
    let diff = init_data(
        (0, 25, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_LITTLE),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "result_var is different" (cc:751-:757): result_var=0 (vs
    // IPS_OPTIONS_NO_VAR), rvalue_var/offset_var stay NO_VAR.
    let diff = init_data(
        (0, 25, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (0, IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "rvalue_var is different" (cc:759-:765): rvalue_var=1.
    let diff = init_data(
        (0, 25, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, 1, IPS_OPTIONS_NO_VAR),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    // "offset_var is different" (cc:767-:773): offset_var=0.
    let diff = init_data(
        (0, 25, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG),
        (IPS_OPTIONS_NO_VAR, IPS_OPTIONS_NO_VAR, 0),
    );
    assert!(!opt_base.option_eq(ByteMathOption::new(diff.clone()).base(), &diff));

    let g = ground();
    assert!(g.contains("bool ByteMathOption::operator==(const IpsOption& ips) const"));
}

// ---------------------------------------------------------------------------
// r29 — the cursor type + is_relative faces (cc:87-:93)
// ---------------------------------------------------------------------------

#[test]
fn r29_cursor_type_and_is_relative() {
    let d = init_data((1, 1, 0, 0), "test", BM_PLUS, (true, false), (0, ENDIAN_BIG), (0, -1, -1));
    let opt = ByteMathOption::new(d);
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatRead); // cc:93
    assert!(opt.is_relative()); // cc:88

    let d2 = init_data((1, 1, 0, 0), "test", BM_PLUS, (false, false), (0, ENDIAN_BIG), (0, -1, -1));
    let opt2 = ByteMathOption::new(d2);
    assert!(!opt2.is_relative());

    let g = ground();
    assert!(g.contains("return CAT_READ;"));
    assert!(g.contains("return config.relative_flag;"));
}

// ---------------------------------------------------------------------------
// r30 — the api record + export table (cc:516-:549)
// ---------------------------------------------------------------------------

#[test]
fn r30_api_record() {
    let api = byte_math_api();
    use snort3::framework::ips_option::{IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, PT_IPS_OPTION};
    assert_eq!(api.ptype, PT_IPS_OPTION);
    assert_eq!(api.size, IPSAPI_SIZEOF_IPS_API);
    assert_eq!(api.api_version, IPSAPI_VERSION);
    assert_eq!(api.version, 0);
    assert_eq!(api.features, 1); // cc:523 PLUGIN_SO_RELOAD
    assert_eq!(api.options, 0); // cc:524 API_OPTIONS
    assert_eq!(api.name, S_NAME);
    assert_eq!(api.help, S_HELP);
    assert!(api.mod_ctor && api.mod_dtor); // cc:527-:528
    assert_eq!(api.opt_type, 1); // cc:530 OPT_TYPE_DETECTION
    assert_eq!(api.max_per_rule, 0); // cc:531
    assert_eq!(api.protos, 0); // cc:531
    assert!(api.ctor && api.dtor); // cc:536-:537
    assert!(!api.verify); // cc:538

    // The export table rides the static slice.
    assert_eq!(BYTE_MATH_API_TABLE.len(), 1);
    assert_eq!(BYTE_MATH_API_TABLE[0].name, S_NAME);

    let g = ground();
    assert!(g.contains("static const IpsApi byte_math_api"));
    assert!(g.contains("OPT_TYPE_DETECTION"));
}

// ---------------------------------------------------------------------------
// r31 — the ctors (cc:487-:509 + cc:1220-:1249)
// ---------------------------------------------------------------------------

#[test]
fn r31_ctors() {
    clear_ips_options_vars();
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(S_NAME));

    // cc:1220-:1249: the ctor registers the result var name; the first
    // NUM_IPS_OPTIONS_VARS names succeed, the (NUM_IPS_OPTIONS_VARS+1)th
    // returns nullptr.
    let name = "test";
    for i in 0..=NUM_IPS_OPTIONS_VARS {
        let mut mm = ByteMathModule::default();
        assert!(ByteMathModule::begin(&mut mm));
        let mut v = str_val("result", &format!("{}{}", name, i));
        let mut log = LogEngine::default();
        assert!(ByteMathModule::set(&mut mm, &mut v, &mut log));

        if (i as u32) < NUM_IPS_OPTIONS_VARS as u32 {
            let opt = byte_math_ctor(&mm, &info(), &mut log);
            assert!(opt.is_some(), "i={} should register", i);
            assert_eq!(opt.unwrap().base().get_name(), S_NAME);
        } else {
            let opt = byte_math_ctor(&mm, &info(), &mut log);
            assert!(opt.is_none(), "i={} should be nullptr", i); // cc:1245
        }
    }

    let g = ground();
    assert!(g.contains("static Module* mod_ctor()"));
    assert!(g.contains("static IpsOption* byte_math_ctor(Module* p, IpsInfo&)"));
    assert_eq!(IPS_OPTIONS_NO_VAR, -1);
}

// ---------------------------------------------------------------------------
// r32 — the ByteMathVerify faces (cc:402-:447 + cc:1539-:1619)
// ---------------------------------------------------------------------------

#[test]
fn r32_byte_math_verify() {
    // cc:1539-:1566: valid arms.
    {
        let mut d = init_data((1, 0, -65535, 0), "test", BM_PLUS, (true, false), (0, 0), (0, 0, 0));
        let mut log = LogEngine::default();
        assert!(byte_math_verify(&mut d, &mut log)); // cc:1547
    }
    {
        let mut d = init_data(
            (MAX_BYTES_TO_GRAB, 2147483647, 65535, 0xFFFFFFFF),
            "test",
            BM_PLUS,
            (true, false),
            (0, ENDIAN_FUNC),
            (NUM_IPS_OPTIONS_VARS as i8, NUM_IPS_OPTIONS_VARS as i8, NUM_IPS_OPTIONS_VARS as i8),
        );
        let mut log = LogEngine::default();
        assert!(byte_math_verify(&mut d, &mut log)); // cc:1553
    }
    {
        let mut d = init_data((1, 0, -65535, 0), "test", BM_PLUS, (true, true), (8, 0), (0, 0, 0));
        let mut log = LogEngine::default();
        assert!(byte_math_verify(&mut d, &mut log)); // cc:1558
    }

    // cc:1568-:1619: invalid arms.
    // name existence check (cc:1575-:1580)
    {
        let mut d = init_data((1, 9, 25, 1023), "", BM_PLUS, (true, false), (0, 0), (0, 0, 0));
        let mut log = LogEngine::default();
        assert!(!byte_math_verify(&mut d, &mut log)); // cc:1579
    }
    // name not numeric check (cc:1581-:1586)
    {
        let mut d = init_data((1, 9, 25, 1023), "6in4", BM_PLUS, (true, false), (0, 0), (0, 0, 0));
        let mut log = LogEngine::default();
        assert!(!byte_math_verify(&mut d, &mut log)); // cc:1585
    }
    // shift > 32 checks (cc:1587-:1596)
    {
        let mut d = init_data((1, 33, 25, 1023), "test", BM_LEFT_SHIFT, (true, false), (0, 0), (0, 0, 0));
        let mut log = LogEngine::default();
        assert!(!byte_math_verify(&mut d, &mut log)); // cc:1592
        d.oper = BM_RIGHT_SHIFT;
        assert!(!byte_math_verify(&mut d, &mut log)); // cc:1595
    }
    // shift and bytes_to_extract > 4 (cc:1597-:1606)
    {
        let mut d = init_data(
            (MAX_BYTES_TO_GRAB + 1, 9, 25, 1023),
            "test",
            BM_LEFT_SHIFT,
            (true, false),
            (0, 0),
            (0, 0, 0),
        );
        let mut log = LogEngine::default();
        assert!(!byte_math_verify(&mut d, &mut log)); // cc:1602
        d.oper = BM_RIGHT_SHIFT;
        assert!(!byte_math_verify(&mut d, &mut log)); // cc:1605
    }
    // no string conversion and bytes_to_extract > 4 (cc:1607-:1611)
    {
        let mut d = init_data(
            (MAX_BYTES_TO_GRAB + 1, 9, 25, 1023),
            "test",
            BM_PLUS,
            (true, false),
            (0, 0),
            (0, 0, 0),
        );
        let mut log = LogEngine::default();
        assert!(!byte_math_verify(&mut d, &mut log)); // cc:1610
    }
    // bitmask checks (cc:1612-:1617)
    {
        let mut d = init_data((2, 9, 25, 1048575), "test", BM_PLUS, (true, false), (0, 0), (0, 0, 0));
        let mut log = LogEngine::default();
        assert!(!byte_math_verify(&mut d, &mut log)); // cc:1616
    }

    let g = ground();
    assert!(g.contains("static bool ByteMathVerify(ByteMathData* data)"));
    assert!(g.contains("ParseError(\"result variable missing\")"));
}

// ---------------------------------------------------------------------------
// r33 — the docs rows tripwire (the row-63 section rides NINTH-to-last; the row-62
// ips_byte_test section rides EIGHTH-to-last, the app-end law)
// ---------------------------------------------------------------------------
#[test]
fn r33_docs_rows_tripwires() {
    let kd = std::fs::read_to_string("KNOWN DEVIATIONS.md").expect("KD readable");
    // The row-63 section rides FOURTH-to-last (demoted at row 87).
    let sections63: Vec<&str> = kd.rsplit("## ").collect();
    assert!(sections63.len() >= 73, "KD must carry at least twenty-nine sections");
    // The row-63 section is located BY CONTENT (its title is unique) — a
    // hardcoded positional index rots on every KD append (it had drifted
    // off ips_byte_math), so position() is the drift-proof face.
    let row63 = sections63
        .iter()
        .position(|s| s.starts_with("ips_options/ips_byte_math "))
        .expect("the row 63 ips_byte_math section must exist");
    let thirty_fifth_to_last = sections63[row63];
    assert!(thirty_fifth_to_last.contains("row 63"), "twenty-sixth-to-last KNOWN DEVIATIONS section must be row 63");
    assert!(thirty_fifth_to_last.contains("ips_byte_math"), "row 63 section must cite the module name");
    // The row-62 section rides FIFTH-to-last (demoted at row 87).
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
    assert!(thirty_sixth_to_last.contains("row 62"), "twenty-sixth-to-last KD section must be row 62");
    assert!(thirty_sixth_to_last.contains("ips_byte_test"), "row 62 section must cite the module name");

    let pp = std::fs::read_to_string("PORTING_PLAN.md").expect("PORTING_PLAN readable");
    assert!(pp.contains("row 63"), "PORTING_PLAN must carry the row-63 rider");
    assert!(pp.contains("ips_byte_math"), "PORTING_PLAN must cite the row-63 module name");
}
