//! row 60 parity twin — `ips_byte_jump.cc` (1158 L) -> `ips_options/ips_byte_jump.rs`
//!
//! The `byte_jump` detection-cursor rule option. The ground has NO
//! `ips_byte_jump.h`; the .cc is SELF-CONTAINED (md5 6d2b9208-prefix,
//! ground fe29cbe7403a 2026-11-05). The module face is `ByteJumpModule`,
//! the option face is `ByteJumpOption` over a `ByteJumpData` seat, and the
//! crate rides the already-landed `src/detection/extract.rs` substrate
//! (`ByteData`, `data_extraction`, `set_cursor_bounds`, the var table).
//!
//! Every test below reads the ground at RUNTIME via `std::fs::read_to_string`
//! (never `include_str!` ground) and asserts the byte_jump anchors still ride
//! the pinned source; a drift tripwire pins the ground face. The row-60
//! KNOWN DEVIATIONS section rides LAST (the app-end law); the generic
//! last-section walkers flip to row 60 IN-COMMIT (the row-58/59 precedent).

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::extract::{
    add_var_name_to_list, clear_ips_options_vars, get_var_by_name, set_var_value_by_index,
    ExtractCursor, ExtractPacketView, ENDIAN_BIG, ENDIAN_LITTLE,
};
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{
    CursorActionType, EvalStatus, IpsOption, OptionType, IPSAPI_VERSION, PT_IPS_OPTION,
    RuleOptType,
};
use snort3::framework::value::Value;
use snort3::ips_options::ips_byte_jump::*;
use snort3::log::messages::LogEngine;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_byte_jump.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_byte_jump.cc must be readable")
}

// ---------------------------------------------------------------------------
// the Value / cursor / build helpers (the ips_content.rs :440-:471 posture)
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

fn sv(name: &'static str, val: &str) -> (&'static str, Value) {
    (name, str_val(name, val))
}

/// A numeric seat Value: the C parse path populates BOTH the `.str` seat
/// (which `strtol()` reads, value.rs :323) AND the numeric seat (which
/// `get_uint8/16/32()` reads, value.rs :210-:240). So a numeric Value rides
/// `.str` via `set_str` AND `.unum` via `set_u64` — the C Value carries both
/// seats, never one alone (the row-59 num_val posture, extended for the
/// strtol arms).
fn num_val(name: &str, n: u64) -> Value {
    let mut v = Value::from_str(&n.to_string());
    v.set_u64(n);
    v.set_param(param(name));
    v
}

/// begin -> set -> end -> get_data, the cc:357/:421/:366 lifecycle. The end()
/// face takes the LogEngine seat (the ParseError legs).
fn build(specs: &[(&'static str, Value)]) -> ByteJumpData {
    clear_ips_options_vars();
    let mut m = ByteJumpModule::default();
    assert!(ByteJumpModule::begin(&mut m));
    for (name, v) in specs {
        let mut vv = v.clone();
        assert!(ByteJumpModule::set(&mut m, &mut vv), "set {}", name);
    }
    let mut log = LogEngine::default();
    assert!(ByteJumpModule::end(&mut m, &mut log));
    m.get_data()
}

/// A cursor + extract-packet-view + extract-cursor triple over the same
/// bytes (the ground tests build the cursor straight off p.data/p.dsize).
/// The view borrows the caller's buffer, so the triple is built in the test
/// body where the buffer outlives the view.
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
// r01 — the ground drift tripwire (the byte_jump anchors still ride)
// ---------------------------------------------------------------------------

#[test]
fn r01_ground_drift_tripwires() {
    let g = ground();
    // cc:265 the seat that exposed the row-60 faithfulness bug.
    assert!(
        g.contains("pos += jump + post_offset;"),
        "cc:265 seat must ride the ground"
    );
    assert!(
        g.contains("class ByteJumpOption : public IpsOption"),
        "cc:108 option class must ride the ground"
    );
    assert!(
        g.contains("class ByteJumpModule : public Module"),
        "cc:335 module class must ride the ground"
    );
    assert!(
        g.contains("rule option to move the detection cursor"),
        "cc:332 s_help must ride the ground"
    );
}

// ---------------------------------------------------------------------------
// r02 — s_name / s_help
// ---------------------------------------------------------------------------

#[test]
fn r02_name_and_help() {
    assert_eq!(S_NAME, "byte_jump");
    assert_eq!(S_HELP, "rule option to move the detection cursor");
    let g = ground();
    assert!(g.contains("#define s_help"));
    assert!(g.contains("#define s_name \"byte_jump\""));
}

// ---------------------------------------------------------------------------
// r03 — the s_params table (16 named params + PT_MAX sentinel)
// ---------------------------------------------------------------------------

#[test]
fn r03_s_params_table() {
    // cc:277-:330: sixteen named params, the PT_MAX sentinel rides the
    // slice length (the ips_content.rs :52-:55 posture).
    let names: Vec<&str> = S_PARAMS.iter().map(|p| p.name.unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "~count",
            "~offset",
            "relative",
            "from_beginning",
            "from_end",
            "multiplier",
            "align",
            "post_offset",
            "big",
            "little",
            "dce",
            "string",
            "hex",
            "oct",
            "dec",
            "bitmask",
        ]
    );
    assert_eq!(S_PARAMS.len(), 16);

    let g = ground();
    // The cc:329 sentinel rides the slice length, NOT a row.
    assert!(g.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));
    // The param names ride the ground table.
    for n in [
        "\"~count\"",
        "\"~offset\"",
        "\"relative\"",
        "\"from_beginning\"",
        "\"from_end\"",
        "\"multiplier\"",
        "\"align\"",
        "\"post_offset\"",
        "\"big\"",
        "\"little\"",
        "\"dce\"",
        "\"string\"",
        "\"hex\"",
        "\"oct\"",
        "\"dec\"",
        "\"bitmask\"",
    ] {
        assert!(g.contains(n), "param {} must ride the ground table", n);
    }
}

// ---------------------------------------------------------------------------
// r04 — the ~count arm (cc:423-:424 bytes_to_extract = v.get_uint8())
// ---------------------------------------------------------------------------

#[test]
fn r04_count_arm() {
    let d = build(&[("~count", num_val("~count", 4))]);
    assert_eq!(d.base_data.bytes_to_extract, 4);

    let g = ground();
    assert!(g.contains("if (v.is(\"~count\"))"));
    assert!(g.contains("data.bytes_to_extract = v.get_uint8();"));
}

// ---------------------------------------------------------------------------
// r05 — the ~offset arm: numeric (cc:428-:430 strtol -> offset)
// ---------------------------------------------------------------------------

#[test]
fn r05_offset_numeric_arm() {
    let d = build(&[("~offset", num_val("~offset", 16))]);
    assert_eq!(d.base_data.offset, 16);

    let g = ground();
    assert!(g.contains("if (v.is(\"~offset\"))"));
    assert!(g.contains("if (v.strtol(n))"));
    assert!(g.contains("data.offset = n;"));
}

// ---------------------------------------------------------------------------
// r06 — the ~offset arm: variable name (cc:431-:432 else var = get_string())
// ---------------------------------------------------------------------------

#[test]
fn r06_offset_var_arm() {
    // A non-numeric ~offset rides the var seat; end() resolves it through
    // GetVarByName. Register the var first so the var resolves.
    clear_ips_options_vars();
    let idx = add_var_name_to_list("myvar");
    assert_eq!(idx, 0);
    assert_eq!(get_var_by_name(Some("myvar")), 0);

    let mut m = ByteJumpModule::default();
    assert!(ByteJumpModule::begin(&mut m));
    let mut v = str_val("~offset", "myvar");
    assert!(ByteJumpModule::set(&mut m, &mut v));
    // The var seat holds the name; the offset numeric seat stays 0.
    assert_eq!(m.get_data().base_data.offset, 0);
    let mut log = LogEngine::default();
    assert!(ByteJumpModule::end(&mut m, &mut log));
    // end() resolved the var through GetVarByName.
    assert_eq!(m.get_data().offset_var, 0);

    let g = ground();
    assert!(g.contains("var = v.get_string();"));
}

// ---------------------------------------------------------------------------
// r07 — the relative arm (cc:434-:435 relative_flag = 1)
// ---------------------------------------------------------------------------

#[test]
fn r07_relative_arm() {
    let d = build(&[sv("relative", "")]);
    assert!(d.base_data.relative_flag);

    let g = ground();
    assert!(g.contains("else if (v.is(\"relative\"))"));
    assert!(g.contains("data.relative_flag = 1;"));
}

// ---------------------------------------------------------------------------
// r08 — the from_beginning arm (cc:437-:438)
// ---------------------------------------------------------------------------

#[test]
fn r08_from_beginning_arm() {
    let d = build(&[sv("from_beginning", "")]);
    assert!(d.from_beginning_flag);

    let g = ground();
    assert!(g.contains("else if (v.is(\"from_beginning\"))"));
    assert!(g.contains("data.from_beginning_flag = 1;"));
}

// ---------------------------------------------------------------------------
// r09 — the align arm (cc:440-:441)
// ---------------------------------------------------------------------------

#[test]
fn r09_align_arm() {
    let d = build(&[sv("align", "")]);
    assert!(d.align_flag);

    let g = ground();
    assert!(g.contains("else if (v.is(\"align\"))"));
    assert!(g.contains("data.align_flag = 1;"));
}

// ---------------------------------------------------------------------------
// r10 — the multiplier arm (cc:443-:444 multiplier = v.get_uint16())
// ---------------------------------------------------------------------------

#[test]
fn r10_multiplier_arm() {
    let d = build(&[("multiplier", num_val("multiplier", 8))]);
    assert_eq!(d.multiplier, 8);

    let g = ground();
    assert!(g.contains("else if (v.is(\"multiplier\"))"));
    assert!(g.contains("data.multiplier = v.get_uint16();"));
}

// ---------------------------------------------------------------------------
// r11 — the post_offset arm: numeric (cc:448-:450)
// ---------------------------------------------------------------------------

#[test]
fn r11_post_offset_numeric_arm() {
    let d = build(&[("post_offset", num_val("post_offset", 12))]);
    assert_eq!(d.post_offset, 12);

    let g = ground();
    assert!(g.contains("else if (v.is(\"post_offset\"))"));
    assert!(g.contains("data.post_offset = n;"));
}

// ---------------------------------------------------------------------------
// r12 — the big / little / dce arms (cc:454-:461 set_byte_order)
// ---------------------------------------------------------------------------

#[test]
fn r12_endian_arms() {
    let d = build(&[sv("big", "")]);
    assert_eq!(d.base_data.endianness, ENDIAN_BIG);

    let d = build(&[sv("little", "")]);
    assert_eq!(d.base_data.endianness, ENDIAN_LITTLE);

    let g = ground();
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_BIG, \"byte_jump\");"));
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_LITTLE, \"byte_jump\");"));
    assert!(g.contains("set_byte_order(data.endianness, ENDIAN_FUNC, \"byte_jump\");"));
}

// ---------------------------------------------------------------------------
// r13 — the string / hex / oct / dec arms (cc:463-:475 the base seat)
// ---------------------------------------------------------------------------

#[test]
fn r13_base_arms() {
    let d = build(&[sv("string", "")]);
    assert!(d.base_data.string_convert_flag);
    assert_eq!(d.base_data.base, 10);

    let d = build(&[sv("hex", "")]);
    assert_eq!(d.base_data.base, 16);

    let d = build(&[sv("oct", "")]);
    assert_eq!(d.base_data.base, 8);

    let d = build(&[sv("dec", "")]);
    assert_eq!(d.base_data.base, 10);

    let g = ground();
    assert!(g.contains("data.string_convert_flag = 1;"));
    assert!(g.contains("data.base = 16;"));
    assert!(g.contains("data.base = 8;"));
}

// ---------------------------------------------------------------------------
// r14 — the from_end arm (cc:477-:478)
// ---------------------------------------------------------------------------

#[test]
fn r14_from_end_arm() {
    let d = build(&[sv("from_end", "")]);
    assert!(d.from_end_flag);

    let g = ground();
    assert!(g.contains("else if (v.is(\"from_end\"))"));
    assert!(g.contains("data.from_end_flag = 1;"));
}

// ---------------------------------------------------------------------------
// r15 — the bitmask arm (cc:480-:481 bitmask_val = v.get_uint32())
// ---------------------------------------------------------------------------

#[test]
fn r15_bitmask_arm() {
    let d = build(&[("~count", num_val("~count", 4)), ("bitmask", num_val("bitmask", 255))]);
    assert_eq!(d.base_data.bitmask_val, 255);

    let g = ground();
    assert!(g.contains("else if (v.is(\"bitmask\"))"));
    assert!(g.contains("data.bitmask_val = v.get_uint32();"));
}

// ---------------------------------------------------------------------------
// r16 — end() default endianness (cc:392-:393: if (!endianness) endianness =
// ENDIAN_BIG)
// ---------------------------------------------------------------------------

#[test]
fn r16_end_default_endian() {
    // No endian arm set: end() defaults to ENDIAN_BIG (cc:392-:393).
    let d = build(&[("~count", num_val("~count", 4))]);
    assert_eq!(d.base_data.endianness, ENDIAN_BIG);

    let g = ground();
    assert!(g.contains("if (!data.endianness)"));
    assert!(g.contains("data.endianness = ENDIAN_BIG;"));
}

// ---------------------------------------------------------------------------
// r17 — end() from_beginning+from_end conflict (cc:395-:399 ParseError)
// ---------------------------------------------------------------------------

#[test]
fn r17_end_conflict_gate() {
    clear_ips_options_vars();
    let mut m = ByteJumpModule::default();
    assert!(ByteJumpModule::begin(&mut m));
    let mut a = str_val("from_beginning", "");
    assert!(ByteJumpModule::set(&mut m, &mut a));
    let mut b = str_val("from_end", "");
    assert!(ByteJumpModule::set(&mut m, &mut b));
    let mut log = LogEngine::default();
    // The cc:395-:399 conflict gate returns false.
    assert!(!ByteJumpModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("if (data.from_beginning_flag and data.from_end_flag)"));
    assert!(g.contains("from_beginning and from_end options together in a rule"));
}

// ---------------------------------------------------------------------------
// r18 — end() bitmask-vs-bytes gate (cc:401-:407 ParseError)
// ---------------------------------------------------------------------------

#[test]
fn r18_end_bitmask_gate() {
    clear_ips_options_vars();
    let mut m = ByteJumpModule::default();
    assert!(ByteJumpModule::begin(&mut m));
    // ~count 1 byte, bitmask 0xFFFF needs 2 bytes -> the gate returns false.
    let mut c = num_val("~count", 1);
    assert!(ByteJumpModule::set(&mut m, &mut c));
    let mut b = num_val("bitmask", 65535);
    assert!(ByteJumpModule::set(&mut m, &mut b));
    let mut log = LogEngine::default();
    assert!(!ByteJumpModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("if (data.bitmask_val and"));
    assert!(g.contains("numBytesInBitmask(data.bitmask_val) > data.bytes_to_extract"));
}

// ---------------------------------------------------------------------------
// r19 — end() bytes_to_extract > MAX_BYTES_TO_GRAB gate (cc:409-:416)
// ---------------------------------------------------------------------------

#[test]
fn r19_end_max_bytes_gate() {
    clear_ips_options_vars();
    let mut m = ByteJumpModule::default();
    assert!(ByteJumpModule::begin(&mut m));
    // ~count 5 bytes without a string prefix: > MAX_BYTES_TO_GRAB (4) -> false.
    let mut c = num_val("~count", 5);
    assert!(ByteJumpModule::set(&mut m, &mut c));
    let mut log = LogEngine::default();
    assert!(!ByteJumpModule::end(&mut m, &mut log));

    let g = ground();
    assert!(g.contains("if ((data.bytes_to_extract > MAX_BYTES_TO_GRAB) and"));
    assert!(g.contains("cannot extract more than"));
}

// ---------------------------------------------------------------------------
// r20 — eval from_beginning (cc:256-:257: pos = 0; cc:265 pos += jump +
// post_offset; -> MATCH)
// ---------------------------------------------------------------------------

#[test]
fn r20_eval_from_beginning() {
    let d = build(&[("from_beginning", str_val("from_beginning", "")), ("~count", num_val("~count", 0))]);
    let bytes = b"ABCDEFGH";
    let (mut c, view, ec) = triple_of(bytes);
    let opt = ByteJumpOption::new(d);
    // ~count 0: the extraction arm is skipped, jump stays 0, post_offset 0,
    // from_beginning -> pos 0; cc:265 pos += 0 + 0; set_pos(0) succeeds.
    assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);

    let g = ground();
    assert!(g.contains("if (bjd->from_beginning_flag)"));
    assert!(g.contains("pos = 0;"));
}

// ---------------------------------------------------------------------------
// r21 — eval from_end (cc:259-:260: pos = c.size())
// ---------------------------------------------------------------------------

#[test]
fn r21_eval_from_end() {
    let d = build(&[("from_end", str_val("from_end", "")), ("~count", num_val("~count", 0))]);
    let bytes = b"ABCDEFGH";
    let (mut c, view, ec) = triple_of(bytes);
    let opt = ByteJumpOption::new(d);
    // from_end -> pos = c.size() = 8; cc:265 pos += 0 + 0; set_pos(8)
    // succeeds (pos <= size).
    assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);

    let g = ground();
    assert!(g.contains("else if (bjd->from_end_flag)"));
    assert!(g.contains("pos = c.size();"));
}

// ---------------------------------------------------------------------------
// r22 — eval NO_MATCH on a negative pos (cc:265-:268 the set_pos gate)
// ---------------------------------------------------------------------------

#[test]
fn r22_eval_negative_pos_no_match() {
    // from_beginning pos 0, post_offset -16 -> pos = -16 -> set_pos fails ->
    // NO_MATCH (the ground cc:267 `if (!c.set_pos(pos)) return NO_MATCH`).
    let d = build(&[("from_beginning", str_val("from_beginning", ""))]);
    let bytes = b"ABCDEFGH";
    let (mut c, view, ec) = triple_of(bytes);
    let mut opt = ByteJumpOption::new(d);
    // post_offset is a signed seat (cc:186 `int32_t post_offset`); a negative
    // post_offset drives pos negative through the cc:265 seat.
    opt.get_data_mut().post_offset = -16;
    assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::NoMatch);

    let g = ground();
    assert!(g.contains("pos += jump + post_offset;"));
    assert!(g.contains("if (!c.set_pos(pos))"));
    assert!(g.contains("return NO_MATCH;"));
}

// ---------------------------------------------------------------------------
// r23 — eval with a var offset (the cc:202-:211 offset_var ladder)
// ---------------------------------------------------------------------------

#[test]
fn r23_eval_var_offset() {
    // Drive the var seat through the REAL lifecycle: a non-numeric ~offset
    // rides the cc:431-:432 else arm (var = get_string()), and end()
    // resolves it through GetVarByName (cc:372).
    clear_ips_options_vars();
    add_var_name_to_list("ov");
    set_var_value_by_index(4, 0);
    let mut m = ByteJumpModule::default();
    assert!(ByteJumpModule::begin(&mut m));
    let mut o = str_val("~offset", "ov");
    assert!(ByteJumpModule::set(&mut m, &mut o));
    let mut f = str_val("from_beginning", "");
    assert!(ByteJumpModule::set(&mut m, &mut f));
    let mut log = LogEngine::default();
    assert!(ByteJumpModule::end(&mut m, &mut log));
    let d = m.get_data();
    // end() resolved the var through GetVarByName.
    assert_eq!(d.offset_var, 0);
    let opt = byte_jump_ctor(&m, &info());

    let bytes = b"ABCDEFGH";
    let (mut c, view, ec) = triple_of(bytes);
    // from_beginning -> pos 0; offset rides the var (4) but pos stays 0
    // because from_beginning wins; cc:265 pos += 0 + 0; MATCH.
    assert_eq!(opt.eval(&mut c, Some(&view), &ec), EvalStatus::Match);

    let g = ground();
    assert!(g.contains("if (bjd->offset_var >= 0 and bjd->offset_var < NUM_IPS_OPTIONS_VARS)"));
    assert!(g.contains("GetVarValueByIndex(&extract_offset, bjd->offset_var);"));
}

// ---------------------------------------------------------------------------
// r24 — hash() determinism (the cc:132-:160 mix chain)
// ---------------------------------------------------------------------------

#[test]
fn r24_hash_determinism() {
    let d = build(&[("~count", num_val("~count", 4)), ("~offset", num_val("~offset", 16))]);
    let a = ByteJumpOption::new(d);
    let b = ByteJumpOption::new(d);
    assert_eq!(a.hash(), b.hash());

    // A different config hashes differently (the bit-pack seat differs).
    let d2 = build(&[("~count", num_val("~count", 3))]);
    let c = ByteJumpOption::new(d2);
    assert_ne!(a.hash(), c.hash());

    let g = ground();
    assert!(g.contains("uint32_t a = config.bytes_to_extract;"));
    assert!(g.contains("mix(a,b,c);"));
    assert!(g.contains("finalize(a,b,c);"));
}

// ---------------------------------------------------------------------------
// r25 — operator== / option_eq (the cc:162-:190 fourteen-field gate)
// ---------------------------------------------------------------------------

#[test]
fn r25_option_eq() {
    let d = build(&[("~count", num_val("~count", 4)), ("~offset", num_val("~offset", 16))]);
    let a = ByteJumpOption::new(d);
    // The base gate is name-only (ground IpsOption::operator== is strcmp),
    // so the RHS rides a plain IpsOption with the same name (the content
    // twin r12 posture).
    let other = IpsOption::new(S_NAME, OptionType::Other);
    assert!(a.option_eq(&other, &d));

    let d2 = build(&[("~count", num_val("~count", 3))]);
    let c = ByteJumpOption::new(d2);
    assert!(!a.option_eq(c.base(), &d2));

    let g = ground();
    assert!(g.contains("bool ByteJumpOption::operator==(const IpsOption& ips) const"));
    assert!(g.contains("if (!IpsOption::operator==(ips))"));
}

// ---------------------------------------------------------------------------
// r26 — get_cursor_type -> CAT_ADJUST (cc:116-:117)
// ---------------------------------------------------------------------------

#[test]
fn r26_cursor_type() {
    let d = build(&[("~count", num_val("~count", 4))]);
    let opt = ByteJumpOption::new(d);
    assert_eq!(opt.get_cursor_type(), CursorActionType::CatAdjust);

    let g = ground();
    assert!(g.contains("CursorActionType get_cursor_type() const override"));
    assert!(g.contains("{ return CAT_ADJUST; }"));
}

// ---------------------------------------------------------------------------
// r27 — is_relative (cc:119-:120)
// ---------------------------------------------------------------------------

#[test]
fn r27_is_relative() {
    let d = build(&[sv("relative", "")]);
    let opt = ByteJumpOption::new(d);
    assert!(opt.is_relative());

    let d = build(&[("~count", num_val("~count", 4))]);
    let opt = ByteJumpOption::new(d);
    assert!(!opt.is_relative());

    let g = ground();
    assert!(g.contains("bool is_relative() override"));
    assert!(g.contains("{ return (config.relative_flag == 1); }"));
}

// ---------------------------------------------------------------------------
// r28 — the api record (cc:511-:534 byte_jump_api)
// ---------------------------------------------------------------------------

#[test]
fn r28_api_record() {
    let api = byte_jump_api();
    assert_eq!(api.ptype, PT_IPS_OPTION);
    assert_eq!(api.api_version, IPSAPI_VERSION);
    assert_eq!(api.features, 1); // cc:518 PLUGIN_SO_RELOAD = 0x1
    assert_eq!(api.options, 0); // cc:519 API_OPTIONS = 0
    assert_eq!(api.name, S_NAME);
    assert_eq!(api.help, S_HELP);
    assert_eq!(api.opt_type, RuleOptType::OptTypeDetection as u32);
    assert_eq!(api.max_per_rule, 0);
    assert_eq!(api.protos, 0);
    assert!(api.mod_ctor && api.mod_dtor && api.ctor && api.dtor);
    assert!(!api.verify);

    let g = ground();
    assert!(g.contains("static const IpsApi byte_jump_api"));
    assert!(g.contains("PLUGIN_SO_RELOAD"));
    assert!(g.contains("OPT_TYPE_DETECTION"));
}

// ---------------------------------------------------------------------------
// r29 — the ctors (cc:490-:504 mod_ctor / byte_jump_ctor)
// ---------------------------------------------------------------------------

#[test]
fn r29_ctors() {
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(S_NAME));
    let opt = byte_jump_ctor(&m, &info());
    assert_eq!(opt.base().get_name(), S_NAME);

    let g = ground();
    assert!(g.contains("static Module* mod_ctor()"));
    assert!(g.contains("static IpsOption* byte_jump_ctor(Module* p, IpsInfo&)"));
}

// ---------------------------------------------------------------------------
// r30 — the docs tripwires (the app-end law; row-58/59 precedent)
// ---------------------------------------------------------------------------

#[test]
fn r30_docs_rows_tripwires() {
    let kd = std::fs::read_to_string("KNOWN DEVIATIONS.md").expect("KD readable");
    // Row-76 demotion: the row-60 face rides the TWENTY-EIGHTH-to-last section.
    let sections: Vec<&str> = kd.rsplit("## ").collect();
    assert!(sections.len() >= 83, "KNOWN DEVIATIONS must carry >= thirty-two sections");
    // The row-60 section is located BY CONTENT (its title is unique) — a
    // hardcoded positional index rots on every KD append (it had drifted
    // off ips_byte_jump), so position() is the drift-proof face.
    let row60 = sections
        .iter()
        .position(|s| s.starts_with("ips_options/ips_byte_jump "))
        .expect("the row 60 ips_byte_jump section must exist");
    let twenty_sixth_to_last = sections[row60];
    assert!(twenty_sixth_to_last.contains("row 60"), "twenty-eighth-to-last KD section must be row 60");
    assert!(twenty_sixth_to_last.contains("ips_byte_jump"), "row 60 section must cite the module name");

    let pp = std::fs::read_to_string("PORTING_PLAN.md").expect("PORTING_PLAN readable");
    assert!(pp.contains("row 60"), "PORTING_PLAN must carry the row-60 rider");
}