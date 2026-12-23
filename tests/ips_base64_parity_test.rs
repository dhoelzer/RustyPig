//! Row-48 parity twin: ips_base64.cc (364 L, md5
//! f95c386a19b04be7f7352f13a18c94c1) -> src/ips_options/ips_base64.rs
//! (+ src/mime/decode_b64.rs, the base64 DECODER the eval consumes).
//!
//! Reads the GROUND at runtime (std::fs::read_to_string of
//! /opt/data/snort3-src/src/ips_options/ips_base64.cc) and pins the landed
//! module against it. The row-48 laws pinned here:
//!   * ips_base64 is the FIRST body carrying TWO IpsApi records —
//!     base64_decode (cc:249-:272) + base64_data (cc:326-:349), exported
//!     as the two-entry `ips_base64[]` (cc:356-:364).
//!   * base64_decode config seat is `Base64DecodeData` (cc:52-:57 — the
//!     bytes_to_decode/offset/flags trio), the FIFTH landed STRUCT config
//!     (rows 42/45/46/47 ipopts/ip_proto/isdataat/rpc first..fourth).
//!   * base64_decode eval (cc:116-:166) is the FIRST of the fleet to
//!     acquire the DETECTION alt-buffer through
//!     `DetectionEngine::acquire_alt_buffer(p)` (cc:119), unfold through
//!     `sf_unfold_header` (cc:146) and decode through `sf_base64decode`
//!     (cc:157 — the mime/decode_b64.cc decoder).
//!   * base64_data eval (cc:292-:303) reads the alt-buffer through
//!     `DetectionEngine::get_alt_buffer(p)` (cc:295) and sets the cursor
//!     to the decoded bytes (cc:300).
//!   * base64_data ctor (cc:309-:319) is the FIRST of the fleet gated on
//!     `IpsOption::has_plugin(info, "base64_decode")` (cc:312) with a
//!     ParseError throw on the missing-plugin arm (cc:314).
//!   * hash (cc:82-:95) rides TWO mix passes (cc:88 + cc:91) with a
//!     SINGLE post-first-mix base add (cc:89 `a += IpsOption::hash();`),
//!     returning c=flags. NO mix_str.
//!   * operator== (cc:97-:114): the base name gate (cc:99) + the
//!     bytes_to_decode/offset/flags equality (cc:106-:109).
//!   * the module is one of the bodies overriding get_usage() to DETECT
//!     (cc:197-:198 — the row-45 ip_proto / row-47 rpc posture).
//!
//! The ModuleVirt trait is deliberately NOT imported (the row-41 law:
//! importing a trait with a same-named default method hijacks m.begin()/
//! m.set() to the TRAIT default; the base64 write seats ride the INHERENT
//! faces).
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{EvalStatus};
use snort3::framework::value::Value;
use snort3::framework::parameter::Type as PtType;
use snort3::ips_options::ips_base64::{
    base64_data_ctor, base64_decode_ctor, mod_ctor, Base64DataOption, Base64DecodeData,
    Base64DecodeOption, Base64EvalReadFace, Base64HasPluginFace, B64DecodeModule,
    BASE64_API_TABLE, BASE64_DATA_API, BASE64_DECODE_API,
    BASE64DECODE_RELATIVE_FLAG, BASE64_S_HELP, BASE64_S_NAME, BASE64_S_PARAMS, DECODE_BLEN,
};
use snort3::mime::decode_b64::sf_base64decode;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_base64.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_base64.cc readable")
}

// ----------------------------------------------------------------------------
// r01: the ground names / s_name / s_help / s_params literals.
// ----------------------------------------------------------------------------
#[test]
fn r01_ground_names() {
    let g = ground();
    assert!(g.contains("s_name \"base64_decode\""), "s_name literal cc:41");
    assert!(
        g.contains("rule option to decode base64 data - must be used with base64_data option"),
        "s_help literal cc:43-:44"
    );
    assert!(g.contains("\"bytes\""), "param name cc:174");
    assert!(g.contains("\"offset\""), "param name cc:177");
    assert!(g.contains("\"relative\""), "param name cc:180");
    assert!(g.contains("number of base64 encoded bytes to decode"), "param help cc:175");
    // the landed consts mirror the ground literals.
    assert_eq!(BASE64_S_NAME, "base64_decode");
    assert_eq!(
        BASE64_S_HELP,
        "rule option to decode base64 data - must be used with base64_data option"
    );
    assert_eq!(BASE64_S_PARAMS.len(), 4);
    assert_eq!(BASE64_S_PARAMS[0].name, Some("bytes"));
    assert_eq!(BASE64_S_PARAMS[0].ptype, PtType::PtInt);
    assert_eq!(BASE64_S_PARAMS[1].name, Some("offset"));
    assert_eq!(BASE64_S_PARAMS[1].ptype, PtType::PtInt);
    assert_eq!(BASE64_S_PARAMS[2].name, Some("relative"));
    assert_eq!(BASE64_S_PARAMS[2].ptype, PtType::PtImplied);
    assert_eq!(BASE64_S_PARAMS[3].ptype, PtType::PtMax);
}

// ----------------------------------------------------------------------------
// r02: the relative flag (cc:50) + the DECODE_BLEN constant.
// ----------------------------------------------------------------------------
#[test]
fn r02_relative_flag() {
    let g = ground();
    assert!(g.contains("#define BASE64DECODE_RELATIVE_FLAG 0x01"), "flag cc:50");
    assert_eq!(BASE64DECODE_RELATIVE_FLAG, 0x01);
    // detection_buf.h :27 `#define DECODE_BLEN 65535`.
    assert_eq!(DECODE_BLEN, 65535);
}

// ----------------------------------------------------------------------------
// r03: the Base64DecodeData STRUCT config seat (cc:52-:57) — the FIFTH landed
// STRUCT config (rows 42/45/46/47 ipopts/ip_proto/isdataat/rpc first..fourth).
// ----------------------------------------------------------------------------
#[test]
fn r03_struct_config_seat() {
    let g = ground();
    assert!(g.contains("struct Base64DecodeData"), "struct decl cc:52");
    assert!(g.contains("uint32_t bytes_to_decode;"), "bytes_to_decode seat cc:54");
    assert!(g.contains("uint32_t offset;"), "offset seat cc:55");
    assert!(g.contains("uint8_t flags;"), "flags seat cc:56");
    // the landed seat mirrors the ground shape (Default == the cc:201/cc:206
    // zero face).
    let d = Base64DecodeData::default();
    assert_eq!(d.bytes_to_decode, 0);
    assert_eq!(d.offset, 0);
    assert_eq!(d.flags, 0);
    let d2 = Base64DecodeData { bytes_to_decode: 100, offset: 2, flags: 1 };
    assert_eq!(d2.bytes_to_decode, 100);
    assert_eq!(d2.offset, 2);
    assert_eq!(d2.flags, 1);
}

// ----------------------------------------------------------------------------
// r04: the base64 DECODER (mime/decode_b64.cc — the cc:157 consumer). A full
// "Man" quad decodes; a leading '=' is an error; the invalid marker is 100.
// ----------------------------------------------------------------------------
#[test]
fn r04_decoder() {
    let g = ground();
    assert!(g.contains("sf_base64decode"), "cc:157 decode call");
    // "TWFu" -> "Man" (the ground decode of the T/W/A/f quad).
    let mut out = [0u8; 16];
    let (rc, written) = sf_base64decode(b"TWFu", 4, &mut out, 16);
    assert_eq!(rc, 0);
    assert_eq!(written, 3);
    assert_eq!(&out[..3], b"Man");
    // a leading '=' (base64data[0]=='=') -> error -> rc=-1 (cc:171, cc:222).
    let mut out2 = [0u8; 16];
    let (rc2, _) = sf_base64decode(b"=AAA", 4, &mut out2, 16);
    assert_eq!(rc2, -1, "leading '=' -> error (cc:171/:222)");
    // an '=' in slot 3 is a padding stop, NOT an error.
    let mut out3 = [0u8; 16];
    let (rc3, w3) = sf_base64decode(b"TQ==", 4, &mut out3, 16);
    assert_eq!(rc3, 0);
    assert_eq!(w3, 1, "trailing '==' pads to 1 byte");
}

// ----------------------------------------------------------------------------
// r05: hash (cc:82-:95) — the TWO-mix-pass numeric mix returning c=flags.
// ----------------------------------------------------------------------------
#[test]
fn r05_hash() {
    let g = ground();
    // the ground hash rides TWO mix passes + the post-first-mix base add.
    assert!(g.contains("mix(a,b,c);"), "mix pass cc:88/cc:91");
    assert!(g.contains("a += IpsOption::hash();"), "base-hash add cc:89");
    assert!(g.contains("finalize(a,b,c);"), "finalize cc:92");
    assert!(g.contains("return c;"), "return c=flags cc:94");
    // the hash varies with the c seat (flags) — the seat hash returns.
    let a = Base64DecodeOption::new(Base64DecodeData { bytes_to_decode: 1, offset: 2, flags: 3 });
    let b = Base64DecodeOption::new(Base64DecodeData { bytes_to_decode: 1, offset: 2, flags: 4 });
    assert_ne!(a.hash(), b.hash(), "flags seat varies the hash (c)");
    // determinism.
    let a2 = Base64DecodeOption::new(Base64DecodeData { bytes_to_decode: 1, offset: 2, flags: 3 });
    assert_eq!(a.hash(), a2.hash());
}

// ----------------------------------------------------------------------------
// r06: operator== (cc:97-:114) — the base name gate + compound equality.
// ----------------------------------------------------------------------------
#[test]
fn r06_option_eq() {
    let g = ground();
    assert!(g.contains("IpsOption::operator==(ips)"), "base gate cc:99");
    assert!(g.contains("left->bytes_to_decode == right->bytes_to_decode"), "bytes eq cc:106");
    assert!(g.contains("left->offset == right->offset"), "offset eq cc:107");
    assert!(g.contains("left->flags == right->flags"), "flags eq cc:108");
    // the landed option_eq: identical configs equal, differing configs unequal.
    let cfg = Base64DecodeData { bytes_to_decode: 100, offset: 2, flags: 1 };
    let a = Base64DecodeOption::new(cfg);
    // identical config -> equal (the compound gate passes).
    assert!(a.option_eq(a.base(), &cfg), "identical config -> option_eq true");
    // differing offset -> unequal (the ground cc:107 compares offset).
    let cfg_diff = Base64DecodeData { bytes_to_decode: 100, offset: 99, flags: 1 };
    let d = Base64DecodeOption::new(cfg_diff);
    assert!(!a.option_eq(d.base(), &cfg_diff), "differing offset -> option_eq false");
    // differing flags -> unequal (the ground cc:108 compares flags).
    let cfg_flags = Base64DecodeData { bytes_to_decode: 100, offset: 2, flags: 7 };
    let f = Base64DecodeOption::new(cfg_flags);
    assert!(!a.option_eq(f.base(), &cfg_flags), "differing flags -> option_eq false");
}

// ----------------------------------------------------------------------------
// r07: decode eval — offset >= size -> NO_MATCH (cc:137-:138).
// ----------------------------------------------------------------------------
#[test]
fn r07_eval_offset_gate() {
    let g = ground();
    assert!(g.contains("if ( idx->offset >= size )"), "offset gate cc:137");
    assert!(g.contains("return NO_MATCH;"), "NO_MATCH arms cc:138/:149/:161");
    // an offset past the cursor size -> NO_MATCH.
    let mut c = Cursor::default();
    c.set("base64_decode", b"AAAA", false);
    let cfg = Base64DecodeData { bytes_to_decode: 0, offset: 10, flags: 0 };
    let opt = Base64DecodeOption::new(cfg);
    let mut p = Base64EvalReadFace::default();
    let st = opt.eval(&mut c, &mut p);
    assert_eq!(st, EvalStatus::NoMatch, "offset >= size -> NO_MATCH (cc:137)");
}

// ----------------------------------------------------------------------------
// r08: decode eval MATCH — a base64 cursor the config decodes into the
// alt-buffer (cc:157-:165).
// ----------------------------------------------------------------------------
#[test]
fn r08_eval_match() {
    let g = ground();
    assert!(g.contains("sf_base64decode"), "decode call cc:157");
    assert!(g.contains("return MATCH;"), "MATCH cc:165");
    // a cursor carrying "TWFu" (base64 of "Man"); bytes_to_decode 0 = no cap.
    let mut c = Cursor::default();
    c.set("base64_decode", b"TWFu", false);
    let cfg = Base64DecodeData { bytes_to_decode: 0, offset: 0, flags: 0 };
    let opt = Base64DecodeOption::new(cfg);
    let mut p = Base64EvalReadFace::default();
    let st = opt.eval(&mut c, &mut p);
    assert_eq!(st, EvalStatus::Match, "well-formed base64 cursor matches");
    // the decoded "Man" landed in the alt-buffer (the cc:119 acquire seat).
    assert_eq!(p.alt_len, 3);
    assert_eq!(&p.alt_buf[..3], b"Man");
}

// ----------------------------------------------------------------------------
// r09: decode eval — the bytes_to_decode cap (cc:152-:155) truncates.
// ----------------------------------------------------------------------------
#[test]
fn r09_eval_bytes_cap() {
    let g = ground();
    assert!(g.contains("if (idx->bytes_to_decode && (base64_size > idx->bytes_to_decode))"),
        "bytes cap cc:152");
    // "TWFu" decodes to 3 bytes ("Man"); capping at 2 truncates the decode.
    let mut c = Cursor::default();
    c.set("base64_decode", b"TWFu", false);
    let cfg = Base64DecodeData { bytes_to_decode: 2, offset: 0, flags: 0 };
    let opt = Base64DecodeOption::new(cfg);
    let mut p = Base64EvalReadFace::default();
    let st = opt.eval(&mut c, &mut p);
    assert_eq!(st, EvalStatus::Match);
    // the cap bounds the decode input to 2 chars -> the quad never completes.
    assert_eq!(p.alt_len, 0, "bytes_to_decode cap truncates the quad");
}

// ----------------------------------------------------------------------------
// r10: decode eval — the relative flag reads the cursor from its start
// (cc:126-:129) instead of the buffer head.
// ----------------------------------------------------------------------------
#[test]
fn r10_eval_relative() {
    let g = ground();
    assert!(g.contains("if (idx->flags & BASE64DECODE_RELATIVE_FLAG)"), "relative gate cc:126");
    assert!(g.contains("start_ptr = c.start();"), "relative start cc:128");
    // relative flag set + a leading offset skipping into the base64.
    let mut c = Cursor::default();
    c.set("base64_decode", b"xxTWFu", false);
    let cfg = Base64DecodeData { bytes_to_decode: 0, offset: 2, flags: BASE64DECODE_RELATIVE_FLAG };
    let opt = Base64DecodeOption::new(cfg);
    let mut p = Base64EvalReadFace::default();
    let st = opt.eval(&mut c, &mut p);
    assert_eq!(st, EvalStatus::Match);
    assert_eq!(&p.alt_buf[..p.alt_len as usize], b"Man", "relative offset skips 'xx'");
}

// ----------------------------------------------------------------------------
// r11: base64_data eval — an empty alt-buffer -> NO_MATCH (cc:297-:298); a
// populated one -> MATCH + the cursor set (cc:300).
// ----------------------------------------------------------------------------
#[test]
fn r11_data_eval() {
    let g = ground();
    assert!(g.contains("if ( !base64_decode_buffer.len )"), "empty gate cc:297");
    assert!(g.contains("c.set(s_data_name, base64_decode_buffer.data, base64_decode_buffer.len);"),
        "cursor set cc:300");
    // empty alt-buffer -> NO_MATCH.
    let opt = Base64DataOption::new();
    let mut c = Cursor::default();
    let empty = Base64EvalReadFace::default();
    assert_eq!(opt.eval(&mut c, &empty), EvalStatus::NoMatch, "empty alt -> NO_MATCH (cc:297)");
    // populated alt-buffer -> MATCH + the cursor carries the decoded bytes.
    let mut c2 = Cursor::default();
    let full = Base64EvalReadFace { alt_buf: b"Man".to_vec(), alt_len: 3 };
    assert_eq!(opt.eval(&mut c2, &full), EvalStatus::Match, "populated alt -> MATCH");
    assert_eq!(c2.name(), "base64_data");
    assert_eq!(c2.buffer(), b"Man");
}

// ----------------------------------------------------------------------------
// r12: base64_data get_cursor_type -> CAT_SET_OTHER (cc:286-:287).
// ----------------------------------------------------------------------------
#[test]
fn r12_data_cursor_type() {
    let g = ground();
    assert!(g.contains("return CAT_SET_OTHER;"), "CAT_SET_OTHER cc:287");
    let opt = Base64DataOption::new();
    assert_eq!(opt.get_cursor_type(), snort3::framework::ips_option::CursorActionType::CatSetOther);
}

// ----------------------------------------------------------------------------
// r13: module begin() resets the config seat (cc:204-:208).
// ----------------------------------------------------------------------------
#[test]
fn r13_module_begin() {
    let g = ground();
    assert!(g.contains("memset(&data, 0, sizeof(data))"), "begin memset cc:206");
    let mut m = B64DecodeModule::new();
    // dirty the seat, then begin() must reset it.
    m.data.bytes_to_decode = 12345;
    m.data.flags = 7;
    assert!(m.begin("base64_decode", 0));
    assert_eq!(m.data.bytes_to_decode, 0, "begin resets bytes_to_decode");
    assert_eq!(m.data.flags, 0, "begin resets flags");
}

// ----------------------------------------------------------------------------
// r14: module set() bytes/offset arms (cc:210-:216) — v.get_uint32() writes.
// ----------------------------------------------------------------------------
#[test]
fn r14_module_set_bytes_offset() {
    let g = ground();
    assert!(g.contains("data.bytes_to_decode = v.get_uint32();"), "bytes arm cc:213");
    assert!(g.contains("data.offset = v.get_uint32();"), "offset arm cc:216");
    let mut m = B64DecodeModule::new();
    // bytes is PT_INT -> the ground rides v.get_uint32() (cc:213), which reads
    // the .num seat (value.rs :238-:243). Build a VtNum Value (from_i64).
    let mut v = Value::from_i64(100);
    v.set_param(&BASE64_S_PARAMS[0]);
    assert!(m.set("base64_decode", &mut v));
    assert_eq!(m.data.bytes_to_decode, 100, "bytes writes bytes_to_decode");
    // offset arm.
    let mut v2 = Value::from_i64(4);
    v2.set_param(&BASE64_S_PARAMS[1]);
    assert!(m.set("base64_decode", &mut v2));
    assert_eq!(m.data.offset, 4, "offset writes offset");
}

// ----------------------------------------------------------------------------
// r15: module set() relative arm (cc:218-:219) — the flag OR; plus the
// base64_decode_ctor copying the module data (cc:241).
// ----------------------------------------------------------------------------
#[test]
fn r15_module_set_relative_and_ctor() {
    let g = ground();
    assert!(g.contains("data.flags |= BASE64DECODE_RELATIVE_FLAG;"), "relative OR cc:219");
    assert!(g.contains("return new Base64DecodeOption(m->data);"), "ctor copies data cc:241");
    let mut m = B64DecodeModule::new();
    let mut v = Value::from_bool(true);
    v.set_param(&BASE64_S_PARAMS[2]);
    assert!(m.set("base64_decode", &mut v));
    assert_eq!(m.data.flags & BASE64DECODE_RELATIVE_FLAG, BASE64DECODE_RELATIVE_FLAG,
        "relative ORs the flag");
    // the option ctor copies the module's resolved data.
    let opt = base64_decode_ctor(&m);
    assert_eq!(opt.base().get_name(), "base64_decode");
}

// ----------------------------------------------------------------------------
// r16: the TWO api records + the two-entry table. base64_decode_api (cc:249-
// :272) opts DETECTION + `-1` max_per_rule; base64_data_api (cc:326-:349) opts
// DETECTION + `0, 0` + nullptr module ctor/dtor; the table carries BOTH.
// ----------------------------------------------------------------------------
#[test]
fn r16_two_api_records() {
    let g = ground();
    assert!(g.contains("PT_IPS_OPTION"), "ptype cc:252/:329");
    assert!(g.contains("PLUGIN_SO_RELOAD"), "features cc:256/:333");
    assert!(g.contains("API_OPTIONS"), "options cc:257/:334");
    assert!(g.contains("OPT_TYPE_DETECTION"), "opt_type cc:263/:340");
    assert!(g.contains("base64_decode_ctor,"), "decode ctor cc:269");
    assert!(g.contains("base64_decode_dtor,"), "decode dtor cc:270");
    assert!(g.contains("base64_data_ctor,"), "data ctor cc:346");
    assert!(g.contains("base64_data_dtor,"), "data dtor cc:347");
    // the landed records mirror the ground.
    assert_eq!(BASE64_DECODE_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(BASE64_DECODE_API.name, "base64_decode");
    assert_eq!(BASE64_DECODE_API.opt_type, snort3::framework::ips_option::RuleOptType::OptTypeDetection as u32);
    assert_eq!(BASE64_DECODE_API.max_per_rule, -1, "decode max_per_rule -1 (cc:264)");
    assert!(BASE64_DECODE_API.ctor && BASE64_DECODE_API.dtor, "decode ctor+dtor TRUE");
    assert_eq!(BASE64_DATA_API.name, "base64_data");
    assert_eq!(BASE64_DATA_API.max_per_rule, 0, "data max_per_rule 0 (cc:341)");
    assert!(!BASE64_DATA_API.mod_ctor && !BASE64_DATA_API.mod_dtor, "data module ctor/dtor nullptr (cc:337-:338)");
    assert!(BASE64_DATA_API.ctor && BASE64_DATA_API.dtor, "data ctor+dtor TRUE");
    // the api table carries BOTH records (the FIRST two-entry table).
    assert_eq!(BASE64_API_TABLE.len(), 2);
    // the base64_data_ctor has_plugin gate: missing plugin -> None.
    let gate_off = Base64HasPluginFace { has_base64_decode: false };
    let otn = std::rc::Rc::new(std::cell::RefCell::new(snort3::detection::treenodes::OptTreeNode::new()));
    let info = snort3::framework::ips_info::IpsInfo::new(otn, None);
    assert!(base64_data_ctor(&info, &gate_off).is_none(), "missing plugin -> None (cc:315)");
    // present plugin -> Some.
    let gate_on = Base64HasPluginFace { has_base64_decode: true };
    assert!(base64_data_ctor(&info, &gate_on).is_some(), "plugin present -> Some (cc:318)");
    // the mod_ctor face constructs the module.
    let _m = mod_ctor();
}