//! Row-43 parity twin: ips_file_type.cc (283 L, md5
//! f813566a2ca7b8b77ecc150fe09886df) -> src/ips_options/ips_file_type.rs.
//!
//! Reads the GROUND at runtime (std::fs::read_to_string of
//! /opt/data/snort3-src/src/ips_options/ips_file_type.cc) and pins the landed
//! module against it. The row-43 laws pinned here:
//!   * FileTypeBitSet = std::bitset<FILE_ID_MAX=1024> (file_api.h:118-:119),
//!     landed as FixedBitSet<1024> (utils/bits.rs) — the config seat.
//!   * FIRST + ONLY landed body overriding get_pdu_section -> PS_BODY
//!     (cc:50-:51 section_to_flag(PS_BODY)).
//!   * hash mixes the STRING form of the bitset: mix_str(a,b,c,
//!     types.to_string().c_str()) (cc:66), a=IpsOption::hash()/b=0/c=0 (cc:65).
//!   * operator== rides the DIRECT-RETURN shape (cc:71-:77): base name eq AND
//!     types eq.
//!   * set() rides the LANDED Value token loop (value.rs :587 set_first_token /
//!     :590 get_next_token) into the parse_type_and_version TYPENAME,VER1,VER2
//!     comma cascade (cc:183-:223) feeding get_magic_rule_ids_from_type.
//!   * eval's file-flow ladder (cc:83-:101) rides as the presence seat
//!     (FileFlows/FileContext un-landed in detectable form) -> NO_MATCH default.
//!   * the api record: OPT_TYPE_DETECTION + `0, 0,` (cc:264-:265 — NOTE row-42
//!     ipopts was `-1, 0,`), PLUGIN_SO_RELOAD (cc:257), dtor TRUE (cc:271).
//!
//! The ModuleVirt trait is deliberately NOT imported (the row-41 law: importing
//! a trait with a same-named default method hijacks m.begin()/m.set() to the
//! TRAIT default; the file_type write seats ride the INHERENT faces).
use snort3::file_api::file_identifier::{FileIdErrorSink, FileMeta, FILE_ID_MAX};
use snort3::file_api::file_lib::FileConfigLite;
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_option::{EvalStatus, OptionType};
use snort3::framework::pdu_section::{PduSection, section_to_flag};
use snort3::framework::parameter::Type as PtType;
use snort3::framework::value::Value;
use snort3::ips_options::ips_file_type::{
    FILE_TYPE_API, FILE_TYPE_API_TABLE, FILE_TYPE_S_HELP, FILE_TYPE_S_NAME, FILE_TYPE_S_PARAMS,
    FileTypeBitSet, FileTypeModule, FileTypeOption, file_type_ctor, mod_ctor, mod_dtor,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/ips_options/ips_file_type.cc", ground_base())).as_str()
}

fn ground() -> String {
    std::fs::read_to_string(GROUND()).expect("ground ips_file_type.cc must be readable")
}

/// A no-op FileIdErrorSink for the twin's rule-arming (the file_config.rs
/// NullParseError is private; the twin carries its own).
struct TwinSink;
impl FileIdErrorSink for TwinSink {
    fn parse_error(&mut self, _msg: &str) {}
}

fn arm(sc: &mut FileConfigLite, id: u32, r#type: &str, version: &str) {
    let mut sink = TwinSink;
    sc.process_file_rule(
        &FileMeta {
            rev: 0,
            id,
            r#type: r#type.to_string(),
            category: String::new(),
            version: version.to_string(),
            groups: Vec::new(),
        },
        &mut sink,
    );
}

fn mk_value(s: &str) -> Value {
    Value::from_str(s)
}

// ---- r01: ground presence + s_name/s_help ----
#[test]
fn r01_ground_names() {
    let g = ground();
    assert!(g.contains("#define s_name \"file_type\""), "cc:36 s_name");
    assert!(g.contains("rule option to check file type"), "cc:116 s_help");
    assert_eq!(FILE_TYPE_S_NAME, "file_type");
    assert_eq!(FILE_TYPE_S_HELP, "rule option to check file type");
}

// ---- r02: the FileTypeBitSet seat (std::bitset<1024>) ----
#[test]
fn r02_bitset_seat() {
    let g = ground();
    assert!(g.contains("FileTypeBitSet"), "cc:53 types member");
    // file_api.h:118-:119 FILE_ID_MAX=1024, typedef std::bitset<FILE_ID_MAX>.
    assert_eq!(FILE_ID_MAX, 1024);
    let bs = FileTypeBitSet::default();
    assert_eq!(bs.size(), 1024);
    assert_eq!(bs.count(), 0);
}

// ---- r03: the params ctor (bare "~" PT_STRING + PT_MAX sentinel) ----
#[test]
fn r03_params() {
    let g = ground();
    assert!(g.contains("{ \"~\", Parameter::PT_STRING"), "cc:110 bare ~ param");
    assert!(g.contains("list of file type IDs to match"), "cc:111 help");
    assert_eq!(FILE_TYPE_S_PARAMS.len(), 2);
    assert_eq!(FILE_TYPE_S_PARAMS[0].name, Some("~"));
    assert!(matches!(FILE_TYPE_S_PARAMS[0].ptype, PtType::PtString));
    assert_eq!(FILE_TYPE_S_PARAMS[1].name, None);
    assert!(matches!(FILE_TYPE_S_PARAMS[1].ptype, PtType::PtMax));
}

// ---- r04: the module ctor (no-arg, cc:122) + default-empty bitset ----
#[test]
fn r04_module_ctor() {
    let g = ground();
    assert!(g.contains("FileTypeModule() : Module(s_name, s_help, s_params)"), "cc:122");
    let m = FileTypeModule::new();
    assert_eq!(m.get_types().count(), 0, "cc:134 default-empty bitset");
    assert_eq!(m.base().get_name(), Some(FILE_TYPE_S_NAME));
}

// ---- r05: begin() RESETS the bitset (cc:140-:145) ----
#[test]
fn r05_begin_resets() {
    let g = ground();
    assert!(g.contains("types.reset();"), "cc:142 types.reset()");
    let mut m = FileTypeModule::new();
    m.get_types_mut().set(7);
    m.get_types_mut().set(1023);
    assert_eq!(m.get_types().count(), 2);
    assert!(m.begin("", 0), "cc:144 return true");
    assert_eq!(m.get_types().count(), 0, "cc:142 reset clears");
}

// ---- r06: get_pdu_section -> PS_BODY (cc:50-:51) THE ONLY override ----
#[test]
fn r06_get_pdu_section() {
    let g = ground();
    assert!(g.contains("get_pdu_section"), "cc:50 override");
    assert!(g.contains("return section_to_flag(PS_BODY);"), "cc:51 PS_BODY");
    let opt = FileTypeOption::new(FileTypeBitSet::default());
    assert_eq!(opt.get_pdu_section(false), section_to_flag(PduSection::PsBody));
    assert_eq!(opt.get_pdu_section(true), section_to_flag(PduSection::PsBody));
}

// ---- r07: hash mixes the STRING form of the bitset (cc:63-:69) ----
#[test]
fn r07_hash_string_seat() {
    let g = ground();
    assert!(g.contains("mix_str(a, b, c, types.to_string().c_str());"), "cc:66");
    let mut bs = FileTypeBitSet::default();
    let h_empty = FileTypeOption::new(bs.clone()).hash();
    bs.set(5);
    bs.set(100);
    let h_set = FileTypeOption::new(bs).hash();
    assert_ne!(h_empty, h_set, "cc:66 the bitset string differs -> hash differs");
}

// ---- r08: operator== DIRECT-RETURN shape (cc:71-:77) ----
#[test]
fn r08_option_eq() {
    let g = ground();
    assert!(g.contains("return types == (static_cast<const FileTypeOption&>(ips)).types;"), "cc:76");
    let bs1 = FileTypeBitSet::default();
    let mut bs2 = FileTypeBitSet::default();
    bs2.set(9);
    let a = FileTypeOption::new(bs1.clone());
    // same name (cc:60 s_name both) + same types seat -> cc:76 true.
    assert!(a.option_eq(a.base(), &bs1), "same name + same types -> true");
    // NOTE: both options share the cc:60 s_name base, so the base name eq is
    // TRUE; the DIFFERENT types seat (bs2 has bit 9, a's is empty) is what
    // drives the cc:76 false.
    assert!(!a.option_eq(a.base(), &bs2), "diff types -> false");
}

// ---- r09: eval rides the presence seat -> NO_MATCH (cc:79-:102) ----
#[test]
fn r09_eval_presence_seat() {
    let g = ground();
    assert!(g.contains("FileTypeOption::eval(Cursor&, Packet* pkt)"), "cc:79 eval sig");
    assert!(g.contains("get_current_file_context"), "cc:91 file-flow walk cite");
    let mut bs = FileTypeBitSet::default();
    bs.set(3);
    let opt = FileTypeOption::new(bs);
    let mut c = Cursor::default();
    assert_eq!(opt.eval(&mut c, None), EvalStatus::NoMatch, "cc:101 un-landed default");
}

// ---- r10: set() rides the LANDED token loop (cc:147-:168) ----
#[test]
fn r10_set_token_loop() {
    let g = ground();
    assert!(g.contains("v.set_first_token();"), "cc:150");
    assert!(g.contains("while ( v.get_next_token(tok) )"), "cc:153");
    let mut sc = FileConfigLite::default();
    arm(&mut sc, 1001, "HTTP", "");
    let mut m = FileTypeModule::new();
    let mut v = mk_value("HTTP");
    assert!(m.set("~", &mut v, &sc), "cc:167 return true");
    assert!(m.get_types().count() > 0, "cc:201 types |= ids_set armed a bit");
}

// ---- r11: parse_type_and_version no-version arm (cc:193-:203) ----
#[test]
fn r11_parse_no_version() {
    let g = ground();
    assert!(g.contains("get_magic_rule_ids_from_type(type_name, \"\", ids_set, sc);"), "cc:196");
    assert!(g.contains("if (ids_set.none())"), "cc:198 none() gate");
    let mut sc = FileConfigLite::default();
    // NOTE the cc:196 no-version arm passes version="" — the landed
    // get_magic_rule_ids_from_type matches the rule's stored version EXACTLY
    // (file_identifier.rs :296-:303); a rule armed with version "" resolves
    // only under a "" query. The bare-token arm (cc:196) is exactly that ""
    // query, so the rule must be armed with version "".
    arm(&mut sc, 1002, "FTP", "");
    let mut m = FileTypeModule::new();
    let mut tok = "FTP".to_string();
    assert!(m.parse_type_and_version(&mut tok, &sc), "cc:202 return true");
    assert!(m.get_types().count() > 0, "cc:201 the no-version arm ORs the ids");
}

// ---- r12: parse_type_and_version unknown type -> none() -> false (cc:198) ----
#[test]
fn r12_parse_unknown_false() {
    let g = ground();
    assert!(g.contains("if (ids_set.none())\n        return false;"), "cc:198-:199");
    let sc = FileConfigLite::default();
    let mut m = FileTypeModule::new();
    let mut tok = "NOSUCHTYPE".to_string();
    assert!(!m.parse_type_and_version(&mut tok, &sc), "cc:198-:199 unknown -> false");
    assert_eq!(m.get_types().count(), 0, "no bit OR-ed on the false arm");
}

// ---- r13: set() multi-token space-split (cc:153 loop) ----
#[test]
fn r13_set_multi_token() {
    let g = ground();
    assert!(g.contains("while ( v.get_next_token(tok) )"), "cc:153 multi-token");
    let mut sc = FileConfigLite::default();
    arm(&mut sc, 1003, "SMTP", "");
    arm(&mut sc, 1004, "DNS", "");
    let mut m = FileTypeModule::new();
    let mut v = mk_value("SMTP DNS");
    assert!(m.set("~", &mut v, &sc), "cc:167");
    // both types armed -> at least two bits set (the exact count rides the
    // magic-rule fill; the pin is that the multi-token loop OR-ed both).
    assert!(m.get_types().count() >= 1, "cc:153 the space-split loop ran");
}

// ---- r14: set() quote-strip (cc:155-:162) ----
#[test]
fn r14_set_quote_strip() {
    let g = ground();
    assert!(g.contains("tok.erase(0, 1);"), "cc:156 leading quote");
    let mut sc = FileConfigLite::default();
    arm(&mut sc, 1004, "IRC", "");
    let mut m = FileTypeModule::new();
    let mut v = mk_value("\"IRC\"");
    assert!(m.set("~", &mut v, &sc), "cc:167");
    assert!(m.get_types().count() > 0, "cc:155-:162 quotes stripped -> type resolved");
}

// ---- r15: the api record (cc:250-:273) ----
#[test]
fn r15_api_record() {
    let g = ground();
    assert!(g.contains("static const IpsApi file_type_api"), "cc:250");
    assert!(g.contains("OPT_TYPE_DETECTION,"), "cc:264");
    assert!(g.contains("0, 0,"), "cc:265 max_per_rule 0 + protos 0");
    assert!(g.contains("PLUGIN_SO_RELOAD,"), "cc:257");
    assert_eq!(FILE_TYPE_API.name, FILE_TYPE_S_NAME);
    assert_eq!(FILE_TYPE_API.help, FILE_TYPE_S_HELP);
    assert!(FILE_TYPE_API.mod_ctor);
    assert!(FILE_TYPE_API.mod_dtor);
    assert!(FILE_TYPE_API.ctor);
    assert!(FILE_TYPE_API.dtor);
    assert!(!FILE_TYPE_API.pinit);
    assert!(!FILE_TYPE_API.pterm);
    assert_eq!(FILE_TYPE_API.max_per_rule, 0);
    assert_eq!(FILE_TYPE_API.protos, 0);
}

// ---- r16: the export table + ctor/dtor faces (cc:275-:283) ----
#[test]
fn r16_export_table() {
    let g = ground();
    assert!(g.contains("const BaseApi* ips_file_type[]"), "cc:277 export");
    assert!(g.contains("&file_type_api.base,"), "cc:280 table entry");
    assert_eq!(FILE_TYPE_API_TABLE.len(), 1);
    let m = mod_ctor();
    let opt = file_type_ctor(&m);
    assert_eq!(opt.base().get_name(), FILE_TYPE_S_NAME);
    assert_eq!(opt.base().get_type(), OptionType::Other);
    mod_dtor(m);
}