//! Row 22 parity twin — the next body of the ips_options fleet campaign after
//! the 21c registry (body 60/60). This row lands ground
//! ips_options/ips_file_meta.cc (189 L, md5 b2231ed61c687251928f4b156b2deed4)
//! ported to src/ips_options/ips_file_meta.rs — the FILE_META_API record, the
//! FileMetaModule ctor (the 3-arg Module(s_name, s_help, s_params), cc:76), the
//! three mutating faces (begin cc:90-:94, set cc:96-:125, end cc:127-:131), the
//! get_usage() DETECT face (cc:81-:84), the mod_ctor / mod_dtor / file_meta_ctor
//! faces and the export table.
//!
//! THE CAMPAIGN'S HEADLINE DIFFERENCES of row 22: (a) OPT_TYPE_META
//! (cc:169) while get_usage() still returns DETECT (cc:81-:84): the META seat
//! lives in the RECORD, NOT the usage (the two seats must not be conflated);
//! the META class itself is NOT new here — 20d detection_filter already
//! carries OPT_TYPE_META at its cc:123;
//! (b) the FIRST five-param s_params table (cc:50-:68, [Parameter; 6] with the
//! PT_MAX sentinel — the LARGEST param table of the campaign; 20d
//! detection_filter carries four); (c) the final PT_INT seat cc:55 "1:1023"
//! (the range DEFERS, the port Parameter carries no range slot; 20d
//! detection_filter already carries PT_INT-with-range "1:max32" at its
//! cc:45/:48); (d) the FIRST end() of the fleet (cc:127-:131 — the
//! set_rule_id_from_type call, a FRESH inherent (&mut self) face since
//! ModuleVirt carries no writable end); (e) the FIRST multi-token CSV split in
//! a set() arm (cc:112-:117 istringstream + getline ',' → String::split(','),
//! the 20e split_once is first-comma-only); (f) the FIRST set_file_id static
//! (ips_option.cc :125-:126, uint64_t ⇒ u64, the WIDEST numeric seat of the
//! instantiator family).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::file_api::file_lib::FileEnvLite;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::IpsOption;
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_file_meta::{
    FILE_META_API, FILE_META_S_HELP, FILE_META_S_NAME, FILE_META_S_PARAMS, FileMetaData,
    FileMetaModule, IPS_FILE_META_API_TABLE, PLUGIN_SO_RELOAD, file_meta_ctor, mod_ctor, mod_dtor,
};
use std::cell::RefCell;
use std::rc::Rc;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

fn ground(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", SRC())).expect("ground face unreadable")
}

// ---- the ground body provenance (content pins) ----

#[test]
fn r01_ground_body_provenance() {
    let fm = ground("ips_options/ips_file_meta.cc");

    // the name + help identity (cc:31, cc:70-:71)
    assert!(fm.contains("#define s_name \"file_meta\""));
    assert!(fm.contains("rule option to set file metadata (file type and id)"));

    // the FileMetaData struct (cc:37-:44): the five seats
    assert!(fm.contains("struct FileMetaData"));
    assert!(fm.contains("uint32_t file_id = 0;"));
    assert!(fm.contains("std::string file_type;"));
    assert!(fm.contains("std::string category;"));
    assert!(fm.contains("std::string version;"));
    assert!(fm.contains("std::vector<std::string> groups;"));

    // the module class + the 3-arg ctor (cc:73, cc:76)
    assert!(fm.contains("class FileMetaModule : public Module"));
    assert!(fm.contains("FileMetaModule() : Module(s_name, s_help, s_params) { }"));

    // the three virtual face decls (cc:77-:79) + get_usage DETECT (cc:81-:84)
    assert!(fm.contains("bool begin(const char*, int, SnortConfig*) override;"));
    assert!(fm.contains("bool set(const char*, Value&, SnortConfig*) override;"));
    assert!(fm.contains("bool end(const char*, int, SnortConfig*) override;"));
    assert!(fm.contains("return DETECT;"));

    // the fmc member (cc:87)
    assert!(fm.contains("FileMetaData fmc;"));
}

// ---- the s_params table: the five params + PT_MAX sentinel (cc:50-:68) ----

#[test]
fn r02_param_table() {
    let fm = ground("ips_options/ips_file_meta.cc");

    // the ground param names + PT_INT id seat + the "1:1023" range (cc:52-:67)
    assert!(fm.contains("\"type\", Parameter::PT_STRING"));
    assert!(fm.contains("\"id\", Parameter::PT_INT, \"1:1023\""));
    assert!(fm.contains("\"category\", Parameter::PT_STRING"));
    assert!(fm.contains("\"group\", Parameter::PT_STRING"));
    assert!(fm.contains("\"version\", Parameter::PT_STRING"));
    assert!(fm.contains("PT_MAX"));

    // the landed table: [Parameter; 6] — five real params + PT_MAX sentinel.
    assert_eq!(FILE_META_S_PARAMS.len(), 6);
    // the five names ride Some(name); the sentinel rides None.
    assert_eq!(FILE_META_S_PARAMS[0].name, Some("type"));
    assert_eq!(FILE_META_S_PARAMS[1].name, Some("id"));
    assert_eq!(FILE_META_S_PARAMS[2].name, Some("category"));
    assert_eq!(FILE_META_S_PARAMS[3].name, Some("group"));
    assert_eq!(FILE_META_S_PARAMS[4].name, Some("version"));
    assert_eq!(FILE_META_S_PARAMS[5].name, None);
    // the ptype arms: id is PtInt, the rest PtString, sentinel PtMax.
    assert_eq!(FILE_META_S_PARAMS[0].ptype, PtType::PtString);
    assert_eq!(FILE_META_S_PARAMS[1].ptype, PtType::PtInt);
    assert_eq!(FILE_META_S_PARAMS[2].ptype, PtType::PtString);
    assert_eq!(FILE_META_S_PARAMS[3].ptype, PtType::PtString);
    assert_eq!(FILE_META_S_PARAMS[4].ptype, PtType::PtString);
    assert_eq!(FILE_META_S_PARAMS[5].ptype, PtType::PtMax);
    // the range "1:1023" DEFERS (the port Parameter carries no range slot) —
    // every deflt rides None.
    for p in FILE_META_S_PARAMS.iter() {
        assert_eq!(p.deflt, None);
    }
}

// ---- the name/help identity (cc:31, cc:70-:71) ----

#[test]
fn r03_name_help_identity() {
    assert_eq!(FILE_META_S_NAME, "file_meta");
    assert_eq!(FILE_META_S_HELP, "rule option to set file metadata (file type and id)");

    // the multi-line #define: the macro NAME line (cc:70) and the string line
    // (cc:71) are asserted SEPARATELY (the 21b multi-line-#define law).
    let fm = ground("ips_options/ips_file_meta.cc");
    assert!(fm.contains("#define s_help \\"));
    assert!(fm.contains("\"rule option to set file metadata (file type and id)\""));
}

// ---- FileMetaData default: the C++ default-member-init posture (cc:39) ----

#[test]
fn r04_file_meta_data_default() {
    let fmd = FileMetaData::default();
    assert_eq!(fmd.file_id, 0); // cc:39 `= 0`
    assert!(fmd.file_type.is_empty());
    assert!(fmd.category.is_empty());
    assert!(fmd.version.is_empty());
    assert!(fmd.groups.is_empty());
}

// ---- the module ctor: the 3-arg Module(s_name, s_help, s_params) (cc:76) ----

#[test]
fn r05_module_ctor() {
    let m = FileMetaModule::new();
    assert_eq!(m.base().get_name(), Some(FILE_META_S_NAME));
    // the 3-arg ctor carries the param list (cc:76 s_params).
    assert!(m.base().get_parameters().is_some());
    assert_eq!(m.base().get_parameters().map(|p| p.len()), Some(6));
    // the fmc starts at the default-member-init posture.
    assert_eq!(m.fmc.file_id, 0);
    assert!(m.fmc.groups.is_empty());
}

// ---- begin(): clears groups (cc:90-:94) ----

#[test]
fn r06_begin_clears_groups() {
    let mut m = FileMetaModule::new();
    // seed groups, then begin() must clear them (cc:92 `fmc.groups.clear();`).
    m.fmc.groups.push("alpha".to_string());
    m.fmc.groups.push("beta".to_string());
    assert_eq!(m.fmc.groups.len(), 2);
    // UFCS: the inherent (&mut self) begin collides with the ModuleVirt (&self)
    // default, so a plain m.begin() resolves to the TRAIT method — the UFCS
    // call law. The inherent face is the one that carries the write.
    assert!(FileMetaModule::begin(&mut m)); // cc:93 `return true;`
    assert!(m.fmc.groups.is_empty());
    // begin() does NOT touch the other four seats.
    assert_eq!(m.fmc.file_id, 0);
}

// ---- set(): the five-arm ladder (cc:96-:125) ----

#[test]
fn r07_set_ladder() {
    static P_TYPE: Parameter =
        Parameter { name: Some("type"), ptype: PtType::PtString, deflt: None };
    static P_ID: Parameter =
        Parameter { name: Some("id"), ptype: PtType::PtInt, deflt: None };
    static P_CATEGORY: Parameter =
        Parameter { name: Some("category"), ptype: PtType::PtString, deflt: None };
    static P_GROUP: Parameter =
        Parameter { name: Some("group"), ptype: PtType::PtString, deflt: None };
    static P_VERSION: Parameter =
        Parameter { name: Some("version"), ptype: PtType::PtString, deflt: None };

    let mut m = FileMetaModule::new();

    // cc:98-:101 the "type" arm
    let mut v = Value::from_str("pcap");
    v.set_param(&P_TYPE);
    assert!(FileMetaModule::set(&mut m, "", &mut v)); // cc:124 `return true;`
    assert_eq!(m.fmc.file_type, "pcap");

    // cc:102-:105 the "id" arm (get_uint32 into the u32 seat)
    let mut v = Value::from_u64(42);
    v.set_param(&P_ID);
    assert!(FileMetaModule::set(&mut m, "", &mut v));
    assert_eq!(m.fmc.file_id, 42);

    // cc:106-:109 the "category" arm
    let mut v = Value::from_str("capture");
    v.set_param(&P_CATEGORY);
    assert!(FileMetaModule::set(&mut m, "", &mut v));
    assert_eq!(m.fmc.category, "capture");

    // cc:110-:118 the "group" arm — the MULTI-token CSV split
    let mut v = Value::from_str("a,b,c");
    v.set_param(&P_GROUP);
    assert!(FileMetaModule::set(&mut m, "", &mut v));
    assert_eq!(m.fmc.groups, vec!["a".to_string(), "b".to_string(), "c".to_string()]);

    // cc:119-:120 the "version" arm
    let mut v = Value::from_str("1.0");
    v.set_param(&P_VERSION);
    assert!(FileMetaModule::set(&mut m, "", &mut v));
    assert_eq!(m.fmc.version, "1.0");

    // cc:121-:122 the unknown-key reject: `else return false;`
    static P_UNKNOWN: Parameter =
        Parameter { name: Some("bogus"), ptype: PtType::PtString, deflt: None };
    let mut v = Value::from_str("x");
    v.set_param(&P_UNKNOWN);
    assert!(!FileMetaModule::set(&mut m, "", &mut v)); // cc:122 `return false;`
}

// ---- set() group arm: the multi-token CSV split is UNBOUNDED (cc:112-:117) ----

#[test]
fn r08_group_csv_split_unbounded() {
    static P_GROUP: Parameter =
        Parameter { name: Some("group"), ptype: PtType::PtString, deflt: None };
    let mut m = FileMetaModule::new();

    // the 20e split_once is first-comma-only; row 22's split(',') is the
    // UNBOUNDED multi-token split (cc:114 `while (std::getline(stream,
    // tmpstr, ','))`). Five tokens must ALL land.
    let mut v = Value::from_str("g1,g2,g3,g4,g5");
    v.set_param(&P_GROUP);
    assert!(FileMetaModule::set(&mut m, "", &mut v));
    assert_eq!(m.fmc.groups.len(), 5);
    assert_eq!(m.fmc.groups[0], "g1");
    assert_eq!(m.fmc.groups[4], "g5");

    // a single token rides as a one-element vector (the ground getline still
    // emits one token when there is no comma).
    let mut m2 = FileMetaModule::new();
    let mut v = Value::from_str("solo");
    v.set_param(&P_GROUP);
    assert!(FileMetaModule::set(&mut m2, "", &mut v));
    assert_eq!(m2.fmc.groups, vec!["solo".to_string()]);
}

// ---- end(): the set_rule_id_from_type call (cc:127-:131) ----

#[test]
fn r09_end_calls_set_rule_id_from_type() {
    // The ground end() (cc:127-:131) calls set_rule_id_from_type(sc, ...) and
    // returns true. The port's end() takes the FileEnvLite env (the seam for
    // sc) and returns true. With a default FileEnvLite (file_config: None) the
    // set_rule_id_from_type sink is a silent no-op (file_config.rs get_file_
    // config() None leg) — the call still returns true.
    let mut m = FileMetaModule::new();
    m.fmc.file_id = 7;
    m.fmc.file_type = "pcap".to_string();
    m.fmc.category = "capture".to_string();
    m.fmc.version = "1.0".to_string();
    m.fmc.groups = vec!["a".to_string()];

    let env = FileEnvLite::default();
    assert!(FileMetaModule::end(&mut m, &env)); // cc:130 `return true;`

    // the ground end() body pin (cc:129): the set_rule_id_from_type call with
    // the six fmc seats.
    let fm = ground("ips_options/ips_file_meta.cc");
    assert!(fm.contains(
        "set_rule_id_from_type(sc, fmc.file_id, fmc.file_type, fmc.category, fmc.version, fmc.groups);"
    ));
    assert!(fm.contains("bool FileMetaModule::end(const char*, int, SnortConfig* sc)"));
}

// ---- get_usage(): DETECT, NOT the META seat (cc:81-:84) ----

#[test]
fn r10_get_usage_is_detect() {
    // cc:81-:84 `Usage get_usage() const override { return DETECT; }` — the
    // usage is DETECT even though the RECORD's opt_type is OPT_TYPE_META
    // (cc:169). The two seats must not be conflated.
    let m = FileMetaModule::new();
    assert_eq!(m.get_usage(), snort3::codecs::codec_module::C_USAGE_DETECT);
    // the ground pin (cc:83)
    let fm = ground("ips_options/ips_file_meta.cc");
    assert!(fm.contains("return DETECT;"));
}

// ---- mod_ctor / mod_dtor faces (cc:137-:145) ----

#[test]
fn r11_ctor_dtor_faces() {
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(FILE_META_S_NAME));
    mod_dtor(m);
}

// ---- file_meta_ctor: the set_file_id write + the nullptr return (cc:148-:153) ----

#[test]
fn r12_file_meta_ctor_writes_file_id() {
    // cc:148-:153 `file_meta_ctor` — casts p to FileMetaModule*, calls
    // IpsOption::set_file_id(info, m->fmc.file_id), returns nullptr. The
    // nullptr return rides the unit face (the 19q-21c posture: no raw
    // IpsOption allocation); the set_file_id write is the real effect.
    let mut m = FileMetaModule::new();
    m.fmc.file_id = 99;

    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn, None);
    // the sigInfo.file_id starts at 0 (the default-member-init posture)
    assert_eq!(info.otn.borrow().sigInfo.file_id, 0);

    file_meta_ctor(&m, &info);

    // cc:151 `IpsOption::set_file_id(info, m->fmc.file_id);` — the write lands.
    assert_eq!(info.otn.borrow().sigInfo.file_id, 99);

    // the ground pin (cc:151-:152): the set_file_id call + the nullptr return.
    let fm = ground("ips_options/ips_file_meta.cc");
    assert!(fm.contains("IpsOption::set_file_id(info, m->fmc.file_id);"));
    assert!(fm.contains("return nullptr;"));
}

// ---- the set_file_id static: the WIDEST numeric seat (ips_option.cc :125-:126) ----

#[test]
fn r13_set_file_id_static() {
    // The ground set_file_id (ips_option.cc :125-:126) is
    // `void IpsOption::set_file_id(const IpsInfo& info, uint64_t fid) {
    // info.otn->sigInfo.file_id = fid; }` — the u64 width rides the u64 Rust
    // seat with no narrowing (unlike set_priority's uint32_t).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn, None);

    // a value above the u32 range proves the seat is u64, not u32.
    let big: u64 = 0x1_0000_0000; // 2^32, beyond u32::MAX
    IpsOption::set_file_id(&info, big);
    assert_eq!(info.otn.borrow().sigInfo.file_id, big);

    // the ground decl + body pins.
    let opt_cc = ground("framework/ips_option.cc");
    assert!(opt_cc.contains("void IpsOption::set_file_id(const IpsInfo& info, uint64_t fid)"));
    assert!(opt_cc.contains("info.otn->sigInfo.file_id = fid;"));
    let opt_h = ground("framework/ips_option.h");
    assert!(opt_h.contains("static void set_file_id(const IpsInfo&, uint64_t);"));
}

// ---- the record identity: THE META seat (cc:155-:179) ----

#[test]
fn r14_record_identity() {
    // cc:155-:179 the file_meta_api record. The opt_type rides OPT_TYPE_META
    // (cc:169) — THE META seat. max_per_rule 1 (cc:170), ctor=true (cc:176
    // file_meta_ctor), the four pinit/pterm/tinit/tterm + two dtor/verify
    // nullptrs false.
    let rec = &FILE_META_API;
    assert_eq!(rec.name, "file_meta");
    assert_eq!(rec.help, FILE_META_S_HELP);
    assert_eq!(rec.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(rec.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(rec.features, PLUGIN_SO_RELOAD);
    assert_eq!(rec.options, 0); // API_OPTIONS = 0
    assert_eq!(rec.opt_type, 2); // OPT_TYPE_META = 2 (cc:169) — THE META SEAT
    assert_eq!(rec.max_per_rule, 1); // cc:170
    assert_eq!(rec.protos, 0); // PROTO_BIT__NONE = 0 (cc:171)
    assert!(rec.mod_ctor && rec.mod_dtor);
    assert!(rec.ctor); // cc:176 file_meta_ctor
    assert!(!rec.dtor && !rec.verify);
    assert!(!rec.pinit && !rec.pterm && !rec.tinit && !rec.tterm);

    // the ground record pins.
    let fm = ground("ips_options/ips_file_meta.cc");
    assert!(fm.contains("static const IpsApi file_meta_api ="));
    assert!(fm.contains("OPT_TYPE_META,"));
    assert!(fm.contains("file_meta_ctor,"));
}

// ---- the export table: the 19p IpsApiTable deviation (cc:181-:189) ----

#[test]
fn r15_export_table() {
    // cc:181-:189 the `const BaseApi* ips_file_meta[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr (cc:188) rides the slice
    // length.
    assert_eq!(IPS_FILE_META_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_FILE_META_API_TABLE[0], &FILE_META_API));

    // the ground export pins: BOTH the BUILDING_SO arm (cc:182) and the #else
    // arm (cc:184) + the BaseApi head row (cc:187).
    let fm = ground("ips_options/ips_file_meta.cc");
    assert!(fm.contains("SO_PUBLIC const BaseApi* snort_plugins[] ="));
    assert!(fm.contains("const BaseApi* ips_file_meta[] ="));
    assert!(fm.contains("&file_meta_api.base,"));
}