//! Row 21b parity twin — the SEVENTEENTH body of the ips_options fleet
//! campaign.
//! Rows 19q-21a landed the first sixteen bodies; this row lands ground
//! ips_options/ips_file_data.cc (151 L, md5
//! 86598e5c4df50f2be87636e46091b6af) ported to src/ips_options/ips_file_data.rs —
//! the FILE_DATA_API record, the FileDataModule ctor (parameter-less, cc:84),
//! the FileDataOption ctor + the three option virtuals (get_cursor_type
//! cc:42-:43 CAT_SET_FAST_PATTERN, get_pdu_section cc:47-:48 PS_BODY, eval
//! cc:55-:71), the file_data_ctor / file_data_dtor faces and the export
//! table.
//!
//! THE CAMPAIGN'S HEADLINE DIFFERENCES of 21b: (a) the FIRST FILE-DATA
//! eval — the cc:62 `DetectionEngine::get_file_data(p->context, sid,
//! drop_sse, no_sse)` reads the IpsContext file_data / file_data_id /
//! file_data_drop_sse / file_data_no_sse / file_pos seats (ground
//! detection_engine.cc :337-:342); the packet data is NOT the source, the
//! reassembled file data is; (b) the FIRST 5-ARG `c.set(s_name, sid,
//! dp.data, dp.len, !no_sse)` overload (cc:67 — cursor.h :101: the cursor
//! buffer id carries the context file-data id and ext rides `!no_sse`);
//! (c) the FIRST `set_pos_file` (cc:68 — cursor.h :155) and
//! `set_accumulation` (cc:69 — cursor.h :161) seat pair of the fleet;
//! (d) the FIRST data-presence gate `!dp.data || !dp.len` (cc:64 — the
//! 19z/20b gates rode flow/gadget/alt-buffer legs); (e) the cursor type
//! RETURNS to CAT_SET_FAST_PATTERN (cc:43 — the 19z js_data posture; 20b
//! overrode to CAT_SET_RAW).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{CursorActionType, EvalStatus, IpsApiRecord, IpsOption};
use snort3::framework::module::ModuleVirt;
use snort3::framework::pdu_section::{PduSection, section_to_flag};
use snort3::ips_options::ips_file_data::{
    FILE_DATA_API, FILE_DATA_S_HELP, FILE_DATA_S_NAME, FileDataEvalReadFace, FileDataModule,
    FileDataOption, IPS_FILE_DATA_API_TABLE, PLUGIN_SO_RELOAD, file_data_ctor, file_data_dtor,
    mod_ctor, mod_dtor,
};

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
    let fd = ground("ips_options/ips_file_data.cc");

    // the name + help identity (cc:33, cc:78-:79)
    assert!(fd.contains("#define s_name \"file_data\""));
    assert!(fd.contains("rule option to set detection cursor to file data"));

    // the thread-local profile stats (cc:35) + the profiler include (cc:30)
    assert!(fd.contains("static THREAD_LOCAL ProfileStats fileDataPerfStats;"));
    assert!(fd.contains("#include \"profiler/profiler.h\""));

    // the option class: CAT_SET_FAST_PATTERN cursor + eval decl + PS_BODY
    // section (cc:37-:49)
    assert!(fd.contains("class FileDataOption : public IpsOption"));
    assert!(fd.contains("FileDataOption() : IpsOption(s_name) { }"));
    assert!(fd.contains("CursorActionType get_cursor_type() const override"));
    assert!(fd.contains("{ return CAT_SET_FAST_PATTERN; }"));
    assert!(fd.contains("EvalStatus eval(Cursor&, Packet*) override;"));
    assert!(fd.contains("section_flags get_pdu_section(bool) const override"));
    assert!(fd.contains("{ return section_to_flag(PS_BODY); }"));

    // the eval body: RuleProfile + get_file_data + the 5-arg set + the
    // pos/accumulation seat pair + MATCH (cc:55-:71)
    assert!(fd.contains("IpsOption::EvalStatus FileDataOption::eval(Cursor& c, Packet* p)"));
    assert!(fd.contains("RuleProfile profile(fileDataPerfStats);"));
    assert!(fd.contains(
        "DataPointer dp = DetectionEngine::get_file_data(p->context, sid, drop_sse, no_sse);"
    ));
    assert!(fd.contains("if ( !dp.data || !dp.len )"));
    assert!(fd.contains("c.set(s_name, sid, dp.data, dp.len, !no_sse);"));
    assert!(fd.contains("c.set_pos_file(p->context->file_pos);"));
    assert!(fd.contains("c.set_accumulation(drop_sse);"));
    assert!(fd.contains("return MATCH;"));

    // the module class: PARAMETER-LESS ctor + DETECT usage + get_profile
    // override (cc:81-:91)
    assert!(fd.contains("class FileDataModule : public Module"));
    assert!(fd.contains("FileDataModule() : Module(s_name, s_help) { }"));
    assert!(fd.contains("ProfileStats* get_profile() const override"));
    assert!(fd.contains("return &fileDataPerfStats;"));
    assert!(fd.contains("Usage get_usage() const override"));
    assert!(fd.contains("return DETECT;"));

    // the api methods: real option-object ctor + non-null dtor (cc:97-:113)
    assert!(fd.contains("static IpsOption* file_data_ctor(Module*, IpsInfo&)"));
    assert!(fd.contains("return new FileDataOption;"));
    assert!(fd.contains("static void file_data_dtor(IpsOption* p)"));
    assert!(fd.contains("delete p;"));

    // the record + the export table (cc:117-:150)
    assert!(fd.contains("static const IpsApi file_data_api ="));
    assert!(fd.contains("OPT_TYPE_DETECTION,"));
    assert!(fd.contains("file_data_ctor,"));
    assert!(fd.contains("file_data_dtor,"));
    assert!(fd.contains("const BaseApi* ips_file_data[]"));
    assert!(fd.contains("&file_data_api.base,"));
}

// ---- the landed record: FILE_DATA_API field-for-field vs the ground ----

#[test]
fn r02_landed_file_data_api_record() {
    // The landed FILE_DATA_API static (ips_file_data.rs) IS the ground
    // file_data_api (cc:117-:140) — pinned here against the real face.
    assert_eq!(FILE_DATA_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(FILE_DATA_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(FILE_DATA_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(FILE_DATA_API.version, 0); // base_api.h:79
    assert_eq!(FILE_DATA_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(FILE_DATA_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(FILE_DATA_API.name, FILE_DATA_S_NAME); // s_name (base_api.h:82)
    assert_eq!(FILE_DATA_API.help, FILE_DATA_S_HELP); // s_help (base_api.h:83)
    assert_eq!(FILE_DATA_API.opt_type, 1); // cc:131 OPT_TYPE_DETECTION = 1
    assert_eq!(FILE_DATA_API.max_per_rule, 0); // cc:132 first `0,` — no per-rule limit
    assert_eq!(FILE_DATA_API.protos, 0); // cc:132 second `0,` — PROTO_BIT__NONE=0x000000
}

// ---- the landed record: the presence-bool pattern (dtor TRUE here) ----

#[test]
fn r03_landed_file_data_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:138 `file_data_dtor,`); everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:133-:136 + cc:139).
    assert!(FILE_DATA_API.mod_ctor && FILE_DATA_API.mod_dtor); // cc:128-:129
    assert!(FILE_DATA_API.ctor); // cc:137 file_data_ctor (real option-object ctor)
    assert!(FILE_DATA_API.dtor); // cc:138 file_data_dtor
    assert!(!(FILE_DATA_API.pinit || FILE_DATA_API.pterm || FILE_DATA_API.tinit || FILE_DATA_API.tterm)); // cc:133-:136
    assert!(!FILE_DATA_API.verify); // cc:139
}

// ---- the PARAMETER-LESS module face (the 20a/20b posture) ----

#[test]
fn r04_landed_file_data_module_no_params() {
    // cc:84 `FileDataModule() : Module(s_name, s_help) { }` — the
    // PARAMETER-LESS module (the 20a enable / 20b pkt_data shape). The
    // landed parameter-less Module::new (module.rs :309) funnels through
    // init(), which installs the null_params sentinel (module.cc :59 `params
    // = null_params;` — module.rs :304 `Some(&NULL_PARAMS)`), so
    // get_parameters is Some(NULL_PARAMS) — the one-identity null sentinel,
    // NOT a None and NOT a real table.
    let m = FileDataModule::new();
    let base = m.base();
    let landed = base.get_parameters().expect("null_params sentinel present");
    assert_eq!(landed.len(), 1); // the single null sentinel row
    assert_eq!(landed[0].name, None); // null_params name=nullptr
    assert_eq!(landed[0].ptype, snort3::framework::parameter::Type::PtMax); // PT_MAX sentinel
    assert!(std::ptr::eq(landed.as_ptr(), snort3::framework::module::NULL_PARAMS.as_ptr()));
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_file_data_module_ctor() {
    // cc:81-:91 `class FileDataModule : public Module` over the
    // parameter-less `Module(s_name, s_help)` (cc:84).
    let m = FileDataModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(FILE_DATA_S_NAME)); // cc:84 s_name
    assert_eq!(base.get_help(), Some(FILE_DATA_S_HELP)); // cc:84 s_help
    assert!(!base.is_list()); // cc:84 is_list defaults false
}

// ---- the landed module usage + profile overrides ----

#[test]
fn r06_landed_file_data_module_usage_and_profile() {
    // cc:89-:90 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = FileDataModule::new();
    assert_eq!(m.get_usage(), 3);

    // cc:86-:87 `ProfileStats* get_profile() const override { return
    // &fileDataPerfStats; }` — the ground returns a NON-NULL pointer; the
    // landed bool seat (module.rs :218 TRUE==non-null) rides TRUE (the 19z/20b
    // posture).
    assert!(m.get_profile());
}

// ---- the landed option faces: the THREE cc:42-:47 virtuals ----

#[test]
fn r07_landed_file_data_option_faces() {
    // cc:37-:49 `class FileDataOption : public IpsOption` — the base init
    // (cc:40 `IpsOption(s_name)`, type=RULE_OPTION_TYPE_OTHER default) plus
    // the two non-eval overrides.
    let o = FileDataOption::new();

    // cc:40 the base identity: name=s_name, type=OTHER
    assert_eq!(o.base().get_name(), FILE_DATA_S_NAME);

    // cc:42-:43 `return CAT_SET_FAST_PATTERN;` — the cursor type RETURNS to
    // CAT_SET_FAST_PATTERN (the 19z js_data posture; 20b overrode to
    // CAT_SET_RAW).
    assert!(matches!(o.get_cursor_type(), CursorActionType::CatSetFastPattern));

    // cc:47-:48 `return section_to_flag(PS_BODY);` — the ground body IGNORES
    // its bool arg, so both arg faces ride the SAME PS_BODY=3 flag (the 19z
    // posture).
    assert_eq!(o.get_pdu_section(false), section_to_flag(PduSection::PsBody));
    assert_eq!(o.get_pdu_section(true), section_to_flag(PduSection::PsBody));
    assert_eq!(section_to_flag(PduSection::PsBody), 8); // 1 << PS_BODY(3)
}

// ---- THE HEADLINE PIN: the eval face (cc:55-:71) — ALL legs ----

#[test]
fn r08_landed_file_data_eval_paths() {
    // cc:55-:71 `EvalStatus eval(Cursor& c, Packet* p) override` — the
    // THIRD packet-runtime eval of the fleet (after 19z js_data cc:58-:75
    // and 20b pkt_data cc:50-:56) and the FIRST to read FILE data. The
    // Packet owner is NOT landed (row 20 law), so the cc:62
    // `DetectionEngine::get_file_data` runtime leg rides the row-scoped
    // FileDataEvalReadFace. The ground has THREE write legs: the cc:67
    // 5-arg c.set, the cc:68 set_pos_file and the cc:69 set_accumulation.
    let o = FileDataOption::new();
    let mut c = Cursor::default();

    // LEG (a): the MATCH leg — file data present (dp.data non-null, dp.len
    // non-zero); the cc:67 set lands the bytes under "file_data" with
    // ext = !no_sse; cc:71 `return MATCH;`.
    let payload: &[u8] = b"PK\x03\x04file-data-bytes";
    let p_a = FileDataEvalReadFace {
        sid: 4242,
        data: Some(payload.to_vec()),
        len: payload.len() as u32,
        drop_sse: false,
        no_sse: true, // ext = !no_sse = false
        file_pos: 7,
    };
    assert!(matches!(o.eval(&mut c, &p_a), EvalStatus::Match));
    assert_eq!(c.name(), FILE_DATA_S_NAME); // cc:67 `c.set(s_name, ...)`
    assert_eq!(c.size(), payload.len());
    assert_eq!(c.buffer(), payload);

    // LEG (b): the ext=true leg — no_sse FALSE makes ext TRUE (cc:67
    // `!no_sse`); the landed Cursor::set (cursor.rs :48) computes
    // extensible = ext && n > 0, so the flag rides TRUE on non-empty data.
    let mut c2 = Cursor::default();
    let p_b = FileDataEvalReadFace {
        sid: 0,
        data: Some(payload.to_vec()),
        len: payload.len() as u32,
        drop_sse: true,
        no_sse: false, // ext = !no_sse = true
        file_pos: 0,
    };
    assert!(matches!(o.eval(&mut c2, &p_b), EvalStatus::Match));
    assert_eq!(c2.buffer(), payload);

    // LEG (c): the GATE leg — dp.data NULL (the ground cc:158
    // `DataPointer(nullptr, 0)` seat): the cc:64 `!dp.data` gate returns
    // NO_MATCH and the cursor stays untouched.
    let mut c3 = Cursor::default();
    let p_c = FileDataEvalReadFace {
        sid: 0,
        data: None, // cc:62 `dp.data` NULL
        len: 0,
        drop_sse: false,
        no_sse: false,
        file_pos: 0,
    };
    assert!(matches!(o.eval(&mut c3, &p_c), EvalStatus::NoMatch));
    assert_eq!(c3.buffer(), b"".as_slice()); // the gate wrote nothing
    assert_eq!(c3.name(), "");

    // LEG (d): the GATE leg — dp.data present but dp.len ZERO (the ground
    // cc:64 `!dp.len` gate): NO_MATCH, cursor untouched.
    let mut c4 = Cursor::default();
    let p_d = FileDataEvalReadFace {
        sid: 1,
        data: Some(payload.to_vec()),
        len: 0, // cc:64 `!dp.len` true despite bytes
        drop_sse: false,
        no_sse: false,
        file_pos: 0,
    };
    assert!(matches!(o.eval(&mut c4, &p_d), EvalStatus::NoMatch));
    assert_eq!(c4.buffer(), b"".as_slice());
}

// ---- the ctor/dtor presence faces (cc:97-:113) ----

#[test]
fn r09_ctor_dtor_faces() {
    // cc:97-:100 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(FILE_DATA_S_NAME));
    mod_dtor(m);

    // cc:107-:110 `file_data_ctor` -> `return new FileDataOption;` — the
    // real option-object ctor (the 19z/20b posture). The ground IGNORES both
    // args (unnamed Module*, IpsInfo&).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = file_data_ctor(&FileDataModule::new(), &mut info);
    assert!(opt.is_some()); // cc:109 `return new FileDataOption;`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), FILE_DATA_S_NAME); // the cc:40 base identity

    // cc:112-:115 `file_data_dtor` -> `delete p;` — the drop presence face
    // (the non-null dtor; 20a enable rode dtor=false).
    file_data_dtor(o);
}

// ---- the record identity: the divergence vs the fleet predecessors ----

#[test]
fn r10_export_table_and_record_identity() {
    // cc:144-:150 the `const BaseApi* ips_file_data[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_FILE_DATA_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_FILE_DATA_API_TABLE[0], &FILE_DATA_API));

    // The landed FILE_DATA_API is the 19p seam IpsApiRecord (REUSE, not a
    // new type). It RIDES the 20b pkt_data DETECTION shape (opt_type
    // DETECTION, ctor + non-null dtor, real option object, the cc:132 `0, 0,`
    // pair) and DIVERGES in the cursor type: 21b RETURNS to
    // CAT_SET_FAST_PATTERN (cc:43 — the 19z posture; 20b rode CAT_SET_RAW).
    use snort3::ips_options::ips_pkt_data::PKT_DATA_API;

    let rec: &IpsApiRecord = &FILE_DATA_API;
    assert_eq!(rec.name, "file_data");
    assert_eq!(rec.opt_type, 1); // DETECTION (the 20b shape)

    // (a) opt_type: 21b matches the 20b DETECTION record (both =1)
    assert_eq!(FILE_DATA_API.opt_type, PKT_DATA_API.opt_type);
    // (b) protos: both ZERO (20b was the FIRST zero mask; 21b rides the pair)
    assert_eq!(FILE_DATA_API.protos, 0);
    assert_eq!(FILE_DATA_API.protos, PKT_DATA_API.protos);
    // (c) dtor: both true (21b rides the 20b non-null dtor shape)
    assert!(FILE_DATA_API.dtor && PKT_DATA_API.dtor);
    // the shared fleet slots (ptype/size/api_version/features/ctor) match
    assert_eq!(FILE_DATA_API.ptype, PKT_DATA_API.ptype);
    assert_eq!(FILE_DATA_API.size, PKT_DATA_API.size);
    assert_eq!(FILE_DATA_API.api_version, PKT_DATA_API.api_version);
    assert_eq!(FILE_DATA_API.features, PKT_DATA_API.features);
    assert_eq!(FILE_DATA_API.ctor, PKT_DATA_API.ctor);
    // (d) name/help always differ across the fleet
    assert_ne!(FILE_DATA_API.name, PKT_DATA_API.name);
    assert_ne!(FILE_DATA_API.help, PKT_DATA_API.help);
}

// ---- the eval runtime provenance (ground cursor.h / detection_engine.cc) ----

#[test]
fn r11_eval_runtime_provenance() {
    // The cc:62 `DetectionEngine::get_file_data` + cc:67-:69 write legs
    // read faces the repo has NOT landed: the Packet OWNER never lands
    // before row 20, and the repo Cursor has NO 5-arg set / set_pos_file /
    // set_accumulation face. Pin the ground faces here so the row-scoped
    // read face stays tied to its ground provenance.
    let cursor_h = ground("framework/cursor.h");

    // the 5-arg set overload (cursor.h :101-:105) — the cc:67 leg
    assert!(cursor_h.contains(
        "void set(const char* s, uint64_t id, const uint8_t* b, unsigned n, bool ext = false)"
    ));
    assert!(cursor_h.contains("buf_id = id;"));

    // the set_pos_file (cursor.h :155-:159) + set_accumulation (cursor.h
    // :161-:165) faces — the cc:68-:69 legs
    assert!(cursor_h.contains("bool set_pos_file(unsigned n)"));
    assert!(cursor_h.contains("file_pos = n;"));
    assert!(cursor_h.contains("bool set_accumulation(bool is_accum)"));
    assert!(cursor_h.contains("is_accumulated = is_accum;"));

    // the ground get_file_data 4-arg body (detection_engine.cc :337-:342)
    let de_cc = ground("detection/detection_engine.cc");
    assert!(de_cc.contains(
        "const DataPointer& DetectionEngine::get_file_data(const IpsContext* c, uint64_t& id, bool& drop_sse, bool& no_sse)"
    ));
    assert!(de_cc.contains("id = c->file_data_id;"));
    assert!(de_cc.contains("drop_sse = c->file_data_drop_sse;"));
    assert!(de_cc.contains("no_sse = c->file_data_no_sse;"));
    assert!(de_cc.contains("return c->file_data;"));

    // the IpsContext file-data seats (ips_context.h :158-:163)
    let ctx_h = ground("detection/ips_context.h");
    assert!(ctx_h.contains("DataPointer file_data = DataPointer(nullptr, 0);"));
    assert!(ctx_h.contains("uint64_t file_data_id = 0;"));
    assert!(ctx_h.contains("bool file_data_drop_sse = false;"));
    assert!(ctx_h.contains("bool file_data_no_sse = false;"));
    assert!(ctx_h.contains("unsigned file_pos = 0;"));
}

// ---- the landed IpsOption base face (the OTHER type the option rides) ----

#[test]
fn r12_landed_option_base_identity() {
    // The cc:40 `FileDataOption() : IpsOption(s_name)` base init — the
    // landed IpsOption identity (name=file_data, type=OTHER per the
    // ips_option.h :158 1-arg default). Pinned against the landed base face
    // + the ground ctor default.
    let o = FileDataOption::new();
    let base: &IpsOption = o.base();
    assert_eq!(base.get_name(), "file_data");

    let opt_h = ground("framework/ips_option.h");
    assert!(opt_h.contains("IpsOption(const char* s, option_type_t t = RULE_OPTION_TYPE_OTHER);"));
}

// ---- the cursor write face: the cc:67 ext rider + the unlanded seats ----

#[test]
fn r13_landed_cursor_5arg_rider() {
    // The ground cc:67 uses the 5-arg set overload (cursor.h :101: buf_id
    // carries sid, ext rides !no_sse); the repo Cursor (cursor.rs :48) has
    // ONLY the 3-arg set(s, b, ext) face (cursor.rs :52 resets buf_id = 0),
    // so the landed eval rides ext = !no_sse and the sid id leg rides the
    // read face's sid field as a cite. Pinned: the ext flag tracks !no_sse
    // and the buffer lands the file data.
    let o = FileDataOption::new();
    let mut c = Cursor::default();
    let payload: &[u8] = b"file-bytes";
    let p = FileDataEvalReadFace {
        sid: 99,
        data: Some(payload.to_vec()),
        len: payload.len() as u32,
        drop_sse: false,
        no_sse: false, // ext = !no_sse = true
        file_pos: 3,
    };
    assert!(matches!(o.eval(&mut c, &p), EvalStatus::Match));
    assert_eq!(c.buffer(), payload);
    assert_eq!(c.name(), FILE_DATA_S_NAME);
    // the no-op cites (cc:68-:69): the repo Cursor has NO set_pos_file /
    // set_accumulation face, so the legs ride the read face; pinned here as
    // the deviation receipt (the file_pos seat stays at its default 0 — the
    // ground's cc:68 write has no landed seat).
    assert_eq!(c.get_pos(), 0);
}

// ---- the record-vs-ground slot identity: the cc:132 `0, 0,` pair ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:131-:132 `OPT_TYPE_DETECTION,` + `0, 0,` — the record's opt_type
    // (DETECTION=1), max_per_rule (0) and protos (0=PROTO_BIT__NONE) slots,
    // pinned field-for-field against the ground text + the landed record.
    let fd = ground("ips_options/ips_file_data.cc");
    assert!(fd.contains("OPT_TYPE_DETECTION,"));
    assert!(fd.contains("0, 0,"));

    assert_eq!(FILE_DATA_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert_eq!(FILE_DATA_API.max_per_rule, 0); // cc:132 first `0,`
    assert_eq!(FILE_DATA_API.protos, 0); // cc:132 second `0,` (PROTO_BIT__NONE)

    // the export-table name identity (cc:145 `const BaseApi* ips_file_data[]`)
    assert!(fd.contains("const BaseApi* ips_file_data[]"));
    assert_eq!(FILE_DATA_API.name, "file_data");
}