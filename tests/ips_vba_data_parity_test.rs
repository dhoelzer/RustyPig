//! Parity twin of the row-24 vba_data landing — the port of snort3
//! src/ips_options/ips_vba_data.cc (190 L, md5
//! e92bae27741e8fac28b719d376f57b89) pinned against the landed module
//! src/ips_options/ips_vba_data.rs + the ground text (runtime-read through
//! the 21c/22 posture — never include_str! of the ground).
//!
//! The row-24 claims this twin pins (all THREE grep-proven against the
//! landed set — the claim-audit law, row 22):
//!  * THE FIRST MODULE DESTRUCTOR of the fleet (cc:65-:78
//!    `~VbaDataModule() override` — no landed module owns ANY Drop/dtor face;
//!    repo-wide grep of src/ips_options/*.rs for `impl Drop`/`fn drop` is
//!    EMPTY pre-row-24).
//!  * THE FIRST AND ONLY body to carry the TRACE-OPTION faces (cc:83-:84
//!    set_trace, cc:87-:91 get_trace_options — ips_vba_data.h :65/:67 is the
//!    ONLY ground header in the whole fleet that declares them; no landed port
//!    module carries trace faces).
//!  * THE FIRST to own a module-level LiteralSearch lifecycle (cc:53-:63 end()
//!    instantiates a LiteralSearch over "ATTRIBUT", 8 bytes no_case — only row
//!    22 file_meta has an end(), and it owns no searcher).
//!  * the DETECTION record (cc:132 OPT_TYPE_DETECTION) over the 19p seam with
//!    the THREE divergent seats: opt_type DETECTION, features API_RESERVED
//!    (cc:125, the 20d detection_filter posture, NOT PLUGIN_SO_RELOAD), and
//!    protos PROTO_BIT__TCP (cc:133, the 19z js_data non-zero-mask posture).
//!  * NOT first (claim-audit, row 22 law): CAT_SET_FAST_PATTERN (19z js_data),
//!    PROTO_BIT__TCP (19z js_data), API_RESERVED (20d detection_filter).
//!
//! Test-carrying convention: the landed module carries ZERO in-module tests;
//! this twin carries the row's #[test] faces.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::framework::cursor::Cursor;
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{CursorActionType, EvalStatus, IpsApiRecord};
use snort3::framework::module::ModuleVirt;
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::ips_options::ips_vba_data::{
    API_RESERVED, IPS_VBA_DATA_API_TABLE, VBA_DATA_API, VBA_DATA_S_HELP, VBA_DATA_S_NAME,
    VBA_SEARCH_PATTERN, VbaDataBuffer, VbaDataEvalReadFace, VbaDataModule, VbaDataOption,
    mod_ctor, mod_dtor, vba_data_ctor, vba_data_dtor,
};

// ---- the ground-text read face (the 21c/22 posture — runtime-read, never
//      include_str! of the ground) ----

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

// ---- r01: the ground body provenance (the row-24 identity pin) ----

#[test]
fn r01_ground_body_provenance() {
    // The ground body is ips_vba_data.cc — 190 L, md5
    // e92bae27741e8fac28b719d376f57b89. Pin the identity faces the ground
    // text carries (the .h option class, the .h module class + dtor + trace
    // faces, the .cc eval, the record, the export).
    let vd_h = ground("ips_options/ips_vba_data.h");
    let vd = ground("ips_options/ips_vba_data.cc");
    assert!(vd_h.contains("class VbaDataOption : public snort::IpsOption")); // h :39
    assert!(vd_h.contains("class VbaDataModule : public snort::Module")); // h :52
    assert!(vd_h.contains("~VbaDataModule() override;")); // h :56 — THE FIRST module dtor
    assert!(vd_h.contains("void set_trace(const snort::Trace* trace) const override;")); // h :65
    assert!(vd_h.contains("const snort::TraceOption* get_trace_options() const override;")); // h :67
    assert!(vd.contains("static const IpsApi vba_data_api")); // cc:118
    assert!(vd.contains("const BaseApi* ips_vba_data[]")); // cc:143
    assert!(vd.contains("VbaDataOption::eval(Cursor& c, Packet* p)")); // cc:38
    assert!(vd.contains("#ifdef UNIT_TEST")); // cc:152 dialect gate
    assert!(vd.contains("#ifdef HAVE_CONFIG_H")); // cc:20 dialect gate
}

// ---- r02: the name/help identity (the 19p/20b posture) ----

#[test]
fn r02_name_help_identity() {
    // h :28 `#define s_name "vba_data"` + h :29-:30 the MULTI-LINE
    // `#define s_help \` + `"rule option to set the detection cursor to the
    // MS Office Visual Basic for Applications macros buffer"` (the 19q-23
    // multi-line #define posture — the macro NAME line and the string line
    // are asserted SEPARATELY, never as one).
    let vd_h = ground("ips_options/ips_vba_data.h");
    assert!(vd_h.contains("#define s_name \"vba_data\""));
    assert!(vd_h.contains("#define s_help")); // h :29 the macro-name line
    assert!(vd_h.contains(
        "\"rule option to set the detection cursor to the MS Office Visual Basic for Applications macros buffer\""
    )); // h :30 the string line

    assert_eq!(VBA_DATA_S_NAME, "vba_data");
    assert_eq!(
        VBA_DATA_S_HELP,
        "rule option to set the detection cursor to the MS Office Visual Basic for Applications macros buffer"
    );
}

// ---- r03: the record presence faces (the 19p seam posture) ----

#[test]
fn r03_landed_vba_data_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:139 `vba_data_dtor,`); everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:134-:140).
    assert!(VBA_DATA_API.mod_ctor && VBA_DATA_API.mod_dtor); // cc:129-:130
    assert!(VBA_DATA_API.ctor); // cc:138 vba_data_ctor (real option-object ctor)
    assert!(VBA_DATA_API.dtor); // cc:139 vba_data_dtor
    assert!(!(VBA_DATA_API.pinit || VBA_DATA_API.pterm || VBA_DATA_API.tinit || VBA_DATA_API.tterm)); // cc:134-:137
    assert!(!VBA_DATA_API.verify); // cc:140
}

// ---- r04: the PARAMETER-LESS module face (the 20a/19z posture) ----

#[test]
fn r04_landed_vba_data_module_no_params() {
    // h :55 `VbaDataModule() : Module(s_name, s_help) { }` — the
    // PARAMETER-LESS module (the 20a enable / 19z js_data shape). The landed
    // parameter-less Module::new funnels through init(), which installs the
    // null_params sentinel, so get_parameters is Some(NULL_PARAMS) — the
    // one-identity null sentinel, NOT a None and NOT a real table.
    let m = VbaDataModule::new();
    let base = m.base();
    let landed = base.get_parameters().expect("null_params sentinel present");
    assert_eq!(landed.len(), 1); // the single null sentinel row
    assert_eq!(landed[0].name, None); // null_params name=nullptr
    assert_eq!(landed[0].ptype, snort3::framework::parameter::Type::PtMax); // PT_MAX sentinel
    assert!(std::ptr::eq(
        landed.as_ptr(),
        snort3::framework::module::NULL_PARAMS.as_ptr()
    ));
}

// ---- r05: the landed module ctor face ----

#[test]
fn r05_landed_vba_data_module_ctor() {
    // h :52-:55 `class VbaDataModule : public snort::Module` over the
    // parameter-less `Module(s_name, s_help)` (h :55).
    let m = VbaDataModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(VBA_DATA_S_NAME)); // h :55 s_name
    assert_eq!(base.get_help(), Some(VBA_DATA_S_HELP)); // h :55 s_help
    assert!(!base.is_list()); // h :55 is_list defaults false
}

// ---- r06: the landed module usage + profile overrides ----

#[test]
fn r06_landed_vba_data_module_usage_and_profile() {
    // h :62-:63 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home). The record
    // seat (cc:132 OPT_TYPE_DETECTION) and the usage AGREE here (both DETECT).
    let m = VbaDataModule::new();
    assert_eq!(m.get_usage(), 3);

    // h :60 `ProfileStats* get_profile() const override` (cc:80-:81 body
    // returns &vbaDataPerfStats, NON-NULL); the landed bool seat rides TRUE.
    assert!(m.get_profile());
}

// ---- r07: the landed option faces — get_cursor_type CAT_SET_FAST_PATTERN ----

#[test]
fn r07_landed_vba_data_option_cursor_type() {
    // h :39-:51 `class VbaDataOption : public snort::IpsOption` — the base
    // init (h :42 `IpsOption(s_name)`, type=OTHER default) plus the
    // get_cursor_type override (cc:35-:36 CAT_SET_FAST_PATTERN) and the
    // get_pdu_section override (h :48-:49 PS_BODY). NOTE: CAT_SET_FAST_PATTERN
    // is NOT a first (19z js_data carried it).
    let o = VbaDataOption::new();

    // h :42 the base identity: name=s_name, type=OTHER
    assert_eq!(o.base().get_name(), VBA_DATA_S_NAME);

    // cc:35-:36 `return CAT_SET_FAST_PATTERN;` — the 19z js_data posture.
    assert!(matches!(
        o.get_cursor_type(),
        CursorActionType::CatSetFastPattern
    ));

    // h :48-:49 `section_flags get_pdu_section(bool) const override { return
    // section_to_flag(snort::PS_BODY); }` — the body IGNORES its bool arg.
    assert_eq!(
        o.get_pdu_section(false),
        snort3::framework::pdu_section::section_to_flag(snort3::framework::pdu_section::PduSection::PsBody)
    );
    assert_eq!(
        o.get_pdu_section(true),
        o.get_pdu_section(false) // the bool arg is IGNORED (h :48 `get_pdu_section(bool)`)
    );
}

// ---- r08: the eval face (cc:38-:51) — the VBA macro buffer gate ----

#[test]
fn r08_landed_vba_data_eval() {
    // cc:38-:51 `EvalStatus eval(Cursor& c, Packet* p)` — the VBA macro eval.
    // The gate ladder (cc:42 flow+gadget, cc:46 get_fp_buf) mirrors the 19z
    // js_data shape. The Packet/Flow/Gadget owners are NOT landed (row 20
    // law), so the runtime legs ride VbaDataEvalReadFace.
    let o = VbaDataOption::new();

    // the cc:42 gate: no flow -> NO_MATCH
    let mut c = Cursor::default();
    let p_no_flow = VbaDataEvalReadFace {
        has_flow: false,
        has_gadget: false,
        has_vba_buf: false,
        vba_buf: VbaDataBuffer::default(),
    };
    assert!(matches!(o.eval(&mut c, &p_no_flow), EvalStatus::NoMatch));

    // the cc:46 gate: get_fp_buf fails -> NO_MATCH
    let mut c2 = Cursor::default();
    let p_no_buf = VbaDataEvalReadFace {
        has_flow: true,
        has_gadget: true,
        has_vba_buf: false,
        vba_buf: VbaDataBuffer::default(),
    };
    assert!(matches!(o.eval(&mut c2, &p_no_buf), EvalStatus::NoMatch));

    // the cc:49-:50 happy path: c.set(s_name, buf.data, buf.len) + MATCH
    let mut c3 = Cursor::default();
    let payload: &[u8] = b"Attrib Name1=\"x\"";
    let p_buf = VbaDataEvalReadFace {
        has_flow: true,
        has_gadget: true,
        has_vba_buf: true,
        vba_buf: VbaDataBuffer {
            data: payload.to_vec(),
        },
    };
    assert!(matches!(o.eval(&mut c3, &p_buf), EvalStatus::Match));
    assert_eq!(c3.name(), VBA_DATA_S_NAME);
    assert_eq!(c3.size(), payload.len());
    assert_eq!(c3.buffer(), payload);
}

// ---- r09: the ctor/dtor presence faces (cc:98-:116) ----

#[test]
fn r09_ctor_dtor_faces() {
    // cc:98-:105 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(VBA_DATA_S_NAME));
    mod_dtor(m);

    // cc:108-:111 `vba_data_ctor` -> `return new VbaDataOption;` — the real
    // option-object ctor (the 19z js_data / 20b pkt_data posture). The ground
    // IGNORES both args (unnamed Module*, IpsInfo&).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = vba_data_ctor(&VbaDataModule::new(), &mut info);
    assert!(opt.is_some()); // cc:110 `return new VbaDataOption;`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), VBA_DATA_S_NAME); // the h :42 base identity

    // cc:113-:116 `vba_data_dtor` -> `delete p;` — the drop presence face.
    vba_data_dtor(o);
}

// ---- r10: the record identity — the THREE divergent seats vs the fleet ----

#[test]
fn r10_export_table_and_record_identity() {
    // cc:143-:147 the BARE `const BaseApi* ips_vba_data[]` export (NO #ifdef
    // BUILDING_SO arm, unlike js_data/pkt_data) — the 19p IpsApiTable
    // deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_VBA_DATA_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_VBA_DATA_API_TABLE[0], &VBA_DATA_API));

    let vd = ground("ips_options/ips_vba_data.cc");
    let rec: &IpsApiRecord = &VBA_DATA_API;
    assert_eq!(rec.name, "vba_data");

    // (a) opt_type: DETECTION (cc:132) — the record seat.
    assert_eq!(VBA_DATA_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert!(vd.contains("OPT_TYPE_DETECTION,"));

    // (b) features: API_RESERVED (cc:125) — the 20d detection_filter posture,
    //     NOT the PLUGIN_SO_RELOAD the META bodies ride.
    assert_eq!(VBA_DATA_API.features, API_RESERVED);
    assert_eq!(API_RESERVED, 0);
    assert!(vd.contains("API_RESERVED,"));

    // (c) protos: PROTO_BIT__TCP (cc:133) — the 19z js_data non-zero-mask.
    assert_eq!(VBA_DATA_API.protos, snort3::detection::rtn_checks::PROTO_BIT__TCP);
    assert_eq!(VBA_DATA_API.protos, 0x2);
    assert!(vd.contains("PROTO_BIT__TCP,"));

    // divergence vs the 19z js_data DETECTION sibling: js_data rides
    // PLUGIN_SO_RELOAD features; vba_data rides API_RESERVED. The protos
    // MATCH (both PROTO_BIT__TCP).
    use snort3::ips_options::ips_js_data::JS_DATA_API;
    assert_eq!(VBA_DATA_API.protos, JS_DATA_API.protos); // both PROTO_BIT__TCP
    assert_ne!(VBA_DATA_API.features, JS_DATA_API.features); // API_RESERVED vs PLUGIN_SO_RELOAD
}

// ---- r11: the eval runtime provenance (ground inspector.h / cursor.h) ----

#[test]
fn r11_eval_runtime_provenance() {
    // The cc:45-:46 `InspectionBuffer buf; get_fp_buf(buf.IBT_VBA, ...)` eval
    // legs read faces the repo has NOT landed (the Packet/Flow/Gadget owners
    // never land before row 20). Pin the ground inspector.h faces here so the
    // row-scoped read face stays tied to its ground provenance.
    let insp_h = ground("framework/inspector.h");
    assert!(insp_h.contains("struct InspectionBuffer")); // inspector.h :54
    assert!(insp_h.contains("IBT_VBA")); // inspector.h :59
    assert!(insp_h.contains("get_fp_buf")); // inspector.h :152

    // the cc:49 `c.set(s_name, buf.data, buf.len)` rides the 3-arg set
    // overload (cursor.h :86, ext defaults FALSE).
    let cursor_h = ground("framework/cursor.h");
    assert!(cursor_h.contains(
        "void set(const char* s, const uint8_t* b, unsigned n, bool ext = false)"
    ));
}

// ---- r12: THE HEADLINE PIN — the module destructor (cc:65-:78) ----

#[test]
fn r12_first_module_destructor() {
    // THE FIRST MODULE DESTRUCTOR of the fleet: cc:65-:78
    // `VbaDataModule::~VbaDataModule() { ... delete searcher; ...
    // LiteralSearch::cleanup(search_handle); }`. No landed module owns ANY
    // Drop/dtor face (repo-wide grep of src/ips_options/*.rs for `impl Drop`
    // / `fn drop` is EMPTY pre-row-24 — the claim-audit law). The port rides
    // the C++ drop semantics: the module-owned searcher slot is released on
    // drop (the searcher field is the Rust analogue of the cc:33 global).
    let vd_h = ground("ips_options/ips_vba_data.h");
    assert!(vd_h.contains("~VbaDataModule() override;")); // h :56 declaration

    let vd = ground("ips_options/ips_vba_data.cc");
    assert!(vd.contains("VbaDataModule::~VbaDataModule()")); // cc:65 definition
    assert!(vd.contains("delete searcher;")); // cc:69
    assert!(vd.contains("LiteralSearch::cleanup(search_handle);")); // cc:75

    // the landed module DOES own a searcher slot (the dtor's subject), and a
    // fresh module starts None (the cc:33 `searcher = nullptr` posture).
    let m = VbaDataModule::new();
    assert!(m.searcher().is_none());
    drop(m); // the C++ destructor analogue — the searcher slot releases
}

// ---- r13: the trace-option faces (cc:83-:91) — FIRST AND ONLY ----

#[test]
fn r13_first_and_only_trace_option_faces() {
    // THE FIRST AND ONLY body to carry the trace-option faces: h :65 set_trace
    // + h :67 get_trace_options. ips_vba_data.h is the ONLY ground header in
    // the whole fleet that declares them (repo-wide grep of
    // /opt/data/snort3-src/src/ips_options/*.h for set_trace/get_trace_options
    // hits ONLY ips_vba_data.h — the claim-audit law).
    let vd_h = ground("ips_options/ips_vba_data.h");
    assert!(vd_h.contains("void set_trace(const snort::Trace* trace) const override;"));
    assert!(vd_h.contains("const snort::TraceOption* get_trace_options() const override;"));

    // the landed faces: set_trace rides the ModuleVirt trait default (a no-op
    // — the cc:30 vba_data_trace global has NO landed owner), get_trace_options
    // rides the bool seat TRUE (the ground returns a NON-NULL static
    // TraceOption*, cc:89).
    let m = VbaDataModule::new();
    m.set_trace(true); // the ground cc:83-:84 override (no-op ride)
    assert!(m.get_trace_options()); // TRUE==non-null (module.rs :161 seat law)
}

// ---- r14: the module-owned LiteralSearch end() (cc:53-:63) ----

#[test]
fn r14_module_owned_literal_search_end() {
    // THE FIRST to own a module-level LiteralSearch lifecycle: cc:53-:63 end()
    // instantiates a LiteralSearch over "ATTRIBUT" (8 bytes, no_case=true).
    // Only row 22 file_meta has an end(), and it owns no searcher.
    let vd = ground("ips_options/ips_vba_data.cc");
    assert!(vd.contains("bool VbaDataModule::end(const char*, int, SnortConfig*)"));
    assert!(vd.contains("\"ATTRIBUT\", 8, true")); // cc:59-:60 the pattern + no_case

    // the landed end() sets up the module-owned searcher slot (the port drops
    // the hyperscan Handle, boyer_moore_search.rs :12, and rides the helpers
    // instantiate face). The inherent `(&mut self)` end() face is the
    // LiteralSearch lifecycle; the ModuleVirt `(&self, &str, i32)` trait
    // default is a SEPARATE face (the UFCS call law — the inherent face hides
    // the trait default under a plain call).
    let mut m = VbaDataModule::new();
    assert!(m.searcher().is_none()); // None until end() runs
    assert!(VbaDataModule::end(&mut m)); // the inherent end() face (cc:62 `return true;`)
    assert!(m.searcher().is_some()); // end() instantiated the searcher
    assert!(ModuleVirt::end(&m, "", 0)); // the trait default face (module.rs :146)

    // the pattern identity (the cc:60 "ATTRIBUT" literal, 8 bytes).
    assert!(VBA_SEARCH_PATTERN == b"ATTRIBUT");
    assert_eq!(VBA_SEARCH_PATTERN.len(), 8);
}

// ---- r15: the record-vs-ground slot identity (cc:118-:133) ----

#[test]
fn r15_landed_record_matches_ground() {
    // cc:118-:133 the record head — pinned field-for-field against the ground
    // text + the landed record.
    let vd = ground("ips_options/ips_vba_data.cc");
    assert!(vd.contains("PT_IPS_OPTION,")); // cc:121
    assert!(vd.contains("sizeof(IpsApi),")); // cc:122 (probe pin, NOT Rust size_of)
    assert!(vd.contains("IPSAPI_VERSION,")); // cc:123
    assert!(vd.contains("API_OPTIONS,")); // cc:126
    assert!(vd.contains("s_name,")); // cc:127
    assert!(vd.contains("s_help,")); // cc:128
    assert!(vd.contains("mod_ctor,")); // cc:129
    assert!(vd.contains("mod_dtor")); // cc:130

    // the landed record slots (the 19p seam constants).
    assert_eq!(VBA_DATA_API.ptype, snort3::framework::ips_option::PT_IPS_OPTION);
    assert_eq!(VBA_DATA_API.size, snort3::framework::ips_option::IPSAPI_SIZEOF_IPS_API);
    assert_eq!(VBA_DATA_API.size, 136); // the sizeof(IpsApi) probe pin
    assert_eq!(VBA_DATA_API.version, 0); // cc:124
    assert_eq!(VBA_DATA_API.max_per_rule, 0); // cc:133 first `0,`

    // the export-table name identity (cc:143 `const BaseApi* ips_vba_data[]`)
    assert!(vd.contains("const BaseApi* ips_vba_data[]"));
    assert_eq!(VBA_DATA_API.name, "vba_data");
}