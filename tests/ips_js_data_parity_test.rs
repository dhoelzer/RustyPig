//! Row 19z parity twin — the TENTH body of the ips_options fleet campaign.
//! Rows 19q-19y landed the first nine bodies; this row lands ground
//! ips_options/ips_js_data.cc (128 L, md5 7521e74581b5cf0edbde3872ee76c64e)
//! ported to src/ips_options/ips_js_data.rs — the JS_DATA_API record, the
//! JsDataModule ctor (the FIRST PARAMETER-LESS module, cc:41), the
//! JsDataOption ctor + the three option virtuals (get_cursor_type cc:55-:56,
//! get_pdu_section cc:58-:59, eval cc:61-:76), the js_data_ctor /
//! js_data_dtor faces and the export table.
//!
//! THE CAMPAIGN'S HEADLINE DIFFERENCES of 19z: (a) the FIRST DETECTION body
//! (cc:109 `OPT_TYPE_DETECTION` = 1, not the META=*** arm every
//! predecessor rode); (b) the FIRST ctor that returns a REAL option object
//! (cc:89-:90 `return new JSDataOption;` — 19q-19y all returned nullptr);
//! (c) the FIRST non-null dtor (cc:92-:93 `delete opt;`); (d) the FIRST
//! non-zero proto mask (cc:110 `PROTO_BIT__TCP`); (e) the FIRST
//! parameter-less module (cc:41 `Module(s_name, s_help)` — no params table);
//! (f) the FIRST packet-runtime eval — the Packet/Flow/Gadget owners are NOT
//! landed (the Packet OWNER never lands before row 20 — tracer.rs :133
//! cite-never-carry law), so the eval rides the row-scoped JsDataEvalReadFace
//! and all three eval paths (no-flow, gadget-no-buffer, buffer-hit) are
//! pinned here, the hit path observing the cc:71 `c.set(s_name, buf.data,
//! buf.len)` cursor write.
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
use snort3::ips_options::ips_js_data::{
    IPS_JS_DATA_API_TABLE, JS_DATA_API, JS_DATA_S_HELP, JS_DATA_S_NAME, JsDataBuffer,
    JsDataEvalReadFace, JsDataModule, JsDataOption, PLUGIN_SO_RELOAD, js_data_ctor, js_data_dtor,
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
    let jd = ground("ips_options/ips_js_data.cc");

    // the name + help identity (cc:33-:34)
    assert!(jd.contains("static constexpr const char* s_name = \"js_data\";"));
    assert!(jd.contains("rule option to set detection cursor to normalized JavaScript data"));

    // the thread-local profile stats (cc:36) + the profiler include (cc:26)
    assert!(jd.contains("static THREAD_LOCAL ProfileStats js_data_profile_stats;"));
    assert!(jd.contains("#include \"profiler/profiler.h\""));

    // the module class: PARAMETER-LESS ctor + DETECT usage + get_profile
    // override (cc:38-:48)
    assert!(jd.contains("class JSDataModule : public Module"));
    assert!(jd.contains("JSDataModule() : Module(s_name, s_help) { }"));
    assert!(jd.contains("Usage get_usage() const override"));
    assert!(jd.contains("return DETECT;"));
    assert!(jd.contains("ProfileStats* get_profile() const override"));
    assert!(jd.contains("return &js_data_profile_stats;"));

    // the option class + the three virtuals (cc:50-:77)
    assert!(jd.contains("class JSDataOption : public IpsOption"));
    assert!(jd.contains("JSDataOption() : IpsOption(s_name) { }"));
    assert!(jd.contains("CursorActionType get_cursor_type() const override"));
    assert!(jd.contains("return CAT_SET_FAST_PATTERN;"));
    assert!(jd.contains("section_flags get_pdu_section(bool) const override"));
    assert!(jd.contains("return section_to_flag(PS_BODY);"));
    assert!(jd.contains("EvalStatus eval(Cursor& c, Packet* p) override"));

    // the eval runtime faces (cc:63-:75)
    assert!(jd.contains("RuleProfile profile(js_data_profile_stats);"));
    assert!(jd.contains("if (!p->flow or !p->flow->gadget)"));
    assert!(jd.contains("if (p->flow->gadget->get_fp_buf(buf.IBT_JS_DATA, p, buf))"));
    assert!(jd.contains("c.set(s_name, buf.data, buf.len);"));
    assert!(jd.contains("return MATCH;"));

    // THE FIRST REAL option-object ctor + FIRST non-null dtor (cc:89-:93)
    assert!(jd.contains("static IpsOption* js_data_ctor(Module*, IpsInfo&)"));
    assert!(jd.contains("return new JSDataOption;"));
    assert!(jd.contains("static void js_data_dtor(IpsOption* opt)"));
    assert!(jd.contains("delete opt;"));

    // the record + the export table (cc:95-:128)
    assert!(jd.contains("static const IpsApi js_data_api ="));
    assert!(jd.contains("OPT_TYPE_DETECTION,"));
    assert!(jd.contains("0, PROTO_BIT__TCP,"));
    assert!(jd.contains("js_data_ctor,"));
    assert!(jd.contains("js_data_dtor,"));
    assert!(jd.contains("const BaseApi* ips_js_data[]"));
    assert!(jd.contains("&js_data_api.base,"));
}

// ---- the landed record: JS_DATA_API field-for-field vs the ground ----

#[test]
fn r02_landed_js_data_api_record() {
    // The landed JS_DATA_API static (ips_js_data.rs) IS the ground
    // js_data_api (cc:95-:118) — pinned here against the real face.
    assert_eq!(JS_DATA_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(JS_DATA_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(JS_DATA_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(JS_DATA_API.version, 0); // base_api.h:79
    assert_eq!(JS_DATA_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(JS_DATA_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(JS_DATA_API.name, JS_DATA_S_NAME); // s_name (base_api.h:82)
    assert_eq!(JS_DATA_API.help, JS_DATA_S_HELP); // s_help (base_api.h:83)
    assert_eq!(JS_DATA_API.opt_type, 1); // cc:109 OPT_TYPE_DETECTION = 1 (FIRST DETECTION record)
    assert_eq!(JS_DATA_API.max_per_rule, 0); // cc:110 `0,` — no per-rule limit
    assert_eq!(JS_DATA_API.protos, 2); // cc:110 PROTO_BIT__TCP = 0x2 (FIRST non-zero mask)
}

// ---- the landed record: the presence-bool pattern (dtor TRUE here) ----

#[test]
fn r03_landed_js_data_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true is the FIRST non-null dtor
    // of the fleet (cc:116 `js_data_dtor,`); everything else nullptr at the
    // pinned posture (the 19p seam presence pattern, cc:106-:117).
    assert!(JS_DATA_API.mod_ctor && JS_DATA_API.mod_dtor); // cc:106-:107
    assert!(JS_DATA_API.ctor); // cc:115 js_data_ctor (FIRST REAL option-object ctor)
    assert!(JS_DATA_API.dtor); // cc:116 js_data_dtor — FIRST non-null dtor
    assert!(!(JS_DATA_API.pinit || JS_DATA_API.pterm || JS_DATA_API.tinit || JS_DATA_API.tterm)); // cc:111-:114
    assert!(!JS_DATA_API.verify); // cc:117
}

// ---- the PARAMETER-LESS module face (the 19z structural divergence) ----

#[test]
fn r04_landed_js_data_module_no_params() {
    // cc:41 `JSDataModule() : Module(s_name, s_help) { }` — the FIRST
    // PARAMETER-LESS module of the fleet (19q-19y all ride new_params with
    // a params table). The landed parameter-less Module::new (module.rs
    // :309) funnels through init(), which installs the null_params sentinel
    // (module.cc :59 `params = null_params;` — module.rs :304
    // `Some(&NULL_PARAMS)`), so get_parameters is Some(NULL_PARAMS) — the
    // one-identity null sentinel, NOT a None and NOT a real table.
    let m = JsDataModule::new();
    let base = m.base();
    let landed = base.get_parameters().expect("null_params sentinel present");
    assert_eq!(landed.len(), 1); // the single null sentinel row
    assert_eq!(landed[0].name, None); // null_params name=nullptr
    assert_eq!(landed[0].ptype, snort3::framework::parameter::Type::PtMax); // PT_MAX sentinel
    assert!(std::ptr::eq(landed.as_ptr(), snort3::framework::module::NULL_PARAMS.as_ptr()));
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_js_data_module_ctor() {
    // cc:38-:48 `class JSDataModule : public Module` over the
    // parameter-less `Module(s_name, s_help)` (cc:41).
    let m = JsDataModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(JS_DATA_S_NAME)); // cc:41 s_name
    assert_eq!(base.get_help(), Some(JS_DATA_S_HELP)); // cc:41 s_help
    assert!(!base.is_list()); // cc:41 is_list defaults false
}

// ---- the landed module usage + profile overrides ----

#[test]
fn r06_landed_js_data_module_usage_and_profile() {
    // cc:43-:44 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = JsDataModule::new();
    assert_eq!(m.get_usage(), 3);

    // cc:46-:47 `ProfileStats* get_profile() const override { return
    // &js_data_profile_stats; }` — the ground returns a NON-NULL pointer;
    // the landed bool seat (module.rs :218 TRUE==non-null) rides TRUE.
    assert!(m.get_profile());
}

// ---- the landed option faces: the three cc:55-:59 virtuals ----

#[test]
fn r07_landed_js_data_option_faces() {
    // cc:50-:59 `class JSDataOption : public IpsOption` — the base init
    // (cc:53 `IpsOption(s_name)`, type=RULE_OPTION_TYPE_OTHER default) plus
    // the two non-eval overrides.
    let o = JsDataOption::new();

    // cc:53 the base identity: name=s_name, type=OTHER
    assert_eq!(o.base().get_name(), JS_DATA_S_NAME);

    // cc:55-:56 `return CAT_SET_FAST_PATTERN;`
    assert!(matches!(o.get_cursor_type(), CursorActionType::CatSetFastPattern));

    // cc:58-:59 `return section_to_flag(PS_BODY);` — the ground body IGNORES
    // its bool arg, so both arg faces ride the SAME PS_BODY=3 flag.
    assert_eq!(o.get_pdu_section(false), section_to_flag(PduSection::PsBody));
    assert_eq!(o.get_pdu_section(true), section_to_flag(PduSection::PsBody));
    assert_eq!(section_to_flag(PduSection::PsBody), 8); // 1 << PS_BODY(3)
}

// ---- THE HEADLINE PIN: the eval face (cc:61-:76) — all three paths ----

#[test]
fn r08_landed_js_data_eval_paths() {
    // cc:61-:76 `EvalStatus eval(Cursor& c, Packet* p) override` — the
    // campaign's FIRST packet-runtime eval. The Packet/Flow/Gadget owners
    // are NOT landed (the Packet OWNER never lands before row 20 —
    // tracer.rs :133), so the runtime legs ride the row-scoped
    // JsDataEvalReadFace; all three eval paths are pinned here.
    let o = JsDataOption::new();
    let mut c = Cursor::default();

    // PATH (a): cc:66-:67 `if (!p->flow or !p->flow->gadget) return
    // NO_MATCH;` — the no-flow face (the default read face).
    let p_a = JsDataEvalReadFace::default();
    assert!(matches!(o.eval(&mut c, &p_a), EvalStatus::NoMatch));
    assert!(c.name().is_empty()); // the cursor was NOT touched

    // the flow-present-but-no-gadget sub-face of the same gate
    let p_b = JsDataEvalReadFace { has_flow: true, has_gadget: false, ..Default::default() };
    assert!(matches!(o.eval(&mut c, &p_b), EvalStatus::NoMatch));
    assert!(c.name().is_empty()); // still untouched

    // PATH (b): flow + gadget present but get_fp_buf returned false (cc:69
    // miss -> cc:75 `return NO_MATCH;`) — the cursor is NOT touched.
    let p_c = JsDataEvalReadFace { has_flow: true, has_gadget: true, has_js_buf: false, ..Default::default() };
    assert!(matches!(o.eval(&mut c, &p_c), EvalStatus::NoMatch));
    assert!(c.name().is_empty()); // still untouched

    // PATH (c): the BUFFER-HIT path — cc:69 get_fp_buf(IBT_JS_DATA) true ->
    // cc:71 `c.set(s_name, buf.data, buf.len);` -> cc:72 `return MATCH;`.
    // OBSERVED through the landed Cursor write face. The payload is 22
    // bytes ("alert(document.cookie)"); the InspectionBuffer len rides 22.
    let payload: &[u8] = b"alert(document.cookie)";
    let p_d = JsDataEvalReadFace {
        has_flow: true,
        has_gadget: true,
        has_js_buf: true,
        js_buf: JsDataBuffer { data: payload.to_vec(), len: payload.len() },
    };
    assert!(matches!(o.eval(&mut c, &p_d), EvalStatus::Match));
    assert_eq!(c.name(), JS_DATA_S_NAME); // cc:71 s_name
    assert_eq!(c.size(), 22); // cc:71 buf.len (data.len() == len)
    assert_eq!(c.buffer(), payload); // cc:71 buf.data
}

// ---- the ctor/dtor presence faces (cc:83-:93) ----

#[test]
fn r09_ctor_dtor_faces() {
    // cc:83-:87 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(JS_DATA_S_NAME));
    mod_dtor(m);

    // cc:89-:90 `js_data_ctor` -> `return new JSDataOption;` — THE FIRST
    // ctor of the fleet to return a REAL option object (19q-19y all
    // returned nullptr). The ground IGNORES both args (unnamed Module*,
    // IpsInfo&).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = js_data_ctor(&JsDataModule::new(), &mut info);
    assert!(opt.is_some()); // cc:90 `return new JSDataOption;`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), JS_DATA_S_NAME); // the cc:53 base identity

    // cc:92-:93 `js_data_dtor` -> `delete opt;` — the drop presence face
    // (the FIRST non-null dtor of the fleet).
    js_data_dtor(o);
}

// ---- the record identity: the FOUR divergences vs ALL NINE predecessors ----

#[test]
fn r10_export_table_and_record_identity() {
    // cc:120-:128 the `const BaseApi* ips_js_data[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_JS_DATA_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_JS_DATA_API_TABLE[0], &JS_DATA_API));

    // The landed JS_DATA_API is the 19p seam IpsApiRecord (REUSE, not a new
    // type). It DIVERGES from the 19q-19y records in FOUR seats (opt_type,
    // max_per_rule, protos, dtor) and shares the seam slots (ptype, size,
    // api_version, features, ctor).
    use snort3::ips_options::ips_classtype::CLASSTYPE_API;
    use snort3::ips_options::ips_gid::GID_API;
    use snort3::ips_options::ips_msg::MSG_API;
    use snort3::ips_options::ips_priority::PRIORITY_API;
    use snort3::ips_options::ips_rem::REM_API;
    use snort3::ips_options::ips_rev::REV_API;
    use snort3::ips_options::ips_sid::SID_API;
    use snort3::ips_options::ips_soid::SOID_API;
    use snort3::ips_options::ips_target::TARGET_API;

    let rec: &IpsApiRecord = &JS_DATA_API;
    assert_eq!(rec.name, "js_data");
    assert_eq!(rec.opt_type, 1); // FIRST DETECTION record

    let preds: [&IpsApiRecord; 9] = [
        &GID_API, &REV_API, &SID_API, &TARGET_API, &MSG_API, &PRIORITY_API, &SOID_API, &CLASSTYPE_API, &REM_API,
    ];
    for p in preds.iter() {
        // (a) opt_type: 19z is the ONLY DETECTION record (all nine META=***
        assert_ne!(JS_DATA_API.opt_type, p.opt_type);
        // (b) protos: 19z is the ONLY non-zero proto mask (all nine NONE=0)
        assert_ne!(JS_DATA_API.protos, p.protos);
        // (c) dtor: 19z is the ONLY non-null dtor (all nine false)
        assert!(!p.dtor);
        // the shared fleet slots (ptype/size/api_version/features/ctor) match
        assert_eq!(JS_DATA_API.ptype, p.ptype);
        assert_eq!(JS_DATA_API.size, p.size);
        assert_eq!(JS_DATA_API.api_version, p.api_version);
        assert_eq!(JS_DATA_API.features, p.features);
        assert_eq!(JS_DATA_API.ctor, p.ctor);
        // (d) name/help always differ across the fleet
        assert_ne!(JS_DATA_API.name, p.name);
        assert_ne!(JS_DATA_API.help, p.help);
    }

    // max_per_rule: 19z rides 0 (cc:110 `0,`) — DIFFERS from the eight
    // gid..classtype records (all 1) but MATCHES the 19q rem record (also 0).
    assert_eq!(JS_DATA_API.max_per_rule, REM_API.max_per_rule);
    for p in preds.iter().filter(|p| p.name != "rem") {
        assert_ne!(JS_DATA_API.max_per_rule, p.max_per_rule);
    }
    assert_eq!(JS_DATA_API.max_per_rule, 0);
}

// ---- the eval runtime provenance (ground inspector.h / flow.h / packet.h) ----

#[test]
fn r11_eval_runtime_provenance() {
    // The cc:66/cc:69 eval legs read faces the repo has NOT landed: the
    // Packet OWNER never lands before row 20. Pin the ground faces here so
    // the row-scoped read face stays tied to its ground provenance.
    let insp_h = ground("framework/inspector.h");
    assert!(insp_h.contains("struct InspectionBuffer"));
    assert!(insp_h.contains("IBT_VBA, IBT_JS_DATA,")); // inspector.h :59 — the IBT_JS_DATA arm
    assert!(insp_h.contains("const uint8_t* data;")); // inspector.h :66
    assert!(insp_h.contains("unsigned len;")); // inspector.h :67
    assert!(insp_h.contains("virtual bool get_fp_buf(InspectionBuffer::Type ibt, Packet* p, InspectionBuffer& bf)")); // :152

    let flow_h = ground("flow/flow.h");
    assert!(flow_h.contains("Inspector* gadget = nullptr;")); // flow.h :530

    let pkt_h = ground("protocols/packet.h");
    assert!(pkt_h.contains("Flow* flow = nullptr;")); // packet.h :132
}

// ---- the landed IpsOption base face (the OTHER type the option rides) ----

#[test]
fn r12_landed_option_base_identity() {
    // The cc:53 `JSDataOption() : IpsOption(s_name)` base init — the landed
    // IpsOption identity (name=js_data, type=OTHER per the ips_option.h
    // :158 1-arg default). Pinned against the landed base face + the ground
    // ctor default.
    let o = JsDataOption::new();
    let base: &IpsOption = o.base();
    assert_eq!(base.get_name(), "js_data");

    let opt_h = ground("framework/ips_option.h");
    assert!(opt_h.contains("IpsOption(const char* s, option_type_t t = RULE_OPTION_TYPE_OTHER);"));
}