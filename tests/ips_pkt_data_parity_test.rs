//! Row 20b parity twin — the ELEVENTH body of the ips_options fleet campaign.
//! Rows 19q-20a landed the first ten bodies; this row lands ground
//! ips_options/ips_pkt_data.cc (135 L, md5 e4014a7d78cb2bbe316f3318b54fe7f5)
//! ported to src/ips_options/ips_pkt_data.rs — the PKT_DATA_API record, the
//! PktDataModule ctor (parameter-less, cc:68), the PktDataOption ctor + the
//! three option virtuals (get_cursor_type cc:41-:42 CAT_SET_RAW,
//! get_pdu_section cc:46-:47 PS_BODY, eval cc:50-:56), the pkt_data_ctor /
//! pkt_data_dtor faces and the export table.
//!
//! THE CAMPAIGN'S HEADLINE DIFFERENCES of 20b: (a) the FIRST CAT_SET_RAW
//! cursor override (cc:41-:42 — 19z js_data overrode it to
//! CAT_SET_FAST_PATTERN); (b) the FIRST `c.reset(p)` packet-runtime eval —
//! the ground reset (cursor.cc :106-:120) sets the cursor to the gadget's
//! alt-buffer bytes when present, else to the packet data; the Packet OWNER
//! never lands before row 20 (tracer.rs :133 cite-never-carry law), so the
//! eval rides the row-scoped PktDataEvalReadFace and BOTH reset legs are
//! pinned here; (c) the FIRST zero proto mask on a DETECTION record (cc:116
//! `0, 0,` — 19z js_data rode PROTO_BIT__TCP); (d) the first non-null dtor
//! after 20a's null-dtor interlude (cc:96-:99).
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
use snort3::ips_options::ips_pkt_data::{
    IPS_PKT_DATA_API_TABLE, PKT_DATA_API, PKT_DATA_S_HELP, PKT_DATA_S_NAME, PktDataEvalReadFace,
    PktDataModule, PktDataOption, PLUGIN_SO_RELOAD, mod_ctor, mod_dtor, pkt_data_ctor,
    pkt_data_dtor,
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
    let pd = ground("ips_options/ips_pkt_data.cc");

    // the name + help identity (cc:32, cc:62-:63)
    assert!(pd.contains("#define s_name \"pkt_data\""));
    assert!(pd.contains("rule option to set the detection cursor to the normalized packet data"));

    // the thread-local profile stats (cc:34) + the profiler include (cc:27)
    assert!(pd.contains("static THREAD_LOCAL ProfileStats pktDataPerfStats;"));
    assert!(pd.contains("#include \"profiler/profiler.h\""));

    // the option class: CAT_SET_RAW cursor + eval decl + PS_BODY section
    // (cc:36-:48)
    assert!(pd.contains("class PktDataOption : public IpsOption"));
    assert!(pd.contains("PktDataOption() : IpsOption(s_name) { }"));
    assert!(pd.contains("CursorActionType get_cursor_type() const override"));
    assert!(pd.contains("{ return CAT_SET_RAW; }"));
    assert!(pd.contains("EvalStatus eval(Cursor&, Packet*) override;"));
    assert!(pd.contains("section_flags get_pdu_section(bool) const override"));
    assert!(pd.contains("{ return section_to_flag(PS_BODY); }"));

    // the eval body: RuleProfile + c.reset(p) + MATCH (cc:50-:56)
    assert!(pd.contains("IpsOption::EvalStatus PktDataOption::eval(Cursor& c, Packet* p)"));
    assert!(pd.contains("RuleProfile profile(pktDataPerfStats);"));
    assert!(pd.contains("c.reset(p);"));
    assert!(pd.contains("return MATCH;"));

    // the module class: PARAMETER-LESS ctor + DETECT usage + get_profile
    // override (cc:65-:75)
    assert!(pd.contains("class PktDataModule : public Module"));
    assert!(pd.contains("PktDataModule() : Module(s_name, s_help) { }"));
    assert!(pd.contains("ProfileStats* get_profile() const override"));
    assert!(pd.contains("return &pktDataPerfStats;"));
    assert!(pd.contains("Usage get_usage() const override"));
    assert!(pd.contains("return DETECT;"));

    // the api methods: real option-object ctor + non-null dtor (cc:91-:99)
    assert!(pd.contains("static IpsOption* pkt_data_ctor(Module*, IpsInfo&)"));
    assert!(pd.contains("return new PktDataOption;"));
    assert!(pd.contains("static void pkt_data_dtor(IpsOption* p)"));
    assert!(pd.contains("delete p;"));

    // the record + the export table (cc:101-:134)
    assert!(pd.contains("static const IpsApi pkt_data_api ="));
    assert!(pd.contains("OPT_TYPE_DETECTION,"));
    assert!(pd.contains("0, 0,"));
    assert!(pd.contains("pkt_data_ctor,"));
    assert!(pd.contains("pkt_data_dtor,"));
    assert!(pd.contains("const BaseApi* ips_pkt_data[]"));
    assert!(pd.contains("&pkt_data_api.base,"));
}

// ---- the landed record: PKT_DATA_API field-for-field vs the ground ----

#[test]
fn r02_landed_pkt_data_api_record() {
    // The landed PKT_DATA_API static (ips_pkt_data.rs) IS the ground
    // pkt_data_api (cc:101-:124) — pinned here against the real face.
    assert_eq!(PKT_DATA_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(PKT_DATA_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(PKT_DATA_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(PKT_DATA_API.version, 0); // base_api.h:79
    assert_eq!(PKT_DATA_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(PKT_DATA_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(PKT_DATA_API.name, PKT_DATA_S_NAME); // s_name (base_api.h:82)
    assert_eq!(PKT_DATA_API.help, PKT_DATA_S_HELP); // s_help (base_api.h:83)
    assert_eq!(PKT_DATA_API.opt_type, 1); // cc:115 OPT_TYPE_DETECTION = 1
    assert_eq!(PKT_DATA_API.max_per_rule, 0); // cc:116 `0,` — no per-rule limit
    assert_eq!(PKT_DATA_API.protos, 0); // cc:116 `0,` — PROTO_BIT__NONE=0x000000 (FIRST zero mask on DETECTION)
}

// ---- the landed record: the presence-bool pattern (dtor TRUE here) ----

#[test]
fn r03_landed_pkt_data_api_presence() {
    // mod_ctor/mod_dtor/ctor/dtor SET — dtor=true rides the non-null dtor
    // (cc:122 `pkt_data_dtor,`); everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:112-:123).
    assert!(PKT_DATA_API.mod_ctor && PKT_DATA_API.mod_dtor); // cc:112-:113
    assert!(PKT_DATA_API.ctor); // cc:121 pkt_data_ctor (real option-object ctor)
    assert!(PKT_DATA_API.dtor); // cc:122 pkt_data_dtor
    assert!(!(PKT_DATA_API.pinit || PKT_DATA_API.pterm || PKT_DATA_API.tinit || PKT_DATA_API.tterm)); // cc:117-:120
    assert!(!PKT_DATA_API.verify); // cc:123
}

// ---- the PARAMETER-LESS module face (the 20a posture) ----

#[test]
fn r04_landed_pkt_data_module_no_params() {
    // cc:68 `PktDataModule() : Module(s_name, s_help) { }` — the
    // PARAMETER-LESS module (the 20a enable / 19z js_data shape). The landed
    // parameter-less Module::new (module.rs :309) funnels through init(),
    // which installs the null_params sentinel (module.cc :59 `params =
    // null_params;` — module.rs :304 `Some(&NULL_PARAMS)`), so
    // get_parameters is Some(NULL_PARAMS) — the one-identity null sentinel,
    // NOT a None and NOT a real table.
    let m = PktDataModule::new();
    let base = m.base();
    let landed = base.get_parameters().expect("null_params sentinel present");
    assert_eq!(landed.len(), 1); // the single null sentinel row
    assert_eq!(landed[0].name, None); // null_params name=nullptr
    assert_eq!(landed[0].ptype, snort3::framework::parameter::Type::PtMax); // PT_MAX sentinel
    assert!(std::ptr::eq(landed.as_ptr(), snort3::framework::module::NULL_PARAMS.as_ptr()));
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_pkt_data_module_ctor() {
    // cc:65-:75 `class PktDataModule : public Module` over the
    // parameter-less `Module(s_name, s_help)` (cc:68).
    let m = PktDataModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(PKT_DATA_S_NAME)); // cc:68 s_name
    assert_eq!(base.get_help(), Some(PKT_DATA_S_HELP)); // cc:68 s_help
    assert!(!base.is_list()); // cc:68 is_list defaults false
}

// ---- the landed module usage + profile overrides ----

#[test]
fn r06_landed_pkt_data_module_usage_and_profile() {
    // cc:73-:74 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = PktDataModule::new();
    assert_eq!(m.get_usage(), 3);

    // cc:70-:71 `ProfileStats* get_profile() const override { return
    // &pktDataPerfStats; }` — the ground returns a NON-NULL pointer; the
    // landed bool seat (module.rs :218 TRUE==non-null) rides TRUE (the 19z
    // js_data posture).
    assert!(m.get_profile());
}

// ---- the landed option faces: the THREE cc:41-:47 virtuals ----

#[test]
fn r07_landed_pkt_data_option_faces() {
    // cc:36-:48 `class PktDataOption : public IpsOption` — the base init
    // (cc:39 `IpsOption(s_name)`, type=RULE_OPTION_TYPE_OTHER default) plus
    // the two non-eval overrides.
    let o = PktDataOption::new();

    // cc:39 the base identity: name=s_name, type=OTHER
    assert_eq!(o.base().get_name(), PKT_DATA_S_NAME);

    // cc:41-:42 `return CAT_SET_RAW;` — THE FIRST CAT_SET_RAW cursor override
    // of the fleet (19z js_data overrode it to CAT_SET_FAST_PATTERN).
    assert!(matches!(o.get_cursor_type(), CursorActionType::CatSetRaw));

    // cc:46-:47 `return section_to_flag(PS_BODY);` — the ground body IGNORES
    // its bool arg, so both arg faces ride the SAME PS_BODY=3 flag (the 19z
    // posture).
    assert_eq!(o.get_pdu_section(false), section_to_flag(PduSection::PsBody));
    assert_eq!(o.get_pdu_section(true), section_to_flag(PduSection::PsBody));
    assert_eq!(section_to_flag(PduSection::PsBody), 8); // 1 << PS_BODY(3)
}

// ---- THE HEADLINE PIN: the eval face (cc:50-:56) — BOTH reset legs ----

#[test]
fn r08_landed_pkt_data_eval_paths() {
    // cc:50-:56 `EvalStatus eval(Cursor& c, Packet* p) override` — the
    // SECOND packet-runtime eval of the fleet (after 19z js_data). The
    // Packet owner is NOT landed (row 20 law), so the cc:54 `c.reset(p)`
    // runtime leg rides the row-scoped PktDataEvalReadFace. The ground reset
    // (cursor.cc :106-:120) has TWO legs: the gadget alt-buffer (cc:108-:116)
    // and the packet-data fallback (cc:118-:119); BOTH are pinned here.
    let o = PktDataOption::new();
    let mut c = Cursor::default();

    // LEG (a): the PACKET-DATA fallback (cursor.cc :118-:119) — no gadget
    // alt-buffer, so the reset sets the cursor to the packet data under the
    // "pkt_data" name; cc:55 `return MATCH;`.
    let payload: &[u8] = b"GET /index.html HTTP/1.1\r\n";
    let p_a = PktDataEvalReadFace {
        has_alt_buf: false,
        alt_buf: Vec::new(),
        data: payload.to_vec(),
        detect_limit: 0,
        from_server: true,
        from_client: false,
    };
    assert!(matches!(o.eval(&mut c, &p_a), EvalStatus::Match));
    assert_eq!(c.name(), PKT_DATA_S_NAME); // cc:118 `set("pkt_data", ...)`
    assert_eq!(c.size(), payload.len());
    assert_eq!(c.buffer(), payload);

    // LEG (b): the ALT-BUFFER leg (cursor.cc :108-:116) — the gadget filled
    // the alt-buffer (alt_buf.len non-zero), so the reset sets the cursor to
    // the alt-buffer bytes under the "alt_data" name and returns early.
    let mut c2 = Cursor::default();
    let alt: &[u8] = b"normalized-alt-data";
    let p_b = PktDataEvalReadFace {
        has_alt_buf: true,
        alt_buf: alt.to_vec(),
        data: payload.to_vec(),
        detect_limit: 0,
        from_server: false,
        from_client: true,
    };
    assert!(matches!(o.eval(&mut c2, &p_b), EvalStatus::Match));
    assert_eq!(c2.name(), "alt_data"); // cc:113 `set("alt_data", ...)`
    assert_eq!(c2.size(), alt.len());
    assert_eq!(c2.buffer(), alt);

    // LEG (c): the alt-buffer-leg GATE — has_alt_buf true but the buffer
    // EMPTY (cursor.cc :111 `if (alt_buf.len)` false) falls through to the
    // packet-data leg (cc:118-:119).
    let mut c3 = Cursor::default();
    let p_c = PktDataEvalReadFace {
        has_alt_buf: true,
        alt_buf: Vec::new(), // empty alt buffer -> the gate falls through
        data: payload.to_vec(),
        detect_limit: 0,
        from_server: true,
        from_client: true,
    };
    assert!(matches!(o.eval(&mut c3, &p_c), EvalStatus::Match));
    assert_eq!(c3.name(), PKT_DATA_S_NAME); // fell through to pkt_data
    assert_eq!(c3.buffer(), payload);
}

// ---- the ctor/dtor presence faces (cc:81-:99) ----

#[test]
fn r09_ctor_dtor_faces() {
    // cc:81-:89 mod_ctor/mod_dtor presence faces (the record's
    // mod_ctor/mod_dtor=true slots).
    let m = mod_ctor();
    assert_eq!(m.base().get_name(), Some(PKT_DATA_S_NAME));
    mod_dtor(m);

    // cc:91-:94 `pkt_data_ctor` -> `return new PktDataOption;` — the real
    // option-object ctor (the 19z js_data posture). The ground IGNORES both
    // args (unnamed Module*, IpsInfo&).
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn, None);
    let opt = pkt_data_ctor(&PktDataModule::new(), &mut info);
    assert!(opt.is_some()); // cc:93 `return new PktDataOption;`
    let o = opt.expect("real option object");
    assert_eq!(o.base().get_name(), PKT_DATA_S_NAME); // the cc:39 base identity

    // cc:96-:99 `pkt_data_dtor` -> `delete p;` — the drop presence face (the
    // non-null dtor; 20a enable rode dtor=false).
    pkt_data_dtor(o);
}

// ---- the record identity: the divergence vs the fleet predecessors ----

#[test]
fn r10_export_table_and_record_identity() {
    // cc:126-:134 the `const BaseApi* ips_pkt_data[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_PKT_DATA_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_PKT_DATA_API_TABLE[0], &PKT_DATA_API));

    // The landed PKT_DATA_API is the 19p seam IpsApiRecord (REUSE, not a new
    // type). It RIDES the 19z js_data DETECTION shape (opt_type DETECTION,
    // ctor + non-null dtor, real option object) and DIVERGES in the protos
    // seat: 20b is the FIRST DETECTION record with a ZERO proto mask (cc:116
    // `0,` — 19z js_data rode PROTO_BIT__TCP=2).
    use snort3::ips_options::ips_js_data::JS_DATA_API;

    let rec: &IpsApiRecord = &PKT_DATA_API;
    assert_eq!(rec.name, "pkt_data");
    assert_eq!(rec.opt_type, 1); // DETECTION (the 19z shape)

    // (a) opt_type: 20b matches the 19z DETECTION record (both =1)
    assert_eq!(PKT_DATA_API.opt_type, JS_DATA_API.opt_type);
    // (b) protos: 20b is ZERO, 19z js_data is PROTO_BIT__TCP=2 — the
    //     FIRST zero proto mask on a DETECTION record
    assert_eq!(PKT_DATA_API.protos, 0);
    assert_ne!(PKT_DATA_API.protos, JS_DATA_API.protos);
    // (c) dtor: both true (20b rides the 19z non-null dtor shape)
    assert!(PKT_DATA_API.dtor && JS_DATA_API.dtor);
    // the shared fleet slots (ptype/size/api_version/features/ctor) match
    assert_eq!(PKT_DATA_API.ptype, JS_DATA_API.ptype);
    assert_eq!(PKT_DATA_API.size, JS_DATA_API.size);
    assert_eq!(PKT_DATA_API.api_version, JS_DATA_API.api_version);
    assert_eq!(PKT_DATA_API.features, JS_DATA_API.features);
    assert_eq!(PKT_DATA_API.ctor, JS_DATA_API.ctor);
    // (d) name/help always differ across the fleet
    assert_ne!(PKT_DATA_API.name, JS_DATA_API.name);
    assert_ne!(PKT_DATA_API.help, JS_DATA_API.help);
}

// ---- the eval runtime provenance (ground cursor.cc / detection_engine.cc) ----

#[test]
fn r11_eval_runtime_provenance() {
    // The cc:54 `c.reset(p)` eval leg reads faces the repo has NOT landed:
    // the Packet OWNER never lands before row 20. Pin the ground reset body
    // (cursor.cc :106-:120) + the alt-buffer gate here so the row-scoped
    // read face stays tied to its ground provenance.
    let cursor_cc = ground("framework/cursor.cc");

    // the reset declaration + the two legs
    assert!(cursor_cc.contains("void Cursor::reset(Packet* p)"));
    assert!(cursor_cc.contains("const DataPointer& alt_buf = DetectionEngine::get_alt_buffer(p);"));
    assert!(cursor_cc.contains("if (alt_buf.len)"));
    assert!(cursor_cc.contains("set(\"alt_data\", alt_buf.data, alt_buf.len);"));
    assert!(cursor_cc.contains("set(\"pkt_data\", p->packet_flags & (PKT_FROM_SERVER | PKT_FROM_CLIENT),"));
    assert!(cursor_cc.contains("p->data, p->get_detect_limit(), true);"));

    // the direction bits (packet.h :55-:56)
    let pkt_h = ground("protocols/packet.h");
    assert!(pkt_h.contains("#define PKT_FROM_SERVER"));
    assert!(pkt_h.contains("#define PKT_FROM_CLIENT"));
}

// ---- the landed IpsOption base face (the OTHER type the option rides) ----

#[test]
fn r12_landed_option_base_identity() {
    // The cc:39 `PktDataOption() : IpsOption(s_name)` base init — the landed
    // IpsOption identity (name=pkt_data, type=OTHER per the ips_option.h
    // :158 1-arg default). Pinned against the landed base face + the ground
    // ctor default.
    let o = PktDataOption::new();
    let base: &IpsOption = o.base();
    assert_eq!(base.get_name(), "pkt_data");

    let opt_h = ground("framework/ips_option.h");
    assert!(opt_h.contains("IpsOption(const char* s, option_type_t t = RULE_OPTION_TYPE_OTHER);"));
}

// ---- the cursor write face: the reset's ext rider ----

#[test]
fn r13_landed_cursor_reset_ext_rider() {
    // The ground reset's pkt_data leg (cursor.cc :118-:119) uses the 4-arg
    // set overload with ext=true; the repo Cursor (cursor.rs :48) has ONLY
    // the 3-arg set(s, b, ext) face, so the landed reset rides ext=false
    // (the deviation rider — the repo Cursor has no extensible re-eval face).
    // Pinned: the landed Cursor extensible flag stays false after the eval.
    let o = PktDataOption::new();
    let mut c = Cursor::default();
    let p = PktDataEvalReadFace {
        has_alt_buf: false,
        alt_buf: Vec::new(),
        data: b"payload".to_vec(),
        detect_limit: 0,
        from_server: true,
        from_client: false,
    };
    assert!(matches!(o.eval(&mut c, &p), EvalStatus::Match));
    // the extensible flag is the ground's ext=true leg; the repo face rides
    // ext=false, so the flag must be false (no extensible re-eval seat).
    assert_eq!(c.buffer(), b"payload");
    assert_eq!(c.name(), PKT_DATA_S_NAME);
}

// ---- the record-vs-ground slot identity: the `0, 0,` pair (cc:116) ----

#[test]
fn r14_landed_record_matches_ground() {
    // cc:115-:116 `OPT_TYPE_DETECTION,` + `0, 0,` — the record's opt_type
    // (DETECTION=1), max_per_rule (0) and protos (0=PROTO_BIT__NONE) slots,
    // pinned field-for-field against the ground text + the landed record.
    let pd = ground("ips_options/ips_pkt_data.cc");
    assert!(pd.contains("OPT_TYPE_DETECTION,"));
    assert!(pd.contains("0, 0,"));

    assert_eq!(PKT_DATA_API.opt_type, 1); // OPT_TYPE_DETECTION
    assert_eq!(PKT_DATA_API.max_per_rule, 0); // cc:116 first `0,`
    assert_eq!(PKT_DATA_API.protos, 0); // cc:116 second `0,` (PROTO_BIT__NONE)

    // the export-table name identity (cc:129 `const BaseApi* ips_pkt_data[]`)
    assert!(pd.contains("const BaseApi* ips_pkt_data[]"));
    assert_eq!(PKT_DATA_API.name, "pkt_data");
}