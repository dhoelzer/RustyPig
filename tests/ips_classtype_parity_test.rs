//! Row 19y parity twin — the NINTH body of the ips_options fleet campaign.
//! Rows 19q-19x landed the first eight bodies; this row lands ground
//! ips_options/ips_classtype.cc (125 L, md5 80a6ee63b3f1cdb57fb62adda78cf610)
//! ported to src/ips_options/ips_classtype.rs — the CLASSTYPE_API record,
//! the ClassTypeModule ctor + set() write seat, the s_params sentinel, the
//! export table, AND the set_classtype instantiator static
//! (src/framework/ips_option.rs, ground framework/ips_option.cc :80-:97)
//! plus the two registry statics get_classification (detection/signature.cc
//! :113-:121) and add_classification (:100-:111).
//!
//! THE CAMPAIGN'S HEADLINE DIFFERENCE of 19y: set_classtype is the FIRST
//! REGISTRY-READING and FIRST MULTI-WRITE instantiator static. It reads the
//! classification registry (get_classification(info.sc, type)), auto-adds
//! the record on a MISS gated by info.sc->dump_rule_info() (add_classification
//! info.sc, type, type, 1), re-reads, then writes THREE SigInfo seats off
//! the resolved record: class_type (:90), class_id (:94) and priority (:95).
//! The row's headline pin (r08) drives BOTH the registry-hit path and the
//! dump_rule_info-gated auto-add path over a constructed IpsInfo carrying an
//! OWNED SnortConfig (the registry lives in sc.classifications). The set()
//! calls ride the INHERENT ClassTypeModule::set UFCS form (the 19r
//! method-resolution lesson: the ModuleVirt::set &self trait default would
//! otherwise shadow the inherent &mut self write at the call site). The
//! string param binds via Value::from_str (the value.rs :116 VtStr face).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, GID_DEFAULT, TARGET_NONE, OtnHandle};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{IpsApiRecord, IpsOption, RuleOptType};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_classtype::{
    mod_ctor, classtype_ctor, CLASSTYPE_API, CLASSTYPE_S_HELP, CLASSTYPE_S_NAME, CLASSTYPE_S_PARAMS,
    ClassTypeModule, PLUGIN_SO_RELOAD, IPS_CLASSTYPE_API_TABLE,
};
use snort3::main::snort_configp::{
    ClassTypeFace, RUN_FLAG__DUMP_RULE_META, SnortConfig,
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
    let ct = ground("ips_options/ips_classtype.cc");

    // the name + help identity (cc:33, cc:47-:48)
    assert!(ct.contains("#define s_name \"classtype\""));
    assert!(ct.contains("general rule option for rule classification"));

    // the s_params table (cc:39-:45): the positional `~` STRING row + the
    // PT_MAX sentinel
    assert!(ct.contains("static const Parameter s_params[]"));
    assert!(ct.contains("{ \"~\", Parameter::PT_STRING, nullptr, nullptr,"));
    assert!(ct.contains("classification for this rule"));
    assert!(ct.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the module class + the DETECT usage override (cc:50-:57)
    assert!(ct.contains("class ClassTypeModule : public Module"));
    assert!(ct.contains("Usage get_usage() const override"));
    assert!(ct.contains("return DETECT;"));

    // the set() write seat (cc:63-:68) — the string read face
    assert!(ct.contains("bool ClassTypeModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(ct.contains("assert(v.is(\"~\"));"));
    assert!(ct.contains("classtype = v.get_string();"));

    // the IpsInfo-CONSUMING option ctor (cc:84-:89)
    assert!(ct.contains("static IpsOption* classtype_ctor(Module* p, IpsInfo& info)"));
    assert!(ct.contains("IpsOption::set_classtype(info, m->classtype.c_str());"));
    assert!(ct.contains("return nullptr;"));

    // the record + the export table (cc:91-:125)
    assert!(ct.contains("static const IpsApi classtype_api ="));
    assert!(ct.contains("OPT_TYPE_META,"));
    assert!(ct.contains("PROTO_BIT__NONE"));
    assert!(ct.contains("const BaseApi* ips_classtype[]"));
}

// ---- the landed record: CLASSTYPE_API field-for-field vs the ground ----

#[test]
fn r02_landed_classtype_api_record() {
    // The landed CLASSTYPE_API static (ips_classtype.rs) IS the ground
    // classtype_api (cc:91-:114) — pinned here against the real face.
    assert_eq!(CLASSTYPE_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(CLASSTYPE_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(CLASSTYPE_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(CLASSTYPE_API.version, 0); // base_api.h:79
    assert_eq!(CLASSTYPE_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(CLASSTYPE_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(CLASSTYPE_API.name, CLASSTYPE_S_NAME); // s_name (base_api.h:82)
    assert_eq!(CLASSTYPE_API.help, CLASSTYPE_S_HELP); // s_help (base_api.h:83)
    assert_eq!(CLASSTYPE_API.opt_type, RuleOptType::OptTypeMeta as u32); // OPT_TYPE_META=2
    assert_eq!(CLASSTYPE_API.max_per_rule, 1); // cc:106 `1,` — one classtype per rule
    assert_eq!(CLASSTYPE_API.protos, 0); // PROTO_BIT__NONE (ips_option.h:184)
}

// ---- the landed record: the presence-bool pattern ----

#[test]
fn r03_landed_classtype_api_presence() {
    // mod_ctor/mod_dtor/ctor SET; everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:102-:113).
    assert!(CLASSTYPE_API.mod_ctor && CLASSTYPE_API.mod_dtor); // cc:102-:103
    assert!(CLASSTYPE_API.ctor); // cc:111 classtype_ctor (the REAL registry write face)
    assert!(!(CLASSTYPE_API.pinit || CLASSTYPE_API.pterm || CLASSTYPE_API.tinit || CLASSTYPE_API.tterm)); // cc:107-:110
    assert!(!CLASSTYPE_API.dtor); // cc:112
    assert!(!CLASSTYPE_API.verify); // cc:113
}

// ---- the landed s_params table ----

#[test]
fn r04_landed_s_params() {
    // cc:39-:45: the positional `~` STRING row + the PT_MAX sentinel.
    assert_eq!(CLASSTYPE_S_PARAMS.len(), 2);

    let row0 = &CLASSTYPE_S_PARAMS[0];
    assert_eq!(row0.name, Some("~")); // cc:41
    assert_eq!(row0.ptype, PtType::PtString); // cc:41 PT_STRING

    let sentinel = &CLASSTYPE_S_PARAMS[1];
    assert_eq!(sentinel.name, None); // cc:44 nullptr
    assert_eq!(sentinel.ptype, PtType::PtMax); // cc:44 PT_MAX
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_classtype_module_ctor() {
    // cc:50-:57 `class ClassTypeModule : public Module` over
    // `Module(s_name, s_help, s_params)` (cc:53); cc:60 `std::string
    // classtype;` default-constructs to the empty string.
    let m = ClassTypeModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(CLASSTYPE_S_NAME)); // cc:53 s_name
    assert_eq!(base.get_help(), Some(CLASSTYPE_S_HELP)); // cc:53 s_help
    assert!(!base.is_list()); // cc:53 is_list defaults false
    assert!(m.classtype.is_empty()); // cc:60 std::string default ""
    // cc:53 s_params — pinned field-wise (Parameter carries no PartialEq)
    let landed = base.get_parameters().expect("params present");
    assert_eq!(landed.len(), CLASSTYPE_S_PARAMS.len());
    for (l, g) in landed.iter().zip(CLASSTYPE_S_PARAMS.iter()) {
        assert_eq!(l.name, g.name);
        assert_eq!(l.ptype as u32, g.ptype as u32);
        assert_eq!(l.deflt, g.deflt);
    }
    // the identity face: the ctor passed the same static table through
    assert!(landed.as_ptr() == CLASSTYPE_S_PARAMS.as_ptr());
}

// ---- the landed module usage override ----

#[test]
fn r06_landed_classtype_module_usage() {
    // cc:56-:57 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = ClassTypeModule::new();
    assert_eq!(m.get_usage(), 3);
}

// ---- the set() write seat (cc:63-:68) — the module-level behavioral pin ----

#[test]
fn r07_landed_classtype_module_set() {
    // cc:63-:68 `bool ClassTypeModule::set(const char*, Value& v,
    // SnortConfig*) { assert(v.is("~")); classtype = v.get_string(); return
    // true; }`. The cc:66 read is a std::string assignment from the Value's
    // string face.
    let mut m = ClassTypeModule::new();

    // bind the `~` STRING parameter onto the Value (the C v.set(&pp)
    // posture, flog_parity_test.rs :297 precedent — a local static rides
    // the &'static Parameter face set_param needs). The string value rides
    // Value::from_str (value.rs :116 VtStr face).
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtString, deflt: None };
    let mut v = Value::from_str("web-client");
    v.set_param(&TILDE);
    assert!(v.is("~")); // cc:65 assert(v.is("~"))

    // the UFCS form (the 19r method-resolution lesson): the ModuleVirt::set
    // &self trait default would otherwise shadow the inherent &mut self
    assert!(ClassTypeModule::set(&mut m, "~", &mut v)); // cc:67 `return true;`
    assert_eq!(m.classtype, "web-client"); // cc:66 `classtype = v.get_string();`
}

// ---- THE HEADLINE PIN: classtype_ctor -> set_classtype -> registry + 3 SigInfo writes (cc:84-:89) ----

#[test]
fn r08_landed_classtype_ctor_writes_otn() {
    // cc:84-:89 `static IpsOption* classtype_ctor(Module* p, IpsInfo& info)`
    // — the IpsInfo-CONSUMING ctor (the 19r-19x twins). The ground body
    // casts p to ClassTypeModule*, calls IpsOption::set_classtype(info,
    // m->classtype.c_str()) (framework/ips_option.cc :80-:97 — the FIRST
    // REGISTRY-READING, MULTI-WRITE static), then `return nullptr;` (cc:88).
    //
    // THE STRUCTURAL DIFFERENCE of 19y: set_classtype reads the
    // classification registry and writes THREE SigInfo seats (class_type
    // :90, class_id :94, priority :95). This pin drives BOTH paths over an
    // OWNED SnortConfig (the registry lives in sc.classifications):
    //   (a) the registry-HIT path (a pre-populated classification);
    //   (b) the dump_rule_info-GATED auto-add path (a MISS + the
    //       RUN_FLAG__DUMP_RULE_META run flag -> add_classification).
    let mut m = ClassTypeModule::new();
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtString, deflt: None };

    // set the module classtype seat first (the set() face)
    let mut v = Value::from_str("web-client");
    v.set_param(&TILDE);
    assert!(ClassTypeModule::set(&mut m, "~", &mut v));
    assert_eq!(m.classtype, "web-client"); // cc:60 seat

    // ---- PATH (a): the registry-HIT path ----
    // Build an owned SnortConfig carrying a pre-populated classification
    // (id 7, priority 5) so get_classification(info.sc, "web-client")
    // hits and the auto-add gate is NOT taken.
    let mut sc = SnortConfig::default();
    sc.classifications.insert(
        "web-client".to_string(),
        ClassTypeFace { name: "web-client".to_string(), text: "Web Client attack".to_string(), priority: 5, id: 7 },
    );

    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    assert!(otn.borrow().sigInfo.class_type.is_none()); // pre-write = None (treenodes.rs :58)
    assert_eq!(otn.borrow().sigInfo.class_id, 0); // pre-write (treenodes.rs :64)
    assert_eq!(otn.borrow().sigInfo.priority, 0); // pre-write (treenodes.rs :65)

    let mut info = IpsInfo::new(otn.clone(), Some(sc));

    // THE WRITE: classtype_ctor drives set_classtype through the carrier
    let opt = classtype_ctor(&m, &mut info);
    // cc:88 `return nullptr;` — the option INSTANCE is absent (META writer)
    assert!(opt.is_none());
    // cc:90 `info.otn->sigInfo.class_type = ct;` — the Option<String> NAME
    // face copies the record name. OBSERVED.
    assert_eq!(otn.borrow().sigInfo.class_type.as_deref(), Some("web-client"));
    // cc:94 `info.otn->sigInfo.class_id = ct->id;`
    assert_eq!(otn.borrow().sigInfo.class_id, 7);
    // cc:95 `info.otn->sigInfo.priority = ct->priority;`
    assert_eq!(otn.borrow().sigInfo.priority, 5);
    // the OTHER SigInfo seats are untouched by the classtype write (the
    // set_classtype face writes class_type/class_id/priority only)
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT);
    assert_eq!(otn.borrow().sigInfo.sid, 0);
    assert_eq!(otn.borrow().sigInfo.rev, 0);
    assert_eq!(otn.borrow().sigInfo.target, TARGET_NONE);

    // the registry was NOT mutated on the hit path (the auto-add gate is
    // the dump_rule_info arm, not taken on a hit)
    assert_eq!(info.sc.as_ref().unwrap().classifications.len(), 1);

    // ---- PATH (b): the dump_rule_info-GATED auto-add path ----
    // A MISS on an empty registry + RUN_FLAG__DUMP_RULE_META set -> the
    // gate is taken, add_classification inserts (id = size()+1 = 1,
    // priority 1, name=text="netflow"), then the re-read hits and the
    // three SigInfo seats are written from the auto-added record.
    let mut sc2 = SnortConfig::default();
    sc2.run_flags = RUN_FLAG__DUMP_RULE_META; // arm the dump_rule_info() gate
    let otn2: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info2 = IpsInfo::new(otn2.clone(), Some(sc2));

    // drive the ctor over the "netflow" module seat (miss -> auto-add)
    let mut m2 = ClassTypeModule::new();
    let mut v2 = Value::from_str("netflow");
    v2.set_param(&TILDE);
    assert!(ClassTypeModule::set(&mut m2, "~", &mut v2));

    let opt2 = classtype_ctor(&m2, &mut info2);
    assert!(opt2.is_none());
    // cc:86 the auto-add inserted the record (id = size()+1 = 1)
    assert_eq!(info2.sc.as_ref().unwrap().classifications.len(), 1);
    // cc:90 -> the re-read record name
    assert_eq!(otn2.borrow().sigInfo.class_type.as_deref(), Some("netflow"));
    // cc:94 -> the auto-added id (size()+1 = 1)
    assert_eq!(otn2.borrow().sigInfo.class_id, 1);
    // cc:95 -> the auto-added priority (add_classification passes 1)
    assert_eq!(otn2.borrow().sigInfo.priority, 1);
}

// ---- the set_classtype instantiator static face (ips_option.cc :80-:97) ----

#[test]
fn r09_set_classtype_instantiator_static() {
    // The landed IpsOption::set_classtype static (framework/ips_option.rs)
    // is the ground ips_option.cc :80-:97 body. Drive it directly over a
    // carrier with a pre-populated registry and observe the THREE SigInfo
    // writes (the MULTI-WRITE face).
    let mut sc = SnortConfig::default();
    sc.classifications.insert(
        "scan".to_string(),
        ClassTypeFace { name: "scan".to_string(), text: "Attempted Information Leak".to_string(), priority: 3, id: 4 },
    );
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let mut info = IpsInfo::new(otn.clone(), Some(sc));

    assert!(otn.borrow().sigInfo.class_type.is_none()); // pre-write
    IpsOption::set_classtype(&mut info, "scan"); // cc:80-:97
    assert_eq!(otn.borrow().sigInfo.class_type.as_deref(), Some("scan")); // cc:90
    assert_eq!(otn.borrow().sigInfo.class_id, 4); // cc:94 `= ct->id;`
    assert_eq!(otn.borrow().sigInfo.priority, 3); // cc:95 `= ct->priority;`

    // the ground body is the registry-read + 3-write face; the landed face
    // matches the ips_option.cc provenance
    let opt_cc = ground("framework/ips_option.cc");
    assert!(opt_cc.contains("void IpsOption::set_classtype(IpsInfo& info, const char* type)"));
    assert!(opt_cc.contains("const ClassType* ct = get_classification(info.sc, type);"));
    assert!(opt_cc.contains("if ( !ct and info.sc->dump_rule_info() )"));
    assert!(opt_cc.contains("add_classification(info.sc, type, type, 1);"));
    assert!(opt_cc.contains("info.otn->sigInfo.class_type = ct;"));
    assert!(opt_cc.contains("info.otn->sigInfo.class_id = ct->id;"));
    assert!(opt_cc.contains("info.otn->sigInfo.priority = ct->priority;"));
}

// ---- the registry statics face (signature.cc :100-:111 / :113-:121) ----

#[test]
fn r10_registry_statics_provenance() {
    // The landed IpsOption::get_classification / add_classification statics
    // are the ground detection/signature.cc bodies. Pin the ground faces
    // here against the real header/source, then drive the landed statics.
    let sig_cc = ground("detection/signature.cc");

    // get_classification: the find-only lookup, miss -> nullptr
    assert!(sig_cc.contains("const ClassType* get_classification(SnortConfig* sc, const char* type)"));
    assert!(sig_cc.contains("const auto it = sc->classifications.find(key);"));
    assert!(sig_cc.contains("return nullptr;"));

    // add_classification: the duplicate guard + the size()+1 id + assign
    assert!(sig_cc.contains("void add_classification("));
    assert!(sig_cc.contains("Duplicate classification '%s' found, ignoring this line"));
    assert!(sig_cc.contains("new ClassType(name, text, priority, sc->classifications.size() + 1)"));
    assert!(sig_cc.contains("sc->classifications[ct->name] = ct;"));

    // the ClassType record face (signature.h :62) — the id/priority/name/text seats
    let sig_h = ground("detection/signature.h");
    assert!(sig_h.contains("struct ClassType"));

    // drive the landed registry statics directly
    let mut sc = SnortConfig::default();
    assert!(sc.classifications.is_empty());
    IpsOption::add_classification(&mut sc, "scan", "Attempted Information Leak", 3); // :100-:111
    assert_eq!(sc.classifications.len(), 1);
    let ct = IpsOption::get_classification(&sc, "scan").expect("hit"); // :113-:121
    assert_eq!(ct.name, "scan");
    assert_eq!(ct.text, "Attempted Information Leak");
    assert_eq!(ct.priority, 3);
    assert_eq!(ct.id, 1); // :109 size()+1 = 1 (1-based registry index)
    // the duplicate guard: a second add is IGNORED (the registry stays 1)
    IpsOption::add_classification(&mut sc, "scan", "dup", 9);
    assert_eq!(sc.classifications.len(), 1);
    let ct2 = IpsOption::get_classification(&sc, "scan").expect("hit");
    assert_eq!(ct2.text, "Attempted Information Leak"); // the dup add did NOT overwrite
    assert_eq!(ct2.priority, 3);
    // the miss face: get_classification returns None WITHOUT inserting
    assert!(IpsOption::get_classification(&sc, "nope").is_none());
    assert_eq!(sc.classifications.len(), 1);
}

// ---- the classtype seat face (ground signature.h :107 — the class_type pointer) ----

#[test]
fn r11_otn_classtype_seat_provenance() {
    // The ground SigInfo::class_type seat is `const ClassType* class_type =
    // nullptr;` (detection/signature.h :107) — pinned here against the
    // ground header face. The landed Rust seat (treenodes.rs :58) is the
    // Option<String> NAME face (the record name; the record itself lives in
    // sc.classifications).
    let sig_h = ground("detection/signature.h");
    assert!(sig_h.contains("class_type"));
    // the ground class_id seat (:108) + the priority seat ride the same
    // SigInfo block
    assert!(sig_h.contains("class_id"));
    // the landed Rust seat (detection/treenodes.rs :58) is Option<String>
    let tn_rs = std::fs::read_to_string("/opt/data/snort3-rust/src/detection/treenodes.rs").unwrap();
    assert!(tn_rs.contains("pub class_type: Option<String>,"));
}

// ---- the mod_ctor presence face ----

#[test]
fn r12_ctor_faces() {
    // cc:76-:79 mod_ctor() returns a ClassTypeModule (the record's
    // mod_ctor=true).
    let _module = mod_ctor();
    // the record slot rides ctor=true (the fn EXISTS with a real registry body)
    assert!(CLASSTYPE_API.ctor);
}

// ---- the export table shape ----

#[test]
fn r13_export_table_and_record_identity() {
    // cc:119-:125 the `const BaseApi* ips_classtype[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_CLASSTYPE_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_CLASSTYPE_API_TABLE[0], &CLASSTYPE_API));

    // The landed CLASSTYPE_API is the 19p seam IpsApiRecord (REUSE, not a
    // new type) — the field order is the seam's — and its slots match the
    // 19r-19x records EXACTLY except name/help (the fleet shares
    // max_per_rule=1, OPT_TYPE_META, ctor=true across all nine bodies).
    let rec: &IpsApiRecord = &CLASSTYPE_API;
    assert_eq!(rec.name, "classtype");
    assert_eq!(rec.opt_type, 2);

    use snort3::ips_options::ips_gid::GID_API;
    use snort3::ips_options::ips_msg::MSG_API;
    use snort3::ips_options::ips_priority::PRIORITY_API;
    use snort3::ips_options::ips_rev::REV_API;
    use snort3::ips_options::ips_sid::SID_API;
    use snort3::ips_options::ips_soid::SOID_API;
    use snort3::ips_options::ips_target::TARGET_API;
    // the shared fleet record-shape slots (vs ALL SEVEN predecessors)
    assert_eq!(CLASSTYPE_API.max_per_rule, GID_API.max_per_rule);
    assert_eq!(CLASSTYPE_API.opt_type, GID_API.opt_type);
    assert_eq!(CLASSTYPE_API.ctor, GID_API.ctor);
    assert_eq!(CLASSTYPE_API.features, GID_API.features);
    assert_eq!(CLASSTYPE_API.size, GID_API.size);
    assert_eq!(CLASSTYPE_API.max_per_rule, REV_API.max_per_rule);
    assert_eq!(CLASSTYPE_API.max_per_rule, SID_API.max_per_rule);
    assert_eq!(CLASSTYPE_API.max_per_rule, TARGET_API.max_per_rule);
    assert_eq!(CLASSTYPE_API.opt_type, TARGET_API.opt_type);
    assert_eq!(CLASSTYPE_API.max_per_rule, MSG_API.max_per_rule);
    assert_eq!(CLASSTYPE_API.opt_type, MSG_API.opt_type);
    assert_eq!(CLASSTYPE_API.max_per_rule, PRIORITY_API.max_per_rule);
    assert_eq!(CLASSTYPE_API.opt_type, PRIORITY_API.opt_type);
    assert_eq!(CLASSTYPE_API.max_per_rule, SOID_API.max_per_rule);
    assert_eq!(CLASSTYPE_API.opt_type, SOID_API.opt_type);
    // the name/help DO differ (the fleet's only record-slot divergence)
    assert_ne!(CLASSTYPE_API.name, GID_API.name);
    assert_ne!(CLASSTYPE_API.name, REV_API.name);
    assert_ne!(CLASSTYPE_API.name, SID_API.name);
    assert_ne!(CLASSTYPE_API.name, TARGET_API.name);
    assert_ne!(CLASSTYPE_API.name, MSG_API.name);
    assert_ne!(CLASSTYPE_API.name, PRIORITY_API.name);
    assert_ne!(CLASSTYPE_API.name, SOID_API.name);
    assert_ne!(CLASSTYPE_API.help, GID_API.help);
    assert_ne!(CLASSTYPE_API.help, REV_API.help);
    assert_ne!(CLASSTYPE_API.help, SID_API.help);
    assert_ne!(CLASSTYPE_API.help, TARGET_API.help);
    assert_ne!(CLASSTYPE_API.help, MSG_API.help);
    assert_ne!(CLASSTYPE_API.help, PRIORITY_API.help);
    assert_ne!(CLASSTYPE_API.help, SOID_API.help);
}