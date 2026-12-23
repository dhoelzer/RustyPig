//! Row 19x parity twin — the EIGHTH body of the ips_options fleet campaign.
//! Rows 19q-19w landed the first seven bodies; this row lands ground
//! ips_options/ips_soid.cc (123 L, md5 a386ba42e0ff41f9aa4485a28c8e288c)
//! ported to src/ips_options/ips_soid.rs — the SOID_API record, the
//! SoidModule ctor + set() write seat, the s_params sentinel, the export
//! table, AND the set_soid instantiator static (src/framework/ips_option.rs,
//! ground framework/ips_option.cc :169-:170) — the set_gid/set_rev/set_sid/
//! set_target/set_message/set_priority family, but the campaign's FIRST
//! NON-SigInfo seat: the ground OptTreeNode::soid is `char* soid = nullptr;`
//! (detection/treenodes.h :182 — strdup, freed at signature.cc :156-:157),
//! NOT a SigInfo field.
//!
//! The row's headline pin (r08) is the campaign's SEVENTH behavioral pin:
//! soid_ctor (cc:82-:87) writes through a constructed OtnHandle and the
//! otn-level soid mutation is observed — the Option<String> seat copies the
//! module soid via Some(to_string) (the ground snort_strdup face), with the
//! SigInfo seats proven untouched (the FIRST fleet write OUTSIDE sigInfo).
//! The set() calls ride the INHERENT SoidModule::set UFCS form (the 19r
//! method-resolution lesson: the ModuleVirt::set &self trait default would
//! otherwise shadow the inherent &mut self write at the call site). The
//! string param binds via Value::from_str (the value.rs :115 VtStr face).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, GID_DEFAULT, TARGET_NONE};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{IpsApiRecord, IpsOption, RuleOptType};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_soid::{
    mod_ctor, soid_ctor, IPS_SOID_API_TABLE, PLUGIN_SO_RELOAD, SOID_API, SOID_S_HELP, SOID_S_NAME,
    SOID_S_PARAMS, SoidModule,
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
    let soid = ground("ips_options/ips_soid.cc");

    // the name + help identity (cc:31, cc:45-:46)
    assert!(soid.contains("#define s_name \"soid\""));
    assert!(soid.contains("rule option to specify a shared object rule ID"));

    // the s_params table (cc:37-:43): the positional `~` STRING row + the
    // PT_MAX sentinel
    assert!(soid.contains("static const Parameter s_params[]"));
    assert!(soid.contains("{ \"~\", Parameter::PT_STRING, nullptr, nullptr,"));
    assert!(soid.contains("SO rule ID is unique key"));
    assert!(soid.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the module class + the DETECT usage override (cc:48-:55)
    assert!(soid.contains("class SoidModule : public Module"));
    assert!(soid.contains("Usage get_usage() const override"));
    assert!(soid.contains("return DETECT;"));

    // the set() write seat (cc:61-:66) — the string read face
    assert!(soid.contains("bool SoidModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(soid.contains("assert(v.is(\"~\"));"));
    assert!(soid.contains("soid = v.get_string();"));

    // the IpsInfo-CONSUMING option ctor (cc:82-:87)
    assert!(soid.contains("static IpsOption* soid_ctor(Module* p, IpsInfo& info)"));
    assert!(soid.contains("IpsOption::set_soid(info, m->soid.c_str());"));
    assert!(soid.contains("return nullptr;"));

    // the record + the export table (cc:89-:123)
    assert!(soid.contains("static const IpsApi soid_api ="));
    assert!(soid.contains("OPT_TYPE_META,"));
    assert!(soid.contains("PROTO_BIT__NONE"));
    assert!(soid.contains("const BaseApi* ips_soid[]"));
}

// ---- the landed record: SOID_API field-for-field vs the ground soid_api ----

#[test]
fn r02_landed_soid_api_record() {
    // The landed SOID_API static (ips_soid.rs) IS the ground soid_api
    // (cc:89-:112) — pinned here against the real face, not a
    // reconstruction.
    assert_eq!(SOID_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(SOID_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(SOID_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(SOID_API.version, 0); // base_api.h:79
    assert_eq!(SOID_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(SOID_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(SOID_API.name, SOID_S_NAME); // s_name (base_api.h:82)
    assert_eq!(SOID_API.help, SOID_S_HELP); // s_help (base_api.h:83)
    assert_eq!(SOID_API.opt_type, RuleOptType::OptTypeMeta as u32); // OPT_TYPE_META=2
    assert_eq!(SOID_API.max_per_rule, 1); // cc:104 `1,` — one soid per rule
    assert_eq!(SOID_API.protos, 0); // PROTO_BIT__NONE (ips_option.h:184)
}

// ---- the landed record: the presence-bool pattern ----

#[test]
fn r03_landed_soid_api_presence() {
    // mod_ctor/mod_dtor/ctor SET; everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:100-:111).
    assert!(SOID_API.mod_ctor && SOID_API.mod_dtor); // cc:100-:101
    assert!(SOID_API.ctor); // cc:109 soid_ctor (the REAL write face)
    assert!(!(SOID_API.pinit || SOID_API.pterm || SOID_API.tinit || SOID_API.tterm)); // cc:105-:108
    assert!(!SOID_API.dtor); // cc:110
    assert!(!SOID_API.verify); // cc:111
}

// ---- the landed s_params table ----

#[test]
fn r04_landed_s_params() {
    // cc:37-:43: the positional `~` STRING row + the PT_MAX sentinel.
    assert_eq!(SOID_S_PARAMS.len(), 2);

    let row0 = &SOID_S_PARAMS[0];
    assert_eq!(row0.name, Some("~")); // cc:39
    assert_eq!(row0.ptype, PtType::PtString); // cc:39 PT_STRING

    let sentinel = &SOID_S_PARAMS[1];
    assert_eq!(sentinel.name, None); // cc:42 nullptr
    assert_eq!(sentinel.ptype, PtType::PtMax); // cc:42 PT_MAX
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_soid_module_ctor() {
    // cc:48-:55 `class SoidModule : public Module` over
    // `Module(s_name, s_help, s_params)` (cc:51); cc:58 `std::string soid;`
    // default-constructs to the empty string.
    let m = SoidModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(SOID_S_NAME)); // cc:51 s_name
    assert_eq!(base.get_help(), Some(SOID_S_HELP)); // cc:51 s_help
    assert!(!base.is_list()); // cc:51 is_list defaults false
    assert!(m.soid.is_empty()); // cc:58 std::string default ""
    // cc:51 s_params — pinned field-wise (Parameter carries no PartialEq)
    let landed = base.get_parameters().expect("params present");
    assert_eq!(landed.len(), SOID_S_PARAMS.len());
    for (l, g) in landed.iter().zip(SOID_S_PARAMS.iter()) {
        assert_eq!(l.name, g.name);
        assert_eq!(l.ptype as u32, g.ptype as u32);
        assert_eq!(l.deflt, g.deflt);
    }
    // the identity face: the ctor passed the same static table through
    assert!(landed.as_ptr() == SOID_S_PARAMS.as_ptr());
}

// ---- the landed module usage override ----

#[test]
fn r06_landed_soid_module_usage() {
    // cc:54-:55 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = SoidModule::new();
    assert_eq!(m.get_usage(), 3);
}

// ---- the set() write seat (cc:61-:66) — the module-level behavioral pin ----

#[test]
fn r07_landed_soid_module_set() {
    // cc:61-:66 `bool SoidModule::set(const char*, Value& v,
    // SnortConfig*) { assert(v.is("~")); soid = v.get_string(); return
    // true; }`. The cc:64 read is a std::string assignment from the
    // Value's string face.
    let mut m = SoidModule::new();

    // bind the `~` STRING parameter onto the Value (the C v.set(&pp)
    // posture, flog_parity_test.rs :297 precedent — a local static rides
    // the &'static Parameter face set_param needs). The string value rides
    // Value::from_str (value.rs :115 VtStr face).
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtString, deflt: None };
    let mut v = Value::from_str("3_45678_9");
    v.set_param(&TILDE);
    assert!(v.is("~")); // cc:63 assert(v.is("~"))

    // the UFCS form (the 19r method-resolution lesson): the ModuleVirt::set
    // &self trait default would otherwise shadow the inherent &mut self
    assert!(SoidModule::set(&mut m, "~", &mut v)); // cc:65 `return true;`
    assert_eq!(m.soid, "3_45678_9"); // cc:64 `soid = v.get_string();`
}

// ---- THE HEADLINE PIN: soid_ctor -> set_soid -> otn soid write (cc:82-:87) ----

#[test]
fn r08_landed_soid_ctor_writes_otn() {
    // cc:82-:87 `static IpsOption* soid_ctor(Module* p, IpsInfo& info)` —
    // the IpsInfo-CONSUMING ctor (the 19r-19w twins). The ground body casts
    // p to SoidModule*, calls IpsOption::set_soid(info, m->soid.c_str())
    // (framework/ips_option.cc :169-:170 `info.otn->soid = snort_strdup(s);`),
    // then `return nullptr;` (cc:86).
    //
    // THE STRUCTURAL DIFFERENCE of the campaign: the seat is the otn-level
    // soid (detection/treenodes.h :182 `char* soid = nullptr;`), NOT a
    // SigInfo field — the campaign's FIRST NON-SigInfo write. The landed
    // Rust seat is Option<String> (detection/treenodes.rs :285) and the
    // write copies the module soid via Some(to_string) (the strdup face).
    let mut m = SoidModule::new();
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtString, deflt: None };

    // set the module soid seat first (the set() face)
    let mut v = Value::from_str("1_2_3");
    v.set_param(&TILDE);
    assert!(SoidModule::set(&mut m, "~", &mut v));
    assert_eq!(m.soid, "1_2_3"); // cc:58 seat

    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    assert!(otn.borrow().soid.is_none()); // pre-write = None (treenodes.rs :336)
    assert!(otn.borrow().sigInfo.message.is_empty()); // the message seat untouched
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT); // the gid seat untouched
    assert_eq!(otn.borrow().sigInfo.sid, 0); // the sid seat untouched
    assert_eq!(otn.borrow().sigInfo.rev, 0); // the rev seat untouched
    assert_eq!(otn.borrow().sigInfo.target, TARGET_NONE); // the target seat untouched
    assert_eq!(otn.borrow().sigInfo.priority, 0); // the priority seat untouched

    let info = IpsInfo::new(otn.clone(), None);

    // THE WRITE: soid_ctor drives set_soid through the carrier
    let opt = soid_ctor(&m, &info);
    // cc:86 `return nullptr;` — the option INSTANCE is absent (META writer)
    assert!(opt.is_none());
    // cc:85 -> ips_option.cc:170 `info.otn->soid = snort_strdup(s);` — the
    // soid Some-seat copies "1_2_3". OBSERVED.
    assert_eq!(otn.borrow().soid.as_deref(), Some("1_2_3"));
    // the soid write did NOT disturb the SigInfo seats (the set_soid face
    // writes the otn-level seat, NOT sigInfo — the campaign's first such
    // write)
    assert!(otn.borrow().sigInfo.message.is_empty());
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT);
    assert_eq!(otn.borrow().sigInfo.sid, 0);
    assert_eq!(otn.borrow().sigInfo.rev, 0);
    assert_eq!(otn.borrow().sigInfo.target, TARGET_NONE);
    assert_eq!(otn.borrow().sigInfo.priority, 0);
}

// ---- the set_soid instantiator static face (ips_option.cc :169-:170) ----

#[test]
fn r09_set_soid_instantiator_static() {
    // The landed IpsOption::set_soid static (framework/ips_option.rs)
    // is the ground ips_option.cc :169-:170 body. Drive it directly over
    // a carrier and observe the otn-level soid write (the Option<String>
    // seat face).
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn.clone(), None);

    assert!(otn.borrow().soid.is_none()); // pre-write = None (treenodes.rs :336)
    IpsOption::set_soid(&info, "1_2_3"); // cc:169-:170
    assert_eq!(otn.borrow().soid.as_deref(), Some("1_2_3")); // cc:170 `= snort_strdup(s);`

    // the ground body is the one-line strdup assignment; the landed face
    // matches the ips_option.cc provenance
    let opt_cc = ground("framework/ips_option.cc");
    assert!(opt_cc.contains("void IpsOption::set_soid(IpsInfo& info, const char* s)"));
    assert!(opt_cc.contains("{ info.otn->soid = snort_strdup(s); }"));
    // the ground get_soid face (cc:172-:173) is the read twin of the seat
    assert!(opt_cc.contains("const char* IpsOption::get_soid(const IpsInfo& info)"));
    assert!(opt_cc.contains("{ return info.otn->soid; }"));
}

// ---- the soid seat face (ground treenodes.h :182 — NOT a SigInfo field) ----

#[test]
fn r10_otn_soid_seat_provenance() {
    // The ground OptTreeNode::soid seat is `char* soid = nullptr;`
    // (detection/treenodes.h :182 — a strdup char* on the OPTTREENODE,
    // NOT inside SigInfo) — pinned here against the ground header face.
    let tn_h = ground("detection/treenodes.h");
    assert!(tn_h.contains("char* soid = nullptr;"));
    // the seat lives on OptTreeNode, not SigInfo — the SigInfo block
    // carries no soid member (the campaign's first NON-SigInfo write)
    let sig_h = ground("detection/signature.h");
    assert!(!sig_h.contains("soid"));
    // the strdup is freed at the OptTreeNode destroy face (signature.cc
    // :156-:157 — the bare `soid` local in the destroy function, NOT the
    // optNode-qualified form)
    let sig_cc = ground("detection/signature.cc");
    assert!(sig_cc.contains("if ( soid )\n        snort_free(soid);"));
    // the landed Rust seat (detection/treenodes.rs :285) is Option<String>
    let tn_rs = std::fs::read_to_string("/opt/data/snort3-rust/src/detection/treenodes.rs").unwrap();
    assert!(tn_rs.contains("pub soid: Option<String>,"));
}

// ---- the mod_ctor presence face ----

#[test]
fn r11_ctor_faces() {
    // cc:72-:75 mod_ctor() returns a SoidModule (the record's mod_ctor=true).
    let _module = mod_ctor();
    // the record slot rides ctor=true (the fn EXISTS with a real body)
    assert!(SOID_API.ctor);
}

// ---- the export table shape ----

#[test]
fn r12_export_table() {
    // cc:116-:122 the `const BaseApi* ips_soid[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_SOID_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_SOID_API_TABLE[0], &SOID_API));
}

// ---- the record type identity (the seam REUSE face) ----

#[test]
fn r13_record_type_is_the_seam_and_matches_the_fleet() {
    // The landed SOID_API is the 19p seam IpsApiRecord (REUSE, not a new
    // type) — the field order is the seam's — and its slots match the
    // 19r/19s/19t/19u/19v/19w records EXACTLY except name/help (the fleet
    // shares max_per_rule=1, OPT_TYPE_META, ctor=true across the first
    // eight bodies).
    let rec: &IpsApiRecord = &SOID_API;
    assert_eq!(rec.name, "soid");
    assert_eq!(rec.opt_type, 2);

    use snort3::ips_options::ips_gid::GID_API;
    use snort3::ips_options::ips_msg::MSG_API;
    use snort3::ips_options::ips_priority::PRIORITY_API;
    use snort3::ips_options::ips_rev::REV_API;
    use snort3::ips_options::ips_sid::SID_API;
    use snort3::ips_options::ips_target::TARGET_API;
    // the shared fleet record-shape slots (vs ALL SIX predecessors)
    assert_eq!(SOID_API.max_per_rule, GID_API.max_per_rule);
    assert_eq!(SOID_API.opt_type, GID_API.opt_type);
    assert_eq!(SOID_API.ctor, GID_API.ctor);
    assert_eq!(SOID_API.features, GID_API.features);
    assert_eq!(SOID_API.size, GID_API.size);
    assert_eq!(SOID_API.max_per_rule, REV_API.max_per_rule);
    assert_eq!(SOID_API.max_per_rule, SID_API.max_per_rule);
    assert_eq!(SOID_API.max_per_rule, TARGET_API.max_per_rule);
    assert_eq!(SOID_API.opt_type, TARGET_API.opt_type);
    assert_eq!(SOID_API.max_per_rule, MSG_API.max_per_rule);
    assert_eq!(SOID_API.opt_type, MSG_API.opt_type);
    assert_eq!(SOID_API.max_per_rule, PRIORITY_API.max_per_rule);
    assert_eq!(SOID_API.opt_type, PRIORITY_API.opt_type);
    // the name/help DO differ (the fleet's only record-slot divergence)
    assert_ne!(SOID_API.name, GID_API.name);
    assert_ne!(SOID_API.name, REV_API.name);
    assert_ne!(SOID_API.name, SID_API.name);
    assert_ne!(SOID_API.name, TARGET_API.name);
    assert_ne!(SOID_API.name, MSG_API.name);
    assert_ne!(SOID_API.name, PRIORITY_API.name);
    assert_ne!(SOID_API.help, GID_API.help);
    assert_ne!(SOID_API.help, REV_API.help);
    assert_ne!(SOID_API.help, SID_API.help);
    assert_ne!(SOID_API.help, TARGET_API.help);
    assert_ne!(SOID_API.help, MSG_API.help);
    assert_ne!(SOID_API.help, PRIORITY_API.help);
}