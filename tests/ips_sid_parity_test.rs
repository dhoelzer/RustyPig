//! Row 19t parity twin — the FOURTH body of the ips_options fleet campaign
//! and the third of the four-way 122-L tie. Row 19s landed the second
//! IpsInfo-CONSUMING body (ips_rev.cc); this row lands ground
//! ips_options/ips_sid.cc (122 L, md5 ca7628199c77987a80ab1b4a1ebe6f56)
//! ported to src/ips_options/ips_sid.rs — the SID_API record, the
//! SidModule ctor + set() write seat, the s_params sentinel, the export
//! table, AND the set_sid instantiator static (src/framework/
//! ips_option.rs, ground framework/ips_option.cc :143-:144) — the
//! set_gid/set_rev twin.
//!
//! The row's headline pin (r08) is the THIRD behavioral pin of the
//! campaign: sid_ctor (cc:82-:87) writes through a constructed OtnHandle
//! and the sigInfo.sid mutation is observed — with the gid/rev seats
//! proven untouched (the three statics write DIFFERENT SigInfo fields).
//! The set() calls ride the INHERENT SidModule::set UFCS form (the 19r
//! method-resolution lesson: the ModuleVirt::set &self trait default would
//! otherwise shadow the inherent &mut self write at the call site).
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::treenodes::{OptTreeNode, GID_DEFAULT};
use snort3::framework::ips_info::IpsInfo;
use snort3::framework::ips_option::{IpsApiRecord, IpsOption, RuleOptType};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::ips_options::ips_sid::{
    mod_ctor, sid_ctor, IPS_SID_API_TABLE, SID_API, SID_S_HELP, SID_S_NAME, SID_S_PARAMS,
    SidModule, PLUGIN_SO_RELOAD,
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
    let sid = ground("ips_options/ips_sid.cc");

    // the name + help identity (cc:30, cc:44-:45)
    assert!(sid.contains("#define s_name \"sid\""));
    assert!(sid.contains("rule option to indicate signature number"));

    // the s_params table (cc:36-:42): the positional `~` INT row + the
    // PT_MAX sentinel
    assert!(sid.contains("static const Parameter s_params[]"));
    assert!(sid.contains("{ \"~\", Parameter::PT_INT, \"1:max32\", nullptr,"));
    assert!(sid.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the module class + the DETECT usage override (cc:47-:54)
    assert!(sid.contains("class SidModule : public Module"));
    assert!(sid.contains("Usage get_usage() const override"));
    assert!(sid.contains("return DETECT;"));

    // the set() write seat (cc:60-:65)
    assert!(sid.contains("bool SidModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(sid.contains("assert(v.is(\"~\"));"));
    assert!(sid.contains("sid = v.get_uint32();"));

    // the IpsInfo-CONSUMING option ctor (cc:82-:87)
    assert!(sid.contains("static IpsOption* sid_ctor(Module* p, IpsInfo& info)"));
    assert!(sid.contains("IpsOption::set_sid(info, m->sid);"));
    assert!(sid.contains("return nullptr;"));

    // the record + the export table (cc:89-:122)
    assert!(sid.contains("static const IpsApi sid_api ="));
    assert!(sid.contains("OPT_TYPE_META,"));
    assert!(sid.contains("PROTO_BIT__NONE"));
    assert!(sid.contains("const BaseApi* ips_sid[]"));
}

// ---- the landed record: SID_API field-for-field vs the ground sid_api ----

#[test]
fn r02_landed_sid_api_record() {
    // The landed SID_API static (ips_sid.rs) IS the ground sid_api
    // (cc:89-:112) — pinned here against the real face, not a reconstruction.
    assert_eq!(SID_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(SID_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(SID_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(SID_API.version, 0); // base_api.h:79
    assert_eq!(SID_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(SID_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(SID_API.name, SID_S_NAME); // s_name (base_api.h:82)
    assert_eq!(SID_API.help, SID_S_HELP); // s_help (base_api.h:83)
    assert_eq!(SID_API.opt_type, RuleOptType::OptTypeMeta as u32); // OPT_TYPE_META=2
    assert_eq!(SID_API.max_per_rule, 1); // cc:104 `1,` — one sid per rule
    assert_eq!(SID_API.protos, 0); // PROTO_BIT__NONE (ips_option.h:184)
}

// ---- the landed record: the presence-bool pattern ----

#[test]
fn r03_landed_sid_api_presence() {
    // mod_ctor/mod_dtor/ctor SET; everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:100-:111).
    assert!(SID_API.mod_ctor && SID_API.mod_dtor); // cc:100-:101
    assert!(SID_API.ctor); // cc:109 sid_ctor (the REAL write face)
    assert!(!(SID_API.pinit || SID_API.pterm || SID_API.tinit || SID_API.tterm)); // cc:105-:108
    assert!(!SID_API.dtor); // cc:110
    assert!(!SID_API.verify); // cc:111
}

// ---- the landed s_params table ----

#[test]
fn r04_landed_s_params() {
    // cc:36-:42: the positional `~` INT row + the PT_MAX sentinel.
    assert_eq!(SID_S_PARAMS.len(), 2);

    let row0 = &SID_S_PARAMS[0];
    assert_eq!(row0.name, Some("~")); // cc:38
    assert_eq!(row0.ptype, PtType::PtInt); // cc:38 PT_INT

    let sentinel = &SID_S_PARAMS[1];
    assert_eq!(sentinel.name, None); // cc:41 nullptr
    assert_eq!(sentinel.ptype, PtType::PtMax); // cc:41 PT_MAX
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_sid_module_ctor() {
    // cc:47-:54 `class SidModule : public Module` over
    // `Module(s_name, s_help, s_params)` (cc:50); cc:57 `sid = 0` default.
    let m = SidModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(SID_S_NAME)); // cc:50 s_name
    assert_eq!(base.get_help(), Some(SID_S_HELP)); // cc:50 s_help
    assert!(!base.is_list()); // cc:50 is_list defaults false
    assert_eq!(m.sid, 0); // cc:57 `uint32_t sid = 0;`
    // cc:50 s_params — pinned field-wise (Parameter carries no PartialEq)
    let landed = base.get_parameters().expect("params present");
    assert_eq!(landed.len(), SID_S_PARAMS.len());
    for (l, g) in landed.iter().zip(SID_S_PARAMS.iter()) {
        assert_eq!(l.name, g.name);
        assert_eq!(l.ptype as u32, g.ptype as u32);
        assert_eq!(l.deflt, g.deflt);
    }
    // the identity face: the ctor passed the same static table through
    assert!(landed.as_ptr() == SID_S_PARAMS.as_ptr());
}

// ---- the landed module usage override ----

#[test]
fn r06_landed_sid_module_usage() {
    // cc:53-:54 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = SidModule::new();
    assert_eq!(m.get_usage(), 3);
}

// ---- the set() write seat (cc:60-:65) — the module-level behavioral pin ----

#[test]
fn r07_landed_sid_module_set() {
    // cc:60-:65 `bool SidModule::set(const char*, Value& v, SnortConfig*)
    // { assert(v.is("~")); sid = v.get_uint32(); return true; }`.
    let mut m = SidModule::new();

    // bind the `~` INT parameter onto the Value (the C v.set(&pp) posture,
    // flog_parity_test.rs :297 precedent — a local static rides the
    // &'static Parameter face set_param needs)
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtInt, deflt: None };
    let mut v = Value::from_u64(4294967295); // cc:38 range "1:max32" upper bound
    v.set_param(&TILDE);
    assert!(v.is("~")); // cc:62 assert(v.is("~"))

    // the UFCS form (the 19r method-resolution lesson): the ModuleVirt::set
    // &self trait default would otherwise shadow the inherent &mut self
    assert!(SidModule::set(&mut m, "~", &mut v)); // cc:64 `return true;`
    assert_eq!(m.sid, 4294967295); // cc:63 `sid = v.get_uint32();`
}

// ---- THE HEADLINE PIN: sid_ctor -> set_sid -> sigInfo.sid write (cc:82-:87) ----

#[test]
fn r08_landed_sid_ctor_writes_siginfo() {
    // cc:82-:87 `static IpsOption* sid_ctor(Module* p, IpsInfo& info)` —
    // the IpsInfo-CONSUMING ctor (the 19r gid_ctor / 19s rev_ctor twin).
    // The ground body casts p to SidModule*, calls
    // IpsOption::set_sid(info, m->sid) (framework/ips_option.cc :143-:144
    // `info.otn->sigInfo.sid = sid;`), then `return nullptr;` (cc:86).
    //
    // Set the module's sid seat first (the set() face), then drive sid_ctor
    // through a constructed OtnHandle and observe the sigInfo.sid mutation
    // — the ground raw-pointer write becomes a real RefCell borrow_mut.
    let mut m = SidModule::new();
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtInt, deflt: None };
    let mut v = Value::from_u64(1337);
    v.set_param(&TILDE);
    assert!(SidModule::set(&mut m, "~", &mut v));
    assert_eq!(m.sid, 1337);

    // a fresh otn carries the sid=0 default seat (treenodes.rs :70)
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    assert_eq!(otn.borrow().sigInfo.sid, 0);
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT); // the gid seat untouched
    assert_eq!(otn.borrow().sigInfo.rev, 0); // the rev seat untouched

    let info = IpsInfo::new(otn.clone(), None);

    // THE WRITE: sid_ctor drives set_sid through the carrier
    let opt = sid_ctor(&m, &info);
    // cc:86 `return nullptr;` — the option INSTANCE is absent (META writer)
    assert!(opt.is_none());
    // cc:85 -> ips_option.cc:144 `info.otn->sigInfo.sid = sid;` — OBSERVED
    assert_eq!(otn.borrow().sigInfo.sid, 1337);
    // the sid write did NOT disturb the gid/rev seats (the set_gid/set_rev
    // faces are independent — the three statics write DIFFERENT SigInfo
    // fields)
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT);
    assert_eq!(otn.borrow().sigInfo.rev, 0);
}

// ---- the set_sid instantiator static face (ips_option.cc :143-:144) ----

#[test]
fn r09_set_sid_instantiator_static() {
    // The landed IpsOption::set_sid static (framework/ips_option.rs) is the
    // ground ips_option.cc :143-:144 body. Drive it directly over a carrier
    // and observe the sigInfo.sid write (the friend-write face).
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn.clone(), None);

    assert_eq!(otn.borrow().sigInfo.sid, 0); // pre-write = 0 (treenodes.rs :70)
    IpsOption::set_sid(&info, 42); // cc:143-:144
    assert_eq!(otn.borrow().sigInfo.sid, 42); // cc:144 `= sid;`

    // the ground body is a one-line write; the landed face matches the
    // ips_option.cc provenance
    let opt_cc = ground("framework/ips_option.cc");
    assert!(opt_cc.contains("void IpsOption::set_sid(const IpsInfo& info, uint32_t sid)"));
    assert!(opt_cc.contains("{ info.otn->sigInfo.sid = sid; }"));
}

// ---- the mod_ctor presence face ----

#[test]
fn r10_ctor_faces() {
    // cc:71-:74 mod_ctor() returns a SidModule (the record's mod_ctor=true).
    let _module = mod_ctor();
    // the record slot rides ctor=true (the fn EXISTS with a real body)
    assert!(SID_API.ctor);
}

// ---- the export table shape ----

#[test]
fn r11_export_table() {
    // cc:114-:122 the `const BaseApi* ips_sid[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_SID_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_SID_API_TABLE[0], &SID_API));
}

// ---- the record type identity (the seam REUSE face) ----

#[test]
fn r12_record_type_is_the_seam() {
    // The landed SID_API is the 19p seam IpsApiRecord (REUSE, not a new
    // type) — the field order is the seam's.
    let rec: &IpsApiRecord = &SID_API;
    assert_eq!(rec.name, "sid");
    assert_eq!(rec.opt_type, 2);
}

// ---- the record-slot identity vs the 19r/19s tie records (the tie face) ----

#[test]
fn r13_sid_record_matches_the_tie() {
    // The four-way 122-L tie (gid/rev/sid/target) shares ONE record shape:
    // max_per_rule=1, OPT_TYPE_META, ctor=true. The sid record's slots
    // match the 19r gid / 19s rev records EXACTLY except name/help (pinned
    // here so the final target row can clone the same shape).
    use snort3::ips_options::ips_gid::GID_API;
    use snort3::ips_options::ips_rev::REV_API;
    assert_eq!(SID_API.max_per_rule, GID_API.max_per_rule);
    assert_eq!(SID_API.opt_type, GID_API.opt_type);
    assert_eq!(SID_API.ctor, GID_API.ctor);
    assert_eq!(SID_API.features, GID_API.features);
    assert_eq!(SID_API.size, GID_API.size);
    assert_eq!(SID_API.max_per_rule, REV_API.max_per_rule);
    assert_eq!(SID_API.opt_type, REV_API.opt_type);
    assert_eq!(SID_API.ctor, REV_API.ctor);
    // the name/help DO differ (the tie's only record-slot divergence)
    assert_ne!(SID_API.name, GID_API.name);
    assert_ne!(SID_API.help, GID_API.help);
    assert_ne!(SID_API.name, REV_API.name);
    assert_ne!(SID_API.help, REV_API.help);
}