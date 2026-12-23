//! Row 19r parity twin — the SECOND body of the ips_options fleet campaign
//! and the FIRST body that CONSUMES IpsInfo. Row 19q landed the first body
//! (ips_rem.cc, the nullptr-return face); this row lands ground
//! ips_options/ips_gid.cc (122 L, md5 6298885eb09913eb35091688318fd987)
//! ported to src/ips_options/ips_gid.rs — the GID_API record, the
//! GidModule ctor + set() write seat, the s_params sentinel, the export
//! table, AND the two faces 19q deferred with "the first body that
//! consumes it":
//!   * the IpsInfo carrier (src/framework/ips_info.rs, ground
//!     framework/ips_info.h :33-:44) — the per-instantiation otn/sc seat;
//!   * the IpsOption::set_gid instantiator static (src/framework/ips_option.rs,
//!     ground framework/ips_option.cc :140-:141) — `info.otn->sigInfo.gid =
//!     gid;`, the ground friend-write face.
//!
//! The row's headline pin (r08) is the CAMPAIGN'S FIRST BEHAVIORAL pin:
//! gid_ctor (cc:82-:87) writes through a constructed OtnHandle and the
//! sigInfo.gid mutation is observed — the ground raw-pointer write
//! (info.otn->sigInfo.gid) becomes a real RefCell borrow_mut + field write.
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
use snort3::ips_options::ips_gid::{
    gid_ctor, mod_ctor, GID_API, GID_S_HELP, GID_S_NAME, GID_S_PARAMS, GidModule,
    IPS_GID_API_TABLE, PLUGIN_SO_RELOAD,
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
    let gid = ground("ips_options/ips_gid.cc");

    // the name + help identity (cc:30, cc:44-:45)
    assert!(gid.contains("#define s_name \"gid\""));
    assert!(gid.contains("rule option specifying rule generator"));

    // the s_params table (cc:36-:42): the positional `~` INT row + the
    // PT_MAX sentinel
    assert!(gid.contains("static const Parameter s_params[]"));
    assert!(gid.contains("{ \"~\", Parameter::PT_INT, \"1:8129\", nullptr,"));
    assert!(gid.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the module class + the DETECT usage override (cc:47-:54)
    assert!(gid.contains("class GidModule : public Module"));
    assert!(gid.contains("Usage get_usage() const override"));
    assert!(gid.contains("return DETECT;"));

    // the set() write seat (cc:60-:65)
    assert!(gid.contains("bool GidModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(gid.contains("assert(v.is(\"~\"));"));
    assert!(gid.contains("gid = v.get_uint32();"));

    // the IpsInfo-CONSUMING option ctor (cc:82-:87)
    assert!(gid.contains("static IpsOption* gid_ctor(Module* p, IpsInfo& info)"));
    assert!(gid.contains("IpsOption::set_gid(info, m->gid);"));
    assert!(gid.contains("return nullptr;"));

    // the record + the export table (cc:89-:122)
    assert!(gid.contains("static const IpsApi gid_api ="));
    assert!(gid.contains("OPT_TYPE_META,"));
    assert!(gid.contains("PROTO_BIT__NONE"));
    assert!(gid.contains("const BaseApi* ips_gid[]"));
}

// ---- the IpsInfo carrier face (ground ips_info.h) ----

#[test]
fn r02_ips_info_carrier() {
    // ground framework/ips_info.h :33-:44 — the otn/sc carrier.
    let info_h = ground("framework/ips_info.h");
    assert!(info_h.contains("struct IpsInfo"));
    assert!(info_h.contains("OptTreeNode* otn;"));
    assert!(info_h.contains("snort::SnortConfig* sc;"));
    assert!(info_h.contains("friend class snort::IpsOption;"));

    // the landed carrier constructs over the owned handle + the Option sc
    // seat (the never-read face rides Option; cc:36-:37 ctor posture).
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn.clone(), None);
    // the otn seat is the handle we passed (Rc identity, not a copy)
    assert!(std::ptr::eq(Rc::as_ptr(&info.otn), Rc::as_ptr(&otn)));
    assert!(info.sc.is_none());
}

// ---- the landed record: GID_API field-for-field vs the ground gid_api ----

#[test]
fn r03_landed_gid_api_record() {
    // The landed GID_API static (ips_gid.rs) IS the ground gid_api
    // (cc:89-:112) — pinned here against the real face, not a reconstruction.
    assert_eq!(GID_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(GID_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(GID_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(GID_API.version, 0); // base_api.h:79
    assert_eq!(GID_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(GID_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(GID_API.name, GID_S_NAME); // s_name (base_api.h:82)
    assert_eq!(GID_API.help, GID_S_HELP); // s_help (base_api.h:83)
    assert_eq!(GID_API.opt_type, RuleOptType::OptTypeMeta as u32); // OPT_TYPE_META=2
    assert_eq!(GID_API.max_per_rule, 1); // cc:104 `1,` — one gid per rule (rem was 0)
    assert_eq!(GID_API.protos, 0); // PROTO_BIT__NONE (ips_option.h:184)
}

// ---- the landed record: the presence-bool pattern ----

#[test]
fn r04_landed_gid_api_presence() {
    // mod_ctor/mod_dtor/ctor SET; everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:100-:111).
    assert!(GID_API.mod_ctor && GID_API.mod_dtor); // cc:100-:101
    assert!(GID_API.ctor); // cc:109 gid_ctor (the REAL write face)
    assert!(!(GID_API.pinit || GID_API.pterm || GID_API.tinit || GID_API.tterm)); // cc:105-:108
    assert!(!GID_API.dtor); // cc:110
    assert!(!GID_API.verify); // cc:111
}

// ---- the landed s_params table ----

#[test]
fn r05_landed_s_params() {
    // cc:36-:42: the positional `~` INT row + the PT_MAX sentinel.
    assert_eq!(GID_S_PARAMS.len(), 2);

    let row0 = &GID_S_PARAMS[0];
    assert_eq!(row0.name, Some("~")); // cc:38
    assert_eq!(row0.ptype, PtType::PtInt); // cc:38 PT_INT

    let sentinel = &GID_S_PARAMS[1];
    assert_eq!(sentinel.name, None); // cc:41 nullptr
    assert_eq!(sentinel.ptype, PtType::PtMax); // cc:41 PT_MAX
}

// ---- the landed module ctor face ----

#[test]
fn r06_landed_gid_module_ctor() {
    // cc:47-:54 `class GidModule : public Module` over
    // `Module(s_name, s_help, s_params)` (cc:50); cc:57 `gid = 0` default.
    let m = GidModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(GID_S_NAME)); // cc:50 s_name
    assert_eq!(base.get_help(), Some(GID_S_HELP)); // cc:50 s_help
    assert!(!base.is_list()); // cc:50 is_list defaults false
    assert_eq!(m.gid, 0); // cc:57 `uint32_t gid = 0;`
    // cc:50 s_params — pinned field-wise (Parameter carries no PartialEq)
    let landed = base.get_parameters().expect("params present");
    assert_eq!(landed.len(), GID_S_PARAMS.len());
    for (l, g) in landed.iter().zip(GID_S_PARAMS.iter()) {
        assert_eq!(l.name, g.name);
        assert_eq!(l.ptype as u32, g.ptype as u32);
        assert_eq!(l.deflt, g.deflt);
    }
    // the identity face: the ctor passed the same static table through
    assert!(landed.as_ptr() == GID_S_PARAMS.as_ptr());
}

// ---- the landed module usage override ----

#[test]
fn r07_landed_gid_module_usage() {
    // cc:53-:54 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = GidModule::new();
    assert_eq!(m.get_usage(), 3);
}

// ---- the set() write seat (cc:60-:65) — the module-level behavioral pin ----

#[test]
fn r08_landed_gid_module_set() {
    // cc:60-:65 `bool GidModule::set(const char*, Value& v, SnortConfig*)
    // { assert(v.is("~")); gid = v.get_uint32(); return true; }`.
    let mut m = GidModule::new();

    // bind the `~` INT parameter onto the Value (the C v.set(&pp) posture,
    // flog_parity_test.rs :297 precedent — a local static rides the
    // &'static Parameter face set_param needs)
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtInt, deflt: None };
    let mut v = Value::from_u64(8129); // cc:38 range upper bound
    v.set_param(&TILDE);
    assert!(v.is("~")); // cc:62 assert(v.is("~"))

    assert!(GidModule::set(&mut m, "~", &mut v)); // cc:64 `return true;`
    assert_eq!(m.gid, 8129); // cc:63 `gid = v.get_uint32();`
}

// ---- THE HEADLINE PIN: gid_ctor -> set_gid -> sigInfo.gid write (cc:82-:87) ----

#[test]
fn r09_landed_gid_ctor_writes_siginfo() {
    // cc:82-:87 `static IpsOption* gid_ctor(Module* p, IpsInfo& info)` —
    // the FIRST IpsInfo-CONSUMING ctor of the campaign. The ground body
    // casts p to GidModule*, calls IpsOption::set_gid(info, m->gid)
    // (framework/ips_option.cc :140-:141 `info.otn->sigInfo.gid = gid;`),
    // then `return nullptr;` (cc:86).
    //
    // Set the module's gid seat first (the set() face), then drive gid_ctor
    // through a constructed OtnHandle and observe the sigInfo.gid mutation
    // — the ground raw-pointer write becomes a real RefCell borrow_mut.
    let mut m = GidModule::new();
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtInt, deflt: None };
    let mut v = Value::from_u64(1337);
    v.set_param(&TILDE);
    assert!(GidModule::set(&mut m, "~", &mut v));
    assert_eq!(m.gid, 1337);

    // a fresh otn carries the GID_DEFAULT=1 seat (treenodes.rs :69)
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT);
    assert_eq!(GID_DEFAULT, 1); // rules.h:33 `#define GID_DEFAULT 1`

    let info = IpsInfo::new(otn.clone(), None);

    // THE WRITE: gid_ctor drives set_gid through the carrier
    let opt = gid_ctor(&m, &info);
    // cc:86 `return nullptr;` — the option INSTANCE is absent (META writer)
    assert!(opt.is_none());
    // cc:85 -> ips_option.cc:141 `info.otn->sigInfo.gid = gid;` — OBSERVED
    assert_eq!(otn.borrow().sigInfo.gid, 1337);
    // the sigInfo write did NOT disturb the GID_DEFAULT seat elsewhere
    assert_eq!(GID_DEFAULT, 1);
}

// ---- the set_gid instantiator static face (ips_option.cc :140-:141) ----

#[test]
fn r10_set_gid_instantiator_static() {
    // The landed IpsOption::set_gid static (framework/ips_option.rs) is the
    // ground ips_option.cc :140-:141 body. Drive it directly over a carrier
    // and observe the sigInfo.gid write (the friend-write face).
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn.clone(), None);

    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT); // pre-write = 1
    IpsOption::set_gid(&info, 42); // cc:140-:141
    assert_eq!(otn.borrow().sigInfo.gid, 42); // cc:141 `= gid;`

    // the ground body is a one-line write; the landed face matches the
    // ips_option.cc provenance
    let opt_cc = ground("framework/ips_option.cc");
    assert!(opt_cc.contains("void IpsOption::set_gid(const IpsInfo& info, uint32_t gid)"));
    assert!(opt_cc.contains("{ info.otn->sigInfo.gid = gid; }"));
}

// ---- the mod_ctor presence face ----

#[test]
fn r11_ctor_faces() {
    // cc:71-:74 mod_ctor() returns a GidModule (the record's mod_ctor=true).
    let _module = mod_ctor();
    // the record slot rides ctor=true (the fn EXISTS with a real body)
    assert!(GID_API.ctor);
}

// ---- the export table shape ----

#[test]
fn r12_export_table() {
    // cc:114-:122 the `const BaseApi* ips_gid[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_GID_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_GID_API_TABLE[0], &GID_API));
}

// ---- the record type identity (the seam REUSE face) ----

#[test]
fn r13_record_type_is_the_seam() {
    // The landed GID_API is the 19p seam IpsApiRecord (REUSE, not a new
    // type) — the field order is the seam's.
    let rec: &IpsApiRecord = &GID_API;
    assert_eq!(rec.name, "gid");
    assert_eq!(rec.opt_type, 2);
}