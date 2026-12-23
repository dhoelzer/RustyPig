//! Row 19s parity twin — the THIRD body of the ips_options fleet campaign
//! and the second of the four-way 122-L tie. Row 19r landed the first
//! IpsInfo-CONSUMING body (ips_gid.cc); this row lands ground
//! ips_options/ips_rev.cc (122 L, md5 14ff677a5d6cb5f3e8f4c7deaee2f300)
//! ported to src/ips_options/ips_rev.rs — the REV_API record, the
//! RevModule ctor + set() write seat, the s_params sentinel, the export
//! table, AND the set_rev instantiator static (src/framework/
//! ips_option.rs, ground framework/ips_option.cc :146-:147) — the set_gid
//! twin.
//!
//! The row's headline pin (r09) is the SECOND behavioral pin of the
//! campaign: rev_ctor (cc:82-:87) writes through a constructed OtnHandle
//! and the sigInfo.rev mutation is observed — the ground raw-pointer write
//! (info.otn->sigInfo.rev) becomes a real RefCell borrow_mut + field write.
//! The set() calls ride the INHERENT RevModule::set UFCS form (the 19r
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
use snort3::ips_options::ips_rev::{
    mod_ctor, rev_ctor, IPS_REV_API_TABLE, REV_API, REV_S_HELP, REV_S_NAME, REV_S_PARAMS,
    RevModule, PLUGIN_SO_RELOAD,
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
    let rev = ground("ips_options/ips_rev.cc");

    // the name + help identity (cc:30, cc:44-:45)
    assert!(rev.contains("#define s_name \"rev\""));
    assert!(rev.contains("rule option to indicate current revision of signature"));

    // the s_params table (cc:36-:42): the positional `~` INT row + the
    // PT_MAX sentinel
    assert!(rev.contains("static const Parameter s_params[]"));
    assert!(rev.contains("{ \"~\", Parameter::PT_INT, \"1:max32\", nullptr,"));
    assert!(rev.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the module class + the DETECT usage override (cc:47-:54)
    assert!(rev.contains("class RevModule : public Module"));
    assert!(rev.contains("Usage get_usage() const override"));
    assert!(rev.contains("return DETECT;"));

    // the set() write seat (cc:60-:65)
    assert!(rev.contains("bool RevModule::set(const char*, Value& v, SnortConfig*)"));
    assert!(rev.contains("assert(v.is(\"~\"));"));
    assert!(rev.contains("rev = v.get_uint32();"));

    // the IpsInfo-CONSUMING option ctor (cc:82-:87)
    assert!(rev.contains("static IpsOption* rev_ctor(Module* p, IpsInfo& info)"));
    assert!(rev.contains("IpsOption::set_rev(info, m->rev);"));
    assert!(rev.contains("return nullptr;"));

    // the record + the export table (cc:89-:122)
    assert!(rev.contains("static const IpsApi rev_api ="));
    assert!(rev.contains("OPT_TYPE_META,"));
    assert!(rev.contains("PROTO_BIT__NONE"));
    assert!(rev.contains("const BaseApi* ips_rev[]"));
}

// ---- the landed record: REV_API field-for-field vs the ground rev_api ----

#[test]
fn r02_landed_rev_api_record() {
    // The landed REV_API static (ips_rev.rs) IS the ground rev_api
    // (cc:89-:112) — pinned here against the real face, not a reconstruction.
    assert_eq!(REV_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(REV_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(REV_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(REV_API.version, 0); // base_api.h:79
    assert_eq!(REV_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(REV_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(REV_API.name, REV_S_NAME); // s_name (base_api.h:82)
    assert_eq!(REV_API.help, REV_S_HELP); // s_help (base_api.h:83)
    assert_eq!(REV_API.opt_type, RuleOptType::OptTypeMeta as u32); // OPT_TYPE_META=2
    assert_eq!(REV_API.max_per_rule, 1); // cc:104 `1,` — one rev per rule
    assert_eq!(REV_API.protos, 0); // PROTO_BIT__NONE (ips_option.h:184)
}

// ---- the landed record: the presence-bool pattern ----

#[test]
fn r03_landed_rev_api_presence() {
    // mod_ctor/mod_dtor/ctor SET; everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:100-:111).
    assert!(REV_API.mod_ctor && REV_API.mod_dtor); // cc:100-:101
    assert!(REV_API.ctor); // cc:109 rev_ctor (the REAL write face)
    assert!(!(REV_API.pinit || REV_API.pterm || REV_API.tinit || REV_API.tterm)); // cc:105-:108
    assert!(!REV_API.dtor); // cc:110
    assert!(!REV_API.verify); // cc:111
}

// ---- the landed s_params table ----

#[test]
fn r04_landed_s_params() {
    // cc:36-:42: the positional `~` INT row + the PT_MAX sentinel.
    assert_eq!(REV_S_PARAMS.len(), 2);

    let row0 = &REV_S_PARAMS[0];
    assert_eq!(row0.name, Some("~")); // cc:38
    assert_eq!(row0.ptype, PtType::PtInt); // cc:38 PT_INT

    let sentinel = &REV_S_PARAMS[1];
    assert_eq!(sentinel.name, None); // cc:41 nullptr
    assert_eq!(sentinel.ptype, PtType::PtMax); // cc:41 PT_MAX
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_rev_module_ctor() {
    // cc:47-:54 `class RevModule : public Module` over
    // `Module(s_name, s_help, s_params)` (cc:50); cc:57 `rev = 0` default.
    let m = RevModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(REV_S_NAME)); // cc:50 s_name
    assert_eq!(base.get_help(), Some(REV_S_HELP)); // cc:50 s_help
    assert!(!base.is_list()); // cc:50 is_list defaults false
    assert_eq!(m.rev, 0); // cc:57 `uint32_t rev = 0;`
    // cc:50 s_params — pinned field-wise (Parameter carries no PartialEq)
    let landed = base.get_parameters().expect("params present");
    assert_eq!(landed.len(), REV_S_PARAMS.len());
    for (l, g) in landed.iter().zip(REV_S_PARAMS.iter()) {
        assert_eq!(l.name, g.name);
        assert_eq!(l.ptype as u32, g.ptype as u32);
        assert_eq!(l.deflt, g.deflt);
    }
    // the identity face: the ctor passed the same static table through
    assert!(landed.as_ptr() == REV_S_PARAMS.as_ptr());
}

// ---- the landed module usage override ----

#[test]
fn r06_landed_rev_module_usage() {
    // cc:53-:54 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = RevModule::new();
    assert_eq!(m.get_usage(), 3);
}

// ---- the set() write seat (cc:60-:65) — the module-level behavioral pin ----

#[test]
fn r07_landed_rev_module_set() {
    // cc:60-:65 `bool RevModule::set(const char*, Value& v, SnortConfig*)
    // { assert(v.is("~")); rev = v.get_uint32(); return true; }`.
    let mut m = RevModule::new();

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
    assert!(RevModule::set(&mut m, "~", &mut v)); // cc:64 `return true;`
    assert_eq!(m.rev, 4294967295); // cc:63 `rev = v.get_uint32();`
}

// ---- THE HEADLINE PIN: rev_ctor -> set_rev -> sigInfo.rev write (cc:82-:87) ----

#[test]
fn r08_landed_rev_ctor_writes_siginfo() {
    // cc:82-:87 `static IpsOption* rev_ctor(Module* p, IpsInfo& info)` —
    // the IpsInfo-CONSUMING ctor (the 19r gid_ctor twin). The ground body
    // casts p to RevModule*, calls IpsOption::set_rev(info, m->rev)
    // (framework/ips_option.cc :146-:147 `info.otn->sigInfo.rev = rev;`),
    // then `return nullptr;` (cc:86).
    //
    // Set the module's rev seat first (the set() face), then drive rev_ctor
    // through a constructed OtnHandle and observe the sigInfo.rev mutation
    // — the ground raw-pointer write becomes a real RefCell borrow_mut.
    let mut m = RevModule::new();
    static TILDE: Parameter =
        Parameter { name: Some("~"), ptype: PtType::PtInt, deflt: None };
    let mut v = Value::from_u64(1337);
    v.set_param(&TILDE);
    assert!(RevModule::set(&mut m, "~", &mut v));
    assert_eq!(m.rev, 1337);

    // a fresh otn carries the rev=0 default seat (treenodes.rs :71)
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    assert_eq!(otn.borrow().sigInfo.rev, 0);
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT); // the gid seat untouched

    let info = IpsInfo::new(otn.clone(), None);

    // THE WRITE: rev_ctor drives set_rev through the carrier
    let opt = rev_ctor(&m, &info);
    // cc:86 `return nullptr;` — the option INSTANCE is absent (META writer)
    assert!(opt.is_none());
    // cc:85 -> ips_option.cc:147 `info.otn->sigInfo.rev = rev;` — OBSERVED
    assert_eq!(otn.borrow().sigInfo.rev, 1337);
    // the rev write did NOT disturb the gid seat (the set_gid face is
    // independent — the two statics write DIFFERENT SigInfo fields)
    assert_eq!(otn.borrow().sigInfo.gid, GID_DEFAULT);
}

// ---- the set_rev instantiator static face (ips_option.cc :146-:147) ----

#[test]
fn r09_set_rev_instantiator_static() {
    // The landed IpsOption::set_rev static (framework/ips_option.rs) is the
    // ground ips_option.cc :146-:147 body. Drive it directly over a carrier
    // and observe the sigInfo.rev write (the friend-write face).
    let otn: snort3::detection::treenodes::OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let info = IpsInfo::new(otn.clone(), None);

    assert_eq!(otn.borrow().sigInfo.rev, 0); // pre-write = 0 (treenodes.rs :71)
    IpsOption::set_rev(&info, 42); // cc:146-:147
    assert_eq!(otn.borrow().sigInfo.rev, 42); // cc:147 `= rev;`

    // the ground body is a one-line write; the landed face matches the
    // ips_option.cc provenance
    let opt_cc = ground("framework/ips_option.cc");
    assert!(opt_cc.contains("void IpsOption::set_rev(const IpsInfo& info, uint32_t rev)"));
    assert!(opt_cc.contains("{ info.otn->sigInfo.rev = rev; }"));
}

// ---- the mod_ctor presence face ----

#[test]
fn r10_ctor_faces() {
    // cc:71-:74 mod_ctor() returns a RevModule (the record's mod_ctor=true).
    let _module = mod_ctor();
    // the record slot rides ctor=true (the fn EXISTS with a real body)
    assert!(REV_API.ctor);
}

// ---- the export table shape ----

#[test]
fn r11_export_table() {
    // cc:114-:122 the `const BaseApi* ips_rev[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_REV_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_REV_API_TABLE[0], &REV_API));
}

// ---- the record type identity (the seam REUSE face) ----

#[test]
fn r12_record_type_is_the_seam() {
    // The landed REV_API is the 19p seam IpsApiRecord (REUSE, not a new
    // type) — the field order is the seam's.
    let rec: &IpsApiRecord = &REV_API;
    assert_eq!(rec.name, "rev");
    assert_eq!(rec.opt_type, 2);
}

// ---- the record-slot identity vs the 19r gid record (the tie face) ----

#[test]
fn r13_rev_record_matches_the_gid_tie() {
    // The four-way 122-L tie (gid/rev/sid/target) shares ONE record shape:
    // max_per_rule=1, OPT_TYPE_META, ctor=true. The rev record's slots
    // match the 19r gid record's EXACTLY except name/help (pinned here so
    // a future sid/target row can clone the same shape).
    use snort3::ips_options::ips_gid::GID_API;
    assert_eq!(REV_API.max_per_rule, GID_API.max_per_rule);
    assert_eq!(REV_API.opt_type, GID_API.opt_type);
    assert_eq!(REV_API.ctor, GID_API.ctor);
    assert_eq!(REV_API.features, GID_API.features);
    assert_eq!(REV_API.size, GID_API.size);
    // the name/help DO differ (the tie's only record-slot divergence)
    assert_ne!(REV_API.name, GID_API.name);
    assert_ne!(REV_API.help, GID_API.help);
}