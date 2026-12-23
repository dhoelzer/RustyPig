//! Row 19q parity twin — the FIRST BODY of the ips_options fleet campaign.
//! Row 19p landed the IpsApi record SEAM (the record type + the probe pins);
//! this row lands the first record INSTANCE: ground ips_options/ips_rem.cc
//! (109 L, md5 2ee058245d2bb6815e61cc40aa331d62) ported to
//! src/ips_options/ips_rem.rs — the REM_API record, the RemModule ctor
//! face, the s_params sentinel, and the export table.
//!
//! Posture: the landed faces are pinned here (the 19p twin pinned the seam
//! RECORD TYPE and reconstructed rem_api as a literal; this twin pins the
//! LANDED statics and the module ctor). The rem_ctor fn-pointer slot rides
//! the 19p PRESENCE-bool posture — the ground body `return nullptr;`
//! (cc:70-:73) dereferences NOTHING, so the IpsInfo carrier (ips_info.h)
//! stays deferred with the first body that consumes it.
//!
//! Test-carrying convention: the landed body module carries ZERO in-module
//! tests; the semantics ride this twin.

use snort3::framework::ips_option::{IpsApiRecord, RuleOptType};
use snort3::framework::module::ModuleVirt;
use snort3::framework::parameter::Type as PtType;
use snort3::ips_options::ips_rem::{
    mod_ctor, rem_ctor_present, REM_API, REM_S_HELP, REM_S_NAME, REM_S_PARAMS, RemModule,
    IPS_REM_API_TABLE, PLUGIN_SO_RELOAD,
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
    let rem = ground("ips_options/ips_rem.cc");

    // the name + help identity (cc:30, cc:44-:45)
    assert!(rem.contains("#define s_name \"rem\""));
    assert!(rem.contains("rule option to convey an arbitrary comment in the rule body"));

    // the s_params table (cc:36-:42): the positional `~` string row + the
    // PT_MAX sentinel
    assert!(rem.contains("static const Parameter s_params[]"));
    assert!(rem.contains("{ \"~\", Parameter::PT_STRING, nullptr, nullptr,"));
    assert!(rem.contains("{ nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }"));

    // the module class + the DETECT usage override (cc:47-:54)
    assert!(rem.contains("class RemModule : public Module"));
    assert!(rem.contains("Usage get_usage() const override"));
    assert!(rem.contains("return DETECT;"));

    // the nullptr-return option ctor (cc:70-:73, body on its own lines)
    assert!(rem.contains("static IpsOption* rem_ctor(Module*, IpsInfo&)"));
    assert!(rem.contains("return nullptr;"));

    // the record + the export table (cc:75-:108)
    assert!(rem.contains("static const IpsApi rem_api ="));
    assert!(rem.contains("OPT_TYPE_META,"));
    assert!(rem.contains("PROTO_BIT__NONE"));
    assert!(rem.contains("const BaseApi* ips_rem[]"));
}

// ---- the landed record: REM_API field-for-field vs the ground rem_api ----

#[test]
fn r02_landed_rem_api_record() {
    // The landed REM_API static (ips_rem.rs) IS the ground rem_api
    // (cc:75-:98) — pinned here against the real face, not a reconstruction.
    assert_eq!(REM_API.ptype, 3); // PT_IPS_OPTION (base_api.h:76)
    assert_eq!(REM_API.size, 136); // sizeof(IpsApi) probe pin (base_api.h:77)
    assert_eq!(REM_API.api_version, 1900548); // IPSAPI_VERSION (base_api.h:78)
    assert_eq!(REM_API.version, 0); // base_api.h:79
    assert_eq!(REM_API.features, PLUGIN_SO_RELOAD); // PLUGIN_SO_RELOAD (base_api.h:80)
    assert_eq!(REM_API.options, 0); // API_OPTIONS (base_api.h:81)
    assert_eq!(REM_API.name, REM_S_NAME); // s_name (base_api.h:82)
    assert_eq!(REM_API.help, REM_S_HELP); // s_help (base_api.h:83)
    assert_eq!(REM_API.opt_type, RuleOptType::OptTypeMeta as u32); // OPT_TYPE_META=2
    assert_eq!(REM_API.max_per_rule, 0); // no limit (ips_option.h:183)
    assert_eq!(REM_API.protos, 0); // PROTO_BIT__NONE (ips_option.h:184)
}

// ---- the landed record: the presence-bool pattern ----

#[test]
fn r03_landed_rem_api_presence() {
    // mod_ctor/mod_dtor/ctor SET; everything else nullptr at the pinned
    // posture (the 19p seam presence pattern, cc:84-:95).
    assert!(REM_API.mod_ctor && REM_API.mod_dtor); // cc:84-:85
    assert!(REM_API.ctor); // cc:93 rem_ctor (the nullptr-return face)
    assert!(!(REM_API.pinit || REM_API.pterm || REM_API.tinit || REM_API.tterm)); // cc:88-:91
    assert!(!REM_API.dtor); // cc:94
    assert!(!REM_API.verify); // cc:95
}

// ---- the landed s_params table ----

#[test]
fn r04_landed_s_params() {
    // cc:36-:42: the positional `~` string row + the PT_MAX sentinel.
    assert_eq!(REM_S_PARAMS.len(), 2);

    let row0 = &REM_S_PARAMS[0];
    assert_eq!(row0.name, Some("~")); // cc:38
    assert_eq!(row0.ptype, PtType::PtString); // cc:38 PT_STRING

    let sentinel = &REM_S_PARAMS[1];
    assert_eq!(sentinel.name, None); // cc:41 nullptr
    assert_eq!(sentinel.ptype, PtType::PtMax); // cc:41 PT_MAX
}

// ---- the landed module ctor face ----

#[test]
fn r05_landed_rem_module_ctor() {
    // cc:47-:54 `class RemModule : public Module` over
    // `Module(s_name, s_help, s_params)` (cc:49).
    let m = RemModule::new();
    let base = m.base();

    assert_eq!(base.get_name(), Some(REM_S_NAME)); // cc:49 s_name
    assert_eq!(base.get_help(), Some(REM_S_HELP)); // cc:49 s_help
    assert!(!base.is_list()); // cc:49 is_list defaults false
    // cc:49 s_params — pinned field-wise (Parameter carries no PartialEq)
    let landed = base.get_parameters().expect("params present");
    assert_eq!(landed.len(), REM_S_PARAMS.len());
    for (l, g) in landed.iter().zip(REM_S_PARAMS.iter()) {
        assert_eq!(l.name, g.name);
        assert_eq!(l.ptype as u32, g.ptype as u32);
        assert_eq!(l.deflt, g.deflt);
    }
    // the identity face: the ctor passed the same static table through
    assert!(landed.as_ptr() == REM_S_PARAMS.as_ptr());
}

// ---- the landed module usage override ----

#[test]
fn r06_landed_rem_module_usage() {
    // cc:51-:52 `Usage get_usage() const override { return DETECT; }` —
    // DETECT=3 (module.h:216 enum order, pinned at the 18d home).
    let m = RemModule::new();
    assert_eq!(m.get_usage(), 3);
}

// ---- the mod_ctor presence face + the option ctor nullptr face ----

#[test]
fn r07_ctor_faces() {
    // cc:60-:63 mod_ctor() returns a RemModule (the record's mod_ctor=true).
    let _module = mod_ctor();

    // cc:70-:73 rem_ctor returns nullptr — the option instance is absent;
    // the record slot rides ctor=true (the fn EXISTS), the nullptr face is
    // pinned here (the IpsInfo carrier stays deferred).
    assert!(rem_ctor_present());
}

// ---- the export table shape ----

#[test]
fn r08_export_table() {
    // cc:100-:108 the `const BaseApi* ips_rem[]` export — the 19p
    // IpsApiTable deviation: the trailing nullptr rides the slice length.
    assert_eq!(IPS_REM_API_TABLE.len(), 1);
    assert!(std::ptr::eq(IPS_REM_API_TABLE[0], &REM_API));
}

// ---- the record type identity (the seam REUSE face) ----

#[test]
fn r09_record_type_is_the_seam() {
    // The landed REM_API is the 19p seam IpsApiRecord (REUSE, not a new
    // type) — the field order is the seam's.
    let rec: &IpsApiRecord = &REM_API;
    assert_eq!(rec.name, "rem");
    assert_eq!(rec.opt_type, 2);
}