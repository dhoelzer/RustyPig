//! Row 19p parity twin — the ips_options campaign SEAM. This row lands the
//! IpsApi record seam (RuleOptType + PT_IPS_OPTION + the probe-pinned
//! IpsApiRecord over the BaseApi head) that all 61 src/ips_options/*.cc
//! bodies are built around; the bodies themselves ride later rows. The seam
//! had ZERO token presence in the repo before this row.
//!
//! Posture (the 18c record-seam precedent): fn-pointer slots ride PRESENCE
//! bools — the frozen vectors read nullptr-vs-set only, nothing calls through
//! a null slot — and the record `size` slot is a PROBE PIN
//! (IPSAPI_SIZEOF_IPS_API = 136), never Rust size_of, because the Rust record
//! carries its own (different) layout.
//!
//! The IpsInfo carrier (ips_info.h) is deliberately OUT of this row's scope:
//! it is the per-option instance carrier, not the seam record, and it lands
//! with the first body row that consumes it.
//!
//! Test-carrying convention: the landed seam module carries ZERO in-module
//! tests; the semantics ride this twin.

use snort3::framework::ips_option::{
    IPSAPI_SIZEOF_IPS_API, IPSAPI_VERSION, IpsApiRecord, PT_IPS_OPTION, RuleOptType,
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

// ---- the ground seam structure (content pins; the provenance face) ----

#[test]
fn p01_ground_seam_structure() {
    let ipso = ground("framework/ips_option.h");
    let base = ground("framework/base_api.h");
    let rem = ground("ips_options/ips_rem.cc");

    // ips_option.h seats
    assert!(ipso.contains("#define IPSAPI_VERSION ((BASE_API_VERSION << 16) | 4)"));
    assert!(ipso.contains("OPT_TYPE_LOGGING,"));
    assert!(ipso.contains("OPT_TYPE_DETECTION,"));
    assert!(ipso.contains("OPT_TYPE_META,"));
    assert!(ipso.contains("OPT_TYPE_MAX"));
    assert!(ipso.contains("struct IpsApi"));
    assert!(ipso.contains("BaseApi base;"));
    assert!(ipso.contains("RuleOptType type;"));

    // base_api.h seats
    assert!(base.contains("#define BASE_API_VERSION 29"));
    assert!(base.contains("PT_IPS_OPTION,"));
    assert!(base.contains("struct BaseApi"));

    // ips_rem.cc seats
    assert!(rem.contains("static const IpsApi rem_api ="));
    assert!(rem.contains("OPT_TYPE_META,"));
    assert!(rem.contains("PROTO_BIT__NONE"));
    assert!(rem.contains("#define s_name \"rem\""));
}

// ---- the Rust seam: RuleOptType ordinals ----

#[test]
fn p02_rule_opt_type_ordinals() {
    assert_eq!(RuleOptType::OptTypeLogging as u32, 0);
    assert_eq!(RuleOptType::OptTypeDetection as u32, 1);
    assert_eq!(RuleOptType::OptTypeMeta as u32, 2);
    assert_eq!(RuleOptType::OptTypeMax as u32, 3);
}

// ---- the Rust seam: PT_IPS_OPTION ----

#[test]
fn p03_plug_type_pin() {
    // base_api.h PlugType: PT_IPS_OPTION is the 4th arm (index 3).
    assert_eq!(PT_IPS_OPTION, 3);
}

// ---- the Rust seam: the probe pin ----

#[test]
fn p04_sizeof_probe_pin() {
    // ground probe (fe29cbe tree): sizeof(IpsApi)=136. Never size_of.
    assert_eq!(IPSAPI_SIZEOF_IPS_API, 136);
}

// ---- the Rust seam: IPSAPI_VERSION ----

#[test]
fn p05_ipsapi_version_pin() {
    // (BASE_API_VERSION << 16) | 4 = (29 << 16) | 4 = 1900548.
    assert_eq!(IPSAPI_VERSION, 1900548);
}

// ---- the representative record: the rem_api shape ----

#[test]
fn p06_rem_record_layout() {
    // The rem_api record (ips_rem.cc :75-:98) reproduced field-for-field.
    let rec = IpsApiRecord {
        ptype: PT_IPS_OPTION,            // base_api.h:76
        size: IPSAPI_SIZEOF_IPS_API,     // base_api.h:77 — probe pin 136
        api_version: IPSAPI_VERSION,     // base_api.h:78 — 1900548
        version: 0,                      // base_api.h:79
        features: 0x1,                   // base_api.h:80 — PLUGIN_SO_RELOAD
        options: 0,                      // base_api.h:81 — API_OPTIONS
        name: "rem",                     // base_api.h:82 — s_name
        help: "rule option to convey an arbitrary comment in the rule body",
        mod_ctor: true,                  // base_api.h:84 — mod_ctor()
        mod_dtor: true,                  // base_api.h:85 — mod_dtor()
        opt_type: RuleOptType::OptTypeMeta as u32, // ips_option.h:181 — META=2
        max_per_rule: 0,                 // ips_option.h:183 — no limit
        protos: 0,                       // ips_option.h:184 — PROTO_BIT__NONE
        pinit: false,
        pterm: false,
        tinit: false,
        tterm: false,
        ctor: true,                      // ips_option.h:190 — rem_ctor
        dtor: false,
        verify: false,
    };

    assert_eq!(rec.ptype, 3);
    assert_eq!(rec.size, 136);
    assert_eq!(rec.api_version, 1900548);
    assert_eq!(rec.version, 0);
    assert_eq!(rec.features, 1);
    assert_eq!(rec.options, 0);
    assert_eq!(rec.name, "rem");
    assert_eq!(
        rec.help,
        "rule option to convey an arbitrary comment in the rule body"
    );
    assert_eq!(rec.opt_type, 2);
    assert_eq!(rec.max_per_rule, 0);
    assert_eq!(rec.protos, 0);
}

// ---- the representative record: the presence-bool pattern ----

#[test]
fn p07_rem_record_presence() {
    // The rem_api presence pattern: mod_ctor/mod_dtor/ctor SET; the rest
    // nullptr at the pinned posture.
    let rec = IpsApiRecord {
        ptype: PT_IPS_OPTION,
        size: IPSAPI_SIZEOF_IPS_API,
        api_version: IPSAPI_VERSION,
        version: 0,
        features: 0x1,
        options: 0,
        name: "rem",
        help: "",
        mod_ctor: true,
        mod_dtor: true,
        opt_type: RuleOptType::OptTypeMeta as u32,
        max_per_rule: 0,
        protos: 0,
        pinit: false,
        pterm: false,
        tinit: false,
        tterm: false,
        ctor: true,
        dtor: false,
        verify: false,
    };

    assert!(rec.mod_ctor && rec.mod_dtor); // the module ctor/dtor pair
    assert!(rec.ctor);                      // the option ctor (rem_ctor)
    assert!(!(rec.pinit || rec.pterm || rec.tinit || rec.tterm));
    assert!(!rec.dtor);
    assert!(!rec.verify);
}