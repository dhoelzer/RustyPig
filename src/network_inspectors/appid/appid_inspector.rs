// appid_inspector helpers - ported from network_inspectors/appid/appid_inspector.h

pub struct AppidInspector {
    // Stub: C integration point.
}

impl AppidInspector {
    pub fn new() -> Self {
        Self {}
    }
}

// ============================================================================
// cc:351-:352 MOD_NAME / MOD_HELP — the appid inspector's BaseApi name/help
// slots. Values from appid_module.h:47-:48 (the appid inspector module's
// name/help strings; appid_inspector.cc has no local redefinition).
// ============================================================================

use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API, InspectApiRecord,
};
use crate::framework::base_api::PLUGIN_SO_RELOAD;
use crate::framework::decode_data::PROTO_BIT__ANY_IP;
use crate::framework::inspector::InspectorType;

/// appid_module.h:47 `#define MOD_NAME "appid"` — the cc:351 name slot of
/// the appid_inspector_api BaseApi head (cc:342-:368) and the nin_appid[0]
/// walk name (cc:378 `&appid_inspector_api.base`).
pub const APPID_INSPECTOR_NAME: &str = "appid";

/// appid_module.h:48 `#define MOD_HELP "application and service
/// identification"` — the cc:352 help slot of the BaseApi head.
pub const APPID_INSPECTOR_HELP: &str = "application and service identification";

// ============================================================================
// cc:342-:368 `const InspectApi appid_inspector_api` — the const-record pin
// (the port_scan SP_API precedent, port_scan.rs :78-:99). Base-head slots:
// PT_INSPECTOR (cc:345), sizeof(InspectApi) probe pin 152 (cc:346, NEVER
// Rust size_of), INSAPI_VERSION (cc:347), version 0 (cc:348),
// PLUGIN_SO_RELOAD (cc:349 — the ground spells PLUGIN_SO_RELOAD at the
// features seat here, unlike the ips_appid option record's API_RESERVED),
// API_OPTIONS (cc:350), MOD_NAME (cc:351), MOD_HELP (cc:352), mod_ctor /
// mod_dtor (cc:353-:354 — BaseApi module slots, no Rust counterpart on the
// landed InspectApiRecord; the record's ctor/dtor bools below pin their
// liveness). InspectApi-specific slots: itype=IT_CONTROL (cc:356,
// inspector.h :252 = 5), proto_bits=PROTO_BIT__ANY_IP (cc:357),
// buffers/service null (cc:358-:359), pinit/pterm/tinit/tterm live
// (cc:360-:363), ctor/dtor live (cc:364-:365), ssn/reset null (cc:366-:367).
// ============================================================================

pub const APPID_INSPECTOR_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR,                      // cc:345 `PT_INSPECTOR,`
    size: PROBE_SIZEOF_INSPECT_API,           // cc:346 `sizeof(InspectApi),` — probe pin 152
    api_version: INSAPI_VERSION,              // cc:347 `INSAPI_VERSION,`
    version: 0,                               // cc:348 `0,`
    features: PLUGIN_SO_RELOAD,               // cc:349 `PLUGIN_SO_RELOAD,`
    options: API_OPTIONS,                     // cc:350 `API_OPTIONS,`
    name: APPID_INSPECTOR_NAME,               // cc:351 `MOD_NAME,` — "appid"
    help: APPID_INSPECTOR_HELP,               // cc:352 `MOD_HELP,`
    itype: InspectorType::Control as u32,     // cc:356 `IT_CONTROL,` = 5 (inspector.h :252)
    proto_bits: PROTO_BIT__ANY_IP,            // cc:357 `PROTO_BIT__ANY_IP,`
    buffers: None,                            // cc:358 `nullptr, // buffers`
    service: "",                              // cc:359 `nullptr, // service` (empty-str stand-in, file_log.rs posture)
    pinit: true,                              // cc:360 `appid_inspector_pinit,` (cc:299)
    pterm: true,                              // cc:361 `appid_inspector_pterm,` (cc:307)
    tinit: true,                              // cc:362 `appid_inspector_tinit,` (cc:314)
    tterm: true,                              // cc:363 `appid_inspector_tterm,` (cc:321)
    ctor: true,                               // cc:364 `appid_inspector_ctor,` (cc:331)
    dtor: true,                               // cc:365 `appid_inspector_dtor,` (cc:337)
    ssn: false,                               // cc:366 `nullptr, // ssn`
    reset: false,                             // cc:367 `nullptr  // reset`
};

// ============================================================================
// cc:370-:382 the nin_appid[] plugin array + the ips_appid extern. cc:370
// `extern const BaseApi* ips_appid;` — the appids option's export, ALREADY
// landed as IPS_APPID_API_TABLE (ips_appid_option.rs :485; the record the
// cc:379 entry points at). Under `#ifdef BUILDING_SO` the ground exports
// `SO_PUBLIC const BaseApi* snort_plugins[]` (cc:373); otherwise
// `const BaseApi* nin_appid[]` (cc:375) — same body either way:
// `{ &appid_inspector_api.base, ips_appid, nullptr }` (cc:377-:381). The
// ground's load leg: network_inspectors.cc :61
// `PluginManager::load_plugins(nin_appid);`. The landed twin mirrors
// nin_port_scan (port_scan.rs :108-:121): the count and the name walk, with
// the TWO real entries and the null terminator.
// ============================================================================

pub mod nin_appid {
    use super::APPID_INSPECTOR_API;
    use crate::ips_options::ips_appid_option::APPID_S_NAME;

    /// cc:375-:382 — the null-terminated list length the walk counts: 2
    /// real entries (the inspector head cc:378 + ips_appid cc:379) + the
    /// nullptr terminator (cc:380) == 3.
    pub fn count() -> usize {
        3
    }

    /// cc:375-:382 — the name walk: `[0]=appid (the inspector BaseApi head,
    /// cc:378) [1]=appids (the ips_appid option, cc:379 — APPID_S_NAME,
    /// ips_appid_option.rs :46) [2]=nullptr`.
    pub fn names() -> [Option<&'static str>; 3] {
        [
            Some(APPID_INSPECTOR_API.name), // cc:378 `&appid_inspector_api.base,` — MOD_NAME "appid"
            Some(APPID_S_NAME),             // cc:379 `ips_appid,` — s_name "appids"
            None,                           // cc:380 `nullptr`
        ]
    }
}
