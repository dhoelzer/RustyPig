// appid_inspector helpers - ported from network_inspectors/appid/appid_inspector.h

/// Ground appid_inspector.h:35 `class AppIdInspector : public snort::Inspector`.
///
/// The port's Inspector base is a placeholder struct (framework/inspector.rs:123);
/// AppIdInspector does NOT inherit it. The inspector's configure/show/tinit/tterm/
/// tear_down/eval methods need Packet/SnortConfig/InspectorManager — DOCUMENTED-DEFERRED.
pub struct AppIdInspector {
    /// Ground h:64 `AppIdConfig* config = nullptr;`.
    pub config: Option<crate::network_inspectors::appid::appid_config::AppIdConfig>,
    /// Ground h:65 `AppIdContext ctxt;` — DOCUMENTED-DEFERRED (AppIdContext not ported).
    /// Ground h:66 `bool enable_shadow_traffic_requested = false;`.
    pub enable_shadow_traffic_requested: bool,
    // Ground h:68 `static unsigned cached_global_pub_id;` — DOCUMENTED-DEFERRED (needs DataBus pub_id registration).
    // Ground h:69 `static unsigned cached_shadowtraffic_pub_id;` — DOCUMENTED-DEFERRED.
}

impl AppIdInspector {
    /// Ground cc:39-41 `AppIdInspector(AppIdModule&)`.
    pub fn new() -> Self {
        Self {
            config: None,
            enable_shadow_traffic_requested: false,
        }
    }

    // Ground h:50 `AppIdContext& get_ctxt()` — DOCUMENTED-DEFERRED (AppIdContext not ported).

    /// Ground h:53 `const AppIdConfig& get_config() const`.
    pub fn get_config(&self) -> Option<&crate::network_inspectors::appid::appid_config::AppIdConfig> {
        self.config.as_ref()
    }

    /// Ground h:57 `void request_shadow_traffic(bool b)`.
    pub fn request_shadow_traffic(&mut self, b: bool) {
        self.enable_shadow_traffic_requested = b;
    }

    /// Ground h:60 `bool shadow_traffic_was_requested() const`.
    pub fn shadow_traffic_was_requested(&self) -> bool {
        self.enable_shadow_traffic_requested
    }

    // Ground cc:295-298 `static unsigned get_pub_id()` — DOCUMENTED-DEFERRED (needs DataBus registration).
    // Ground cc:300-303 `static unsigned get_shadowtraffic_pub_id()` — DOCUMENTED-DEFERRED.
}

// ============================================================================
// cc:351-:352 MOD_NAME / MOD_HELP — the appid inspector's BaseApi name/help
// slots. Values from appid_module.h:47-:48 (the appid inspector module's
// name/help strings; appid_inspector.cc has no local redefinition).
// ============================================================================

use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PT_INSPECTOR, PROBE_SIZEOF_INSPECT_API, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::decode_data::PROTO_BIT__ANY_IP;
use crate::framework::ips_option::IpsApiRecord;
use crate::framework::inspector::InspectorType;
use crate::ips_options::ips_appid_option::APPID_API;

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
// Record -> BaseApi bridges (Unit C). The ground walks the nin_* arrays as
// `const BaseApi*` heads — BaseApi is the prefix of every plugin api
// (base_api.h:72-:73 "so BaseApi must be the prefix (ie 1st member) of all
// plugin api"; struct body base_api.h:74-:86) — so each landed record needs
// a head face for PluginManager::load_plugins (plugin_manager.rs:311, which
// walks each api into register_plugin :910 and keys the plug map on
// api.name). The bridges copy the base-prefix slots only (base_api.h:76-:83:
// type/size/api_version/version/features/options/name/help); the record-
// specific seats (itype/proto_bits/fn-presence bools) stay on the record.
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix per file_inspect.rs:510-:514 — "BaseApi is the
/// record's prefix by construction of the C struct"). Slot map (the
/// appid_inspector_api base head, cc:345-:352): plugin_type=PT_INSPECTOR
/// (cc:345), size=the 152 probe pin (cc:346, never Rust size_of),
/// api_version=INSAPI_VERSION (cc:347), version (cc:348), features
/// (cc:349 PLUGIN_SO_RELOAD), name=MOD_NAME (cc:351), help=MOD_HELP
/// (cc:352). options: the ground seat is `const char* options`
/// (base_api.h:81) fed from API_OPTIONS (cc:350, a 0 constant); the Rust
/// record stores it as u32 (file_inspect.rs:492 `pub options: u32`), so the
/// head face maps it to None — the load walk never dereferences the C
/// string (register_plugin plugin_manager.rs:910-:963 reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:350 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// Bridge an IpsApiRecord to its BaseApi head (base_api.h:74-:86; the
/// IpsApi record's base prefix, ips_option.rs:653-:658 — "The IpsApi record
/// (ips_option.h :179-:195 over BaseApi base_api.h :74-:87)"). Slot map
/// (the appid_option_api base head, ips_appid_option.cc:255-:262):
/// plugin_type=PT_IPS_OPTION (cc:255), size=the 136 probe pin (cc:256),
/// api_version=IPSAPI_VERSION (cc:257), version (cc:258), features
/// (cc:259 API_RESERVED=0), name=s_name (cc:261), help=s_help (cc:262).
/// options: the ground seat `const char* options` (base_api.h:81) fed from
/// API_OPTIONS=0 (ips_appid_option.cc:260); the Rust record stores u32
/// (ips_option.rs:666), so the head face maps it to None (same cite as the
/// inspector bridge).
pub const fn ips_record_to_base_api(r: &IpsApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtIpsOption,
        size: r.size,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:260 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

// ============================================================================
// cc:375-:381 the nin_appid[] array as BaseApi faces. NIN_APPID_INSPECTOR
// is the cc:378 `&appid_inspector_api.base,` entry (the bridge of the
// landed APPID_INSPECTOR_API const, file above); NIN_APPID_OPTION is the
// cc:379 `ips_appid,` entry (extern const BaseApi*, cc:370 — landed as
// APPID_API, ips_appid_option.rs:454). Both are const-evaluated bridges
// (const fn field reads + `as u32` are const-legal on rustc 1.100; verified
// by probe). The cc:380 nullptr terminator rides the face lengths (the 19p
// IpsApiTable posture, ips_option.rs:683-:687).
// ============================================================================

/// cc:378 `&appid_inspector_api.base,` — the inspector head entry.
pub const NIN_APPID_INSPECTOR: BaseApi = inspector_record_to_base_api(&APPID_INSPECTOR_API);

/// cc:379 `ips_appid,` — the appids option head entry (APPID_API).
pub const NIN_APPID_OPTION: BaseApi = ips_record_to_base_api(&APPID_API);

/// 'static storage for the two heads: PluginManager stores the api pointer
/// long-term (plugin_manager.rs:962 `api as *const BaseApi as *const c_void`
/// into the plug map), so the load face must point at 'static storage, not
/// a call-local Vec (a stack Vec would dangle in the map).
static NIN_APPID_STORAGE: [BaseApi; 2] = [NIN_APPID_INSPECTOR, NIN_APPID_OPTION];

/// The load face: `&[&BaseApi]` in ground order (cc:378 inspector first,
/// cc:379 ips_appid second).
static NIN_APPID_REFS: [&'static BaseApi; 2] = [&NIN_APPID_STORAGE[0], &NIN_APPID_STORAGE[1]];

/// cc:375-:381 nin_appid[] as the loader consumes it — network_inspectors.cc:61
/// `PluginManager::load_plugins(nin_appid);`. Two real heads; the cc:380
/// nullptr terminator is implicit in the slice length (the 19p posture).
pub fn nin_appid_api_refs() -> &'static [&'static BaseApi] {
    &NIN_APPID_REFS
}

/// The value face of the cc:375-:381 array (the two heads by value, ground
/// order) — parity companion to the nin_appid count()/names() walk; the
/// loader rides nin_appid_api_refs() (the &'static face above).
pub fn nin_appid_base_apis() -> Vec<BaseApi> {
    vec![NIN_APPID_INSPECTOR, NIN_APPID_OPTION]
}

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
