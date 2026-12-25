// appid_ha helpers - ported from network_inspectors/appid/appid_ha.h

// Ground appid_ha.h:22-24 constants.
/// Ground h:25 `APPID_HA_MAX_FIELD_LEN 32`.
pub const APPID_HA_MAX_FIELD_LEN: usize = 32;

/// Ground h:28 `APPID_HA_SUFFIX_APPS`.
pub const APPID_HA_SUFFIX_APPS: &str = "apps";
/// Ground h:29 `APPID_HA_SUFFIX_HTTP`.
pub const APPID_HA_SUFFIX_HTTP: &str = "http";
/// Ground h:30 `APPID_HA_SUFFIX_TLS`.
pub const APPID_HA_SUFFIX_TLS: &str = "tls";

/// Ground h:32-42 `enum AppIdHAAppType`.
pub const APPID_HA_APP_SERVICE: u8 = 0;
pub const APPID_HA_APP_CLIENT: u8 = 1;
pub const APPID_HA_APP_PAYLOAD: u8 = 2;
pub const APPID_HA_APP_MISC: u8 = 3;
pub const APPID_HA_APP_REFERRED: u8 = 4;
pub const APPID_HA_APP_CLIENT_INFERRED_SERVICE: u8 = 5;
pub const APPID_HA_APP_PORT_SERVICE: u8 = 6;
pub const APPID_HA_APP_TP: u8 = 7;
pub const APPID_HA_APP_TP_PAYLOAD: u8 = 8;
pub const APPID_HA_APP_MAX: usize = 9;

/// Ground h:44-47 `struct AppIdSessionHAApps`.
#[derive(Clone, Debug, Default)]
pub struct AppIdSessionHAApps {
    /// Ground h:45 `uint16_t flags;`.
    pub flags: u16,
    /// Ground h:46 `AppId appId[APPID_HA_APP_MAX];`.
    pub app_id: [crate::network_inspectors::appid::application_ids::AppId; APPID_HA_APP_MAX],
}

/// Ground h:49-52 `struct AppIdSessionHAHttp`.
#[derive(Clone, Debug, Default)]
pub struct AppIdSessionHAHttp {
    /// Ground h:50 `char url[APPID_HA_MAX_FIELD_LEN];`.
    pub url: [u8; APPID_HA_MAX_FIELD_LEN],
    /// Ground h:51 `char host[APPID_HA_MAX_FIELD_LEN];`.
    pub host: [u8; APPID_HA_MAX_FIELD_LEN],
}

/// Ground h:54-56 `struct AppIdSessionHATlsHost`.
#[derive(Clone, Debug, Default)]
pub struct AppIdSessionHATlsHost {
    /// Ground h:55 `char tls_host[APPID_HA_MAX_FIELD_LEN];`.
    pub tls_host: [u8; APPID_HA_MAX_FIELD_LEN],
}

/// Ground h:58-62 `class AppIdHAAppsClient : public snort::FlowHAClient` — DOCUMENTED-DEFERRED (needs FlowHAClient base).
/// Ground h:64-68 `class AppIdHAHttpClient : public snort::FlowHAClient` — DOCUMENTED-DEFERRED.
/// Ground h:70-74 `class AppIdHATlsHostClient : public snort::FlowHAClient` — DOCUMENTED-DEFERRED.
/// Ground h:76+ `class AppIdHAMan` — DOCUMENTED-DEFERRED (needs FlowHAClient registration).

/// Stub struct kept for mod.rs compatibility.
pub struct AppIdHa;

impl AppIdHa {
    pub fn new() -> Self { Self }
}

