// appid_ha parity test — port of ground appid_ha.h constants + data structures.
use snort3::network_inspectors::appid::appid_ha::{
    APPID_HA_MAX_FIELD_LEN, APPID_HA_SUFFIX_APPS, APPID_HA_SUFFIX_HTTP, APPID_HA_SUFFIX_TLS,
    APPID_HA_APP_SERVICE, APPID_HA_APP_CLIENT, APPID_HA_APP_MAX,
    AppIdSessionHAApps, AppIdSessionHAHttp, AppIdSessionHATlsHost,
};

#[test]
fn ha_constants() {
    assert_eq!(APPID_HA_MAX_FIELD_LEN, 32);
    assert_eq!(APPID_HA_SUFFIX_APPS, "apps");
    assert_eq!(APPID_HA_SUFFIX_HTTP, "http");
    assert_eq!(APPID_HA_SUFFIX_TLS, "tls");
    assert_eq!(APPID_HA_APP_SERVICE, 0);
    assert_eq!(APPID_HA_APP_CLIENT, 1);
    assert_eq!(APPID_HA_APP_MAX, 9);
}

#[test]
fn ha_apps_default() {
    let apps = AppIdSessionHAApps::default();
    assert_eq!(apps.flags, 0);
    assert_eq!(apps.app_id.len(), APPID_HA_APP_MAX);
    assert!(apps.app_id.iter().all(|&id| id == 0));
}

#[test]
fn ha_http_default() {
    let http = AppIdSessionHAHttp::default();
    assert_eq!(http.url.len(), APPID_HA_MAX_FIELD_LEN);
    assert_eq!(http.host.len(), APPID_HA_MAX_FIELD_LEN);
}

#[test]
fn ha_tls_host_default() {
    let tls = AppIdSessionHATlsHost::default();
    assert_eq!(tls.tls_host.len(), APPID_HA_MAX_FIELD_LEN);
}
