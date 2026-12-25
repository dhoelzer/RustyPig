// tp_appid_module_api data types parity test — C38.
use snort3::network_inspectors::appid::tp_appid_module_api::*;

#[test]
fn api_version() {
    // Ground tp_appid_module_api.h:31.
    assert_eq!(THIRD_PARTY_APPID_API_VERSION, 6);
}

#[test]
fn profiler_functions_default_null() {
    // Ground tp_appid_module_api.h:33-37 (default {}).
    let pf = TpAppidProfilerFunctions::default();
    assert!(pf.appid_malloc.is_none());
    assert!(pf.appid_free.is_none());
}

#[test]
fn third_party_config_defaults() {
    // Ground tp_appid_module_api.h:39-50 NSDMI.
    let cfg = ThirdPartyConfig::default();
    assert_eq!(cfg.chp_body_collection_max, 0);
    assert!(!cfg.ftp_userid_disabled);
    assert!(!cfg.chp_body_collection_disabled);
    assert!(!cfg.tp_allow_probes);
    assert!(cfg.tp_appid_config.is_empty());
    assert!(!cfg.tp_appid_stats_enable);
    assert!(!cfg.tp_appid_config_dump);
    assert!(cfg.tp_appid_profiler_functions.appid_malloc.is_none());
}

#[test]
fn third_party_config_field_set() {
    // Ground fields assignable.
    let mut cfg = ThirdPartyConfig::default();
    cfg.chp_body_collection_max = 4096;
    cfg.tp_allow_probes = true;
    cfg.tp_appid_config = "/path/to/tp.conf".to_string();
    assert_eq!(cfg.chp_body_collection_max, 4096);
    assert!(cfg.tp_allow_probes);
    assert_eq!(cfg.tp_appid_config, "/path/to/tp.conf");
}
