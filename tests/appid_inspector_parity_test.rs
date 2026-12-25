// appid_inspector parity test — port of ground appid_inspector.h.
use snort3::network_inspectors::appid::appid_inspector::AppIdInspector;

#[test]
fn inspector_new_defaults() {
    let insp = AppIdInspector::new();
    assert!(insp.config.is_none(), "h:64 default nullptr");
    assert!(!insp.shadow_traffic_was_requested(), "h:66 default false");
}

#[test]
fn inspector_request_shadow_traffic() {
    let mut insp = AppIdInspector::new();
    assert!(!insp.shadow_traffic_was_requested());
    insp.request_shadow_traffic(true);
    assert!(insp.shadow_traffic_was_requested());
    insp.request_shadow_traffic(false);
    assert!(!insp.shadow_traffic_was_requested());
}

#[test]
fn inspector_get_config_none() {
    let insp = AppIdInspector::new();
    assert!(insp.get_config().is_none(), "config not set yet");
}
