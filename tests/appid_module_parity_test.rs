// appid_module parity test — port of ground appid_module.h.
use snort3::network_inspectors::appid::appid_module::AppIdModule;

#[test]
fn module_new_defaults() {
    let m = AppIdModule::new();
    assert!(!m.get_appid_shadow_traffic_status());
    assert!(!m.log_eve_process_client_mappings);
    assert!(!m.log_alpn_service_mappings);
    assert!(!m.log_memory_and_pattern_count);
    assert!(!m.first_decrypted_packet_debug);
}

#[test]
fn module_shadow_traffic_setter() {
    let mut m = AppIdModule::new();
    m.set_appid_shadow_traffic_status(true);
    assert!(m.get_appid_shadow_traffic_status());
    m.set_appid_shadow_traffic_status(false);
    assert!(!m.get_appid_shadow_traffic_status());
}
