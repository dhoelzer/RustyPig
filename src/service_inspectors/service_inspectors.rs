// service_inspectors — ported from service_inspectors/service_inspectors.h (26 L / 1147 B, md5 42b1a8ff595a6d24b2da3c6003a857bb)
//                                                 + service_inspectors/service_inspectors.cc (110 L / 3400 B, md5 df38bf80d7cdaf93720bdb8e97483a21)
//
// FACES LANDED (row 942):
//   load_service_inspectors() function (h :23; cc :106-:109 — the service inspector loader)
//     The C face calls PluginManager::load_plugins with the service_inspectors array containing
//     sin_dns, sin_file, sin_http, sin_http2, sin_sip, sin_socks, plus many more under
//     STATIC_INSPECTORS; the Rust face is a no-op placeholder (the PluginManager is not yet
//     fully ported).
//
// DEVIATIONS (row 942):
//   - PluginManager::load_plugins (cc :108) not landed — the PluginManager is landed as a struct at
//     managers/plugin_manager.rs:4 but the load_plugins method is not yet implemented.
//   - sin_dns, sin_file, sin_http, sin_http2, sin_sip, sin_socks and the STATIC_INSPECTORS array
//     (cc :29-:58) not landed — the service inspector APIs are not yet exported from their respective
//     modules.

/// The service inspector loader (h :23 `void load_service_inspectors();`)
/// cc :106-:109 — the implementation
/// The C face calls `PluginManager::load_plugins` with the service_inspectors array;
/// the Rust face is a no-op placeholder (the PluginManager is not yet fully ported).
pub fn load_service_inspectors() {
    // cc :108 — PluginManager::load_plugins(service_inspectors);
    // no-op placeholder: the PluginManager and the service inspector APIs are not yet fully ported
}