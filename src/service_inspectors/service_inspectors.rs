// service_inspectors — ported from service_inspectors/service_inspectors.h (26 L / 1147 B, md5 42b1a8ff595a6d24b2da3c6003a857bb)
//                                                 + service_inspectors/service_inspectors.cc (110 L / 3400 B, md5 df38bf80d7cdaf93720bdb8e97483a21)
//
// FACES LANDED (row 942; P3a wires the loader; P3b adds the sin_http leg; P3c adds the sin_sip + sin_socks legs; P3e adds the sin_file leg):
//   load_service_inspectors() function (h :23; cc :85-:109 — the service inspector loader)
//     The C face calls PluginManager::load_plugins with the service_inspectors array containing
//     sin_dns, sin_file, sin_http, sin_http2, sin_sip, sin_socks, plus many more under
//     STATIC_INSPECTORS; the Rust face now registers the SIX landed seats (sin_dns, P3a;
//     sin_file, P3e; sin_http, P3b; sin_http2, P3d; sin_sip, P3c; sin_socks, P3c) and
//     mirrors the (empty) STATIC_INSPECTORS array call (cc :87).
//
// DEVIATIONS (row 942, P3a+P3b+P3c+P3d+P3e update):
//   - PluginManager::load_plugins (cc :87-:94) IS LANDED (plugin_manager.rs:311) — the cc :108
//     call now goes through. The boot call site rides spine_world.rs load_plugins (the
//     snort.cc :139 -> plugin_manager.cc :621 leg).
//   - Of the six cc :89-:94 extern seats, ALL SIX have a landed BaseApi face: sin_dns
//     (dns_api.rs, P3a), sin_file (file_api/file_log.rs sin_file(), P3e — the
//     file_log.cc:324-:329 face over the two EXISTING records FL_API + SIN_FILE_FLOW
//     file_inspect.rs:515), sin_http (http_inspect/http_api.rs, P3b — the InspectApiRecord
//     + bridge + 'static + accessor pattern; the ~28 ips_http_* keyword faces of the
//     ground sin_http[] array land with a later unit), sin_http2 (http2_inspect/http2_api.rs,
//     P3d — the http2_api.cc:88-:98 face, main head only; the ips_http2_frame_header/frame_data
//     keyword faces land with a later unit), sin_sip (sip/sip_api.rs, P3c — sip.cc:325-:352
//     record + :361- face, main head only; the 4 ips_sip_* keyword faces land with a later
//     unit) and sin_socks (socks/socks_api.rs, P3c — socks.cc:1668-:1695 record + :1716-
//     face, main head only; the 6 ips_socks_* keyword faces land with a later unit). The
//     STATIC_INSPECTORS legs (cc :96-:108) are ground-measured-OFF (the 19p posture —
//     service_inspectors.cc:65-:83 folds to an empty array + nullptr terminator without the
//     define).
//   - The cc :65-:83 `service_inspectors[]` array folds to a zero-length 'static slice (the
//     cc :82 `nullptr` terminator rides the slice length — the 19p posture), so the cc :87
//     call is preserved verbatim as a no-entry walk.

use crate::managers::plugin_manager::PluginManager;

/// cc :65-:83 `const BaseApi* service_inspectors[] = { nullptr };` — the
/// STATIC_INSPECTORS array; the ground build measures the define OFF
/// (service_inspectors.cc:67-:80 `#ifdef STATIC_INSPECTORS` bodies absent on
/// this face), so the array carries ONLY the cc :82 nullptr terminator, which
/// rides the slice length (the 19p posture). The cc :87 `load_plugins` call
/// walks it as a no-entry loop — preserved verbatim.
static SERVICE_INSPECTORS: [&crate::framework::base_api::BaseApi; 0] = [];

/// The service inspector loader (h :23 `void load_service_inspectors();`)
/// cc :85-:109 — the implementation
/// The C face calls `PluginManager::load_plugins` for the static array, then
/// for each of sin_dns, sin_file, sin_http, sin_http2, sin_sip, sin_socks
/// (cc :89-:94) and the STATIC_INSPECTORS set (cc :96-:108); the Rust face
/// registers the SIX landed seats (sin_dns P3a, sin_file P3e, sin_http P3b,
/// sin_http2 P3d, sin_sip P3c, sin_socks P3c) in ground order and mirrors the
/// empty static-array call (cc :87).
pub fn load_service_inspectors() {
    // cc :87 — PluginManager::load_plugins(service_inspectors); the array
    // folds to zero entries (the STATIC_INSPECTORS define measures OFF on
    // this ground face), so the walk is a no-entry loop.
    PluginManager::load_plugins(&SERVICE_INSPECTORS);

    // cc :89 — PluginManager::load_plugins(sin_dns); the FIRST landed seat
    // (dns/dns_api.rs sin_dns(), P3a — the dns.cc:1418-:1422 face).
    PluginManager::load_plugins(crate::service_inspectors::dns::dns_api::sin_dns());

    // cc :90 — PluginManager::load_plugins(sin_file); the SECOND landed seat
    // (file_api/file_log.rs sin_file(), P3e — the file_log.cc:324-:329 face:
    // TWO real heads [&fl_api.base, sin_file_flow] over the EXISTING records
    // FL_API (file_log.rs:716) + SIN_FILE_FLOW (file_inspect.rs:515); the
    // cc:328 nullptr terminator rides the slice length). Ground order:
    // AFTER sin_dns (cc :89), BEFORE sin_http (cc :91).
    PluginManager::load_plugins(crate::file_api::file_log::sin_file());

    // cc :91 — PluginManager::load_plugins(sin_http); the third landed seat
    // (http_inspect/http_api.rs sin_http(), P3b — the http_api.cc:115- face,
    // main head only; the ~28 ips_http_* keyword faces land with a later
    // unit).
    PluginManager::load_plugins(crate::service_inspectors::http_inspect::http_api::sin_http());

    // cc :92 — PluginManager::load_plugins(sin_http2); the fourth landed seat
    // (http2_inspect/http2_api.rs sin_http2(), P3d — the http2_api.cc:88-:98
    // face, main head only; the ips_http2_frame_header/frame_data (+ REG_TEST
    // decoded_header) keyword faces land with a later unit). Ground cc :92 is
    // the http2 leg, landing AFTER sin_file (cc :90) here to mirror the
    // ground call order dns→file→http→http2→sip→socks.
    PluginManager::load_plugins(crate::service_inspectors::http2_inspect::http2_api::sin_http2());

    // cc :93 — PluginManager::load_plugins(sin_sip); the fifth landed seat
    // (sip/sip_api.rs sin_sip(), P3c — the sip.cc:361- face, main head only;
    // the 4 ips_sip_* keyword faces land with a later unit).
    PluginManager::load_plugins(crate::service_inspectors::sip::sip_api::sin_sip());

    // cc :94 — PluginManager::load_plugins(sin_socks); the sixth landed
    // seat (socks/socks_api.rs sin_socks(), P3c — the socks.cc:1716- face,
    // main head only; the 6 ips_socks_* keyword faces land with a later unit).
    PluginManager::load_plugins(crate::service_inspectors::socks::socks_api::sin_socks());

    // cc :96-:108 — the STATIC_INSPECTORS legs: ground-measured-OFF (the 19p
    // posture; service_inspectors.cc:67 `#ifdef STATIC_INSPECTORS` bodies
    // absent on this face). Not ported.
}