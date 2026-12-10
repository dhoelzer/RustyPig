// stream_inspectors — ported from stream/stream_inspectors.h (26 L / 1144 B, md5 d9880eba5aaa6126391f05545311a97b)
//                                      + stream/stream_inspectors.cc (61 L / 1887 B, md5 f3d645a150d55ff4bb45f441d9bc9a5d)
//
// FACES LANDED (row 941):
//   load_stream_inspectors() function (h :23; cc :57-:60 — the stream inspector loader)
//     The C face calls PluginManager::load_plugins with the stream_inspectors array containing
//     nin_stream_base, nin_stream_ip, nin_stream_icmp, nin_stream_tcp, nin_stream_udp,
//     nin_stream_user, nin_stream_file, ips_stream_reassemble, ips_stream_size; the Rust face is
//     a no-op placeholder (the PluginManager is not yet fully ported).
//
// DEVIATIONS (row 941):
//   - PluginManager::load_plugins (cc :59) not landed — the PluginManager is landed as a struct at
//     managers/plugin_manager.rs:4 but the load_plugins method is not yet implemented.
//   - nin_stream_base, nin_stream_ip, nin_stream_icmp, nin_stream_tcp, nin_stream_udp,
//     nin_stream_user, nin_stream_file, ips_stream_size (cc :28-:37) not landed — the stream
//     inspector APIs are not yet exported from their respective modules.

/// The stream inspector loader (h :23 `void load_stream_inspectors();`)
/// cc :57-:60 — the implementation
/// The C face calls `PluginManager::load_plugins` with the stream_inspectors array;
/// the Rust face is a no-op placeholder (the PluginManager is not yet fully ported).
pub fn load_stream_inspectors() {
    // cc :59 — PluginManager::load_plugins(stream_inspectors);
    // no-op placeholder: the PluginManager and the stream inspector APIs are not yet fully ported
}