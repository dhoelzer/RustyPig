// mp_transports — ported from mp_transport/mp_transports.h (25 L / 1172 B, md5 436358fb191d6bf0d427c028720a9d6d)
//                                 + mp_transport/mp_transports.cc (36 L / 1371 B, md5 2db980d0f82c3d68f99a629262921d4f)
//
// FACES LANDED (row 937):
//   load_mp_transports() function (h :23; cc :32-:35 — the multi-processor transport loader)
//     The C face calls PluginManager::load_plugins(mp_unix_transport);
//     the Rust face is a no-op placeholder (the PluginManager is not yet fully ported).
//
// DEVIATIONS (row 937):
//   - PluginManager::load_plugins (h :23, cc :34) not landed — the PluginManager is landed as a
//     struct at managers/plugin_manager.rs:4 but the load_plugins method is not yet implemented.
//   - mp_unix_transport (cc :31 extern const BaseApi* mp_unix_transport[]) not landed — the
//     unix transport API array is not yet exported from the mp_unix_transport module.

/// The multi-processor transport loader (h :23 `void load_mp_transports();`)
/// cc :32-:35 — the implementation
/// The C face calls `PluginManager::load_plugins(mp_unix_transport)`;
/// the Rust face is a no-op placeholder (the PluginManager is not yet fully ported).
pub fn load_mp_transports() {
    // cc :34 — PluginManager::load_plugins(mp_unix_transport);
    // no-op placeholder: the PluginManager and mp_unix_transport are not yet fully ported
}