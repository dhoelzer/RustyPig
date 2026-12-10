// trace_loader — ported from tracer/trace_loader.h (26 L / 1144 B, md5 91e3cbc993c8a6a2e1f68b83fc9db85a)
//                                 + tracer/trace_loader.cc (43 L / 1596 B, md5 5570fcd21196cc7cade5006f3690dbab)
//
// FACES LANDED (row 939):
//   load_trace_loggers() function (h :23; cc :29-:39 — the trace logger loader)
//     The C face calls PluginManager::load_plugins for file, stdout, and syslog trace loggers
//     under the STATIC_TRACERS ifdef; the Rust face is a no-op placeholder (the PluginManager is
//     not yet fully ported).
//
// DEVIATIONS (row 939):
//   - PluginManager::load_plugins (cc :35-:37) not landed — the PluginManager is landed as a
//     struct at managers/plugin_manager.rs:4 but the load_plugins method is not yet implemented.
//   - STATIC_TRACERS ifdef (cc :31-:38) not reproduced — the C face only loads trace loggers when
//     STATIC_TRACERS is defined; the Rust face is always a no-op.

/// The trace logger loader (h :23 `void load_trace_loggers();`)
/// cc :29-:39 — the implementation
/// The C face calls `PluginManager::load_plugins` for each trace logger under STATIC_TRACERS;
/// the Rust face is a no-op placeholder (the PluginManager is not yet fully ported).
pub fn load_trace_loggers() {
    // cc :31-:38 — #ifdef STATIC_TRACERS ... PluginManager::load_plugins ... #endif
    // no-op placeholder: the PluginManager and the trace logger APIs are not yet fully ported
}