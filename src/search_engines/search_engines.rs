// search_engines — ported from search_engines/search_engines.h (30 L / 1128 B, md5 61a44f2650e38c786bb358f79f0a64fa)
//                                   + search_engines/search_engines.cc (49 L / 1555 B, md5 f3522d61cfe6b80713496f2544bbb168)
//
// FACES LANDED (row 940):
//   load_search_engines() function (h :27; cc :34-:44 — the search engine loader)
//     The C face calls PluginManager::load_plugins for se_ac_bnfa and se_ac_full, plus se_hyperscan
//     under STATIC_SEARCH_ENGINES + HAVE_HYPERSCAN; the Rust face is a no-op placeholder (the
//     PluginManager is not yet fully ported).
//
// DEVIATIONS (row 940):
//   - PluginManager::load_plugins (cc :35-:36, :40-:42) not landed — the PluginManager is landed as a
//     struct at managers/plugin_manager.rs:4 but the load_plugins method is not yet implemented.
//   - se_ac_bnfa, se_ac_full, se_hyperscan (cc :27-:28, :31-:33) not landed — the search engine
//     API arrays are not yet exported from their respective modules.

/// The search engine loader (h :27 `void load_search_engines();`)
/// cc :34-:44 — the implementation
/// The C face calls `PluginManager::load_plugins` for each search engine;
/// the Rust face is a no-op placeholder (the PluginManager is not yet fully ported).
pub fn load_search_engines() {
    // cc :35-:36 — PluginManager::load_plugins(se_ac_bnfa); PluginManager::load_plugins(se_ac_full);
    // cc :38-:42 — #ifdef STATIC_SEARCH_ENGINES #ifdef HAVE_HYPERSCAN ... #endif #endif
    // no-op placeholder: the PluginManager and the search engine APIs are not yet fully ported
}