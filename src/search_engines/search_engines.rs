// search_engines — ported from search_engines/search_engines.h (30 L / 1128 B, md5 61a44f2650e38c786bb358f79f0a64fa)
//                                   + search_engines/search_engines.cc (49 L / 1555 B, md5 f3522d61cfe6b80713496f2544bbb168)
//
// FACES LANDED (row 940, P2n):
//   load_search_engines() function (h :27; cc :34-:44 — the search engine loader)
//     The C face calls PluginManager::load_plugins for se_ac_bnfa and se_ac_full, plus se_hyperscan
//     under STATIC_SEARCH_ENGINES + HAVE_HYPERSCAN; the Rust face now registers the two
//     static search-engine plugins (the se_hyperscan arm is UN-MEASURED-OFF: the ground
//     build pins neither STATIC_SEARCH_ENGINES nor HAVE_HYPERSCAN on this face).
//
// DEVIATIONS (row 940):
//   - The cc :38-:42 #ifdef STATIC_SEARCH_ENGINES / #ifdef HAVE_HYPERSCAN se_hyperscan
//     leg is not ported (the ground corpus build measures it off — the 19p posture).

/// The search engine loader (h :27 `void load_search_engines();`)
/// cc :34-:44 — the implementation
/// The C face calls `PluginManager::load_plugins` for each search engine;
/// the Rust face registers the two static search-engine plugin arrays.
pub fn load_search_engines() {
    // Ground: search_engines.cc:38-42 — PluginManager::load_plugins(se_ac_bnfa)
    // then PluginManager::load_plugins(se_ac_full).
    use crate::managers::plugin_manager::PluginManager;
    use crate::search_engines::ac_bnfa::se_ac_bnfa;
    use crate::search_engines::ac_full::se_ac_full;
    PluginManager::load_plugins(se_ac_bnfa());
    PluginManager::load_plugins(se_ac_full());
}