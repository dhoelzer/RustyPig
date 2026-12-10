// policy_selectors — ported from policy_selectors/policy_selectors.h (25 L / 1097 B, md5 eaaeba45dbb6c8c6e4a3368b31e0fc0f)
//                                     + policy_selectors/policy_selectors.cc (43 L / 1438 B, md5 2387327b7d0d61eabad4c1d3bc17308d)
//
// FACES LANDED (row 938):
//   load_policy_selectors() function (h :23; cc :37-:40 — the policy selector loader)
//     The C face calls PluginManager::load_plugins(policy_selectors);
//     the Rust face is a no-op placeholder (the PluginManager is not yet fully ported).
//
// DEVIATIONS (row 938):
//   - PluginManager::load_plugins (h :23, cc :39) not landed — the PluginManager is landed as a
//     struct at managers/plugin_manager.rs:4 but the load_plugins method is not yet implemented.
//   - ps_address_space_selector, ps_tenant_selector (cc :30-:31) not landed — the policy selector
//     API arrays are not yet exported from their respective modules.

/// The policy selector loader (h :23 `void load_policy_selectors();`)
/// cc :37-:40 — the implementation
/// The C face calls `PluginManager::load_plugins(policy_selectors)`;
/// the Rust face is a no-op placeholder (the PluginManager is not yet fully ported).
pub fn load_policy_selectors() {
    // cc :39 — PluginManager::load_plugins(policy_selectors);
    // no-op placeholder: the PluginManager and the selector APIs are not yet fully ported
}