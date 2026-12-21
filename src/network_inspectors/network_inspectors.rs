// network_inspectors — ported from network_inspectors/network_inspectors.h
//                                   (26 L / 1147 B, md5 b15f049b3058d412ad97fa734579c255)
//                                   + network_inspectors/network_inspectors.cc
//                                   (77 L / 2439 B, md5 7f17a6558bcfb481f0de8828133785b2)
//
// FACES LANDED (row 496):
//   load_network_inspectors() (h :23; cc :57-:76 — the network-inspector loader).
//   The network_inspectors[] static array (cc :49-:55) carries the three
//   always-on inspectors (binder, normalize, reputation); load_network_inspectors
//   registers that array plus the individually-loaded nin_* arrays.
//
// DEVIATIONS (row 496):
//   - PluginManager::load_plugins (cc :59, :61-:65, :68-:75) not wired — the
//     PluginManager is landed as a live struct at managers/plugin_manager.rs:125
//     with a working load_plugins (:311) / register_plugin (:910), BUT the
//     registration needs the nin_* BaseApi arrays exported from each inspector
//     module, and only port_scan carries a registration face today
//     (port_scan.rs nin_port_scan, a name/count walk — no BaseApi static). The
//     other nine nin_* arrays (nin_binder, nin_normalize, nin_reputation,
//     nin_appid, nin_extractor, nin_perf_monitor, nin_rna, nin_snort_ml_engine,
//     nin_snort_ml, nin_arp_spoof, nin_packet_capture) are NOT yet exported from
//     their Rust modules. The loader face is landed as a faithful placeholder
//     (the search_engines.rs row 940 / loggers.rs posture) documenting the
//     dependency.
//   - The ground #ifdef gates (HAVE_LIBML/USE_LIBML_MOCK for the snort_ml pair,
//     STATIC_INSPECTORS for arp_spoof/packet_capture) are recorded in the
//     comments; the Rust face is a single no-op regardless of build config.
//   - The C face is called from PluginManager::load_plugins' static-plugin chain
//     (ground plugin_manager.cc:620). The Rust PluginManager has no static-load
//     chain yet, so the call site is not wired; the loader function is the
//     landed face.

/// The network-inspector registration arrays the ground loader consumes.
/// cc :29-:50 — the extern nin_* declarations. cc :49-:55 — the
/// network_inspectors[] static array { nin_binder, nin_normalize, nin_reputation,
/// nullptr }.
pub mod nin_registry {
    /// The always-on inspector array (cc :49-:55): binder, normalize,
    /// reputation, then the nullptr terminator. These are the three the
    /// ground registers via the single `network_inspectors[]` array.
    pub const ALWAYS_ON: [&str; 3] = ["binder", "normalize", "reputation"];

    /// The individually-loaded inspector arrays (cc :61-:75): appid,
    /// extractor, perf_monitor, port_scan, rna. (snort_ml_engine + snort_ml
    /// ride HAVE_LIBML/USE_LIBML_MOCK; arp_spoof + packet_capture ride
    /// STATIC_INSPECTORS.)
    pub const INDIVIDUAL: [&str; 5] =
        ["appid", "extractor", "perf_monitor", "port_scan", "rna"];

    /// The full registration order the ground loader walks: the
    /// network_inspectors[] array first, then the individual arrays.
    /// (snort_ml / arp_spoof / packet_capture are config-gated and listed
    /// here for the record only.)
    pub fn registration_order() -> Vec<&'static str> {
        let mut order = ALWAYS_ON.to_vec();
        order.extend_from_slice(&INDIVIDUAL);
        // config-gated (record only): snort_ml_engine, snort_ml (HAVE_LIBML),
        // arp_spoof, packet_capture (STATIC_INSPECTORS).
        order
    }
}

/// The network-inspector loader (h :23 `void load_network_inspectors();`)
/// cc :57-:76 — the implementation.
/// The C face calls `PluginManager::load_plugins` for the
/// network_inspectors[] array and each nin_* array; the Rust face is a
/// faithful placeholder because the nin_* BaseApi arrays are not yet
/// exported from their modules (only port_scan carries a registration
/// face, and it is a name/count walk, not a BaseApi static).
pub fn load_network_inspectors() {
    // cc :59 — PluginManager::load_plugins(network_inspectors);
    // cc :61 — PluginManager::load_plugins(nin_appid);
    // cc :62 — PluginManager::load_plugins(nin_extractor);
    // cc :63 — PluginManager::load_plugins(nin_perf_monitor);
    // cc :64 — PluginManager::load_plugins(nin_port_scan);
    // cc :65 — PluginManager::load_plugins(nin_rna);
    // cc :68-:70 — #if HAVE_LIBML/USE_LIBML_MOCK: nin_snort_ml_engine, nin_snort_ml
    // cc :72-:75 — #ifdef STATIC_INSPECTORS: nin_arp_spoof, nin_packet_capture
    // no-op placeholder: the nin_* BaseApi arrays are not yet exported from
    // their modules (see DEVIATIONS).
    let _ = nin_registry::registration_order();
}

/// NetworkInspectors helper struct — kept for compatibility with the prior
/// stub. The ground network_inspectors.h declares only `load_network_inspectors()`
/// (h :23); there is no struct.
pub struct NetworkInspectors;

impl NetworkInspectors {
    /// Create a new NetworkInspectors instance.
    /// Ground: no constructor in network_inspectors.h.
    pub fn new() -> Self {
        Self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_order_matches_ground() {
        let order = nin_registry::registration_order();
        // The always-on array first (binder, normalize, reputation), then
        // the individual arrays (appid, extractor, perf_monitor, port_scan, rna).
        assert_eq!(order.len(), 8);
        assert_eq!(order[0], "binder");
        assert_eq!(order[1], "normalize");
        assert_eq!(order[2], "reputation");
        assert_eq!(order[3], "appid");
        assert_eq!(order[4], "extractor");
        assert_eq!(order[5], "perf_monitor");
        assert_eq!(order[6], "port_scan");
        assert_eq!(order[7], "rna");
    }

    #[test]
    fn always_on_array() {
        assert_eq!(nin_registry::ALWAYS_ON, ["binder", "normalize", "reputation"]);
    }

    #[test]
    fn loader_is_callable_noop() {
        // The loader is a faithful placeholder; it must not panic.
        load_network_inspectors();
    }

    #[test]
    fn network_inspectors_struct() {
        let _ni = NetworkInspectors::new();
    }
}