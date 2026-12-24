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
//   - PluginManager::load_plugins (cc :59, :61-:65, :68-:75) is wired for
//     the appid + packet_capture + port_scan + arp_spoof + perf_monitor +
//     binder + normalize legs: nin_binder is exported from binder.rs as a BaseApi head
//     (the bind_api bridge + NIN_BINDER faces; cc:1139-:1167) and fed to
//     PluginManager::load_plugins as the first network_inspectors[] head
//     (cc :51, via cc :59); nin_normalize is exported from
//     normalize_impls.rs as a BaseApi head (the no_api bridge +
//     NIN_NORMALIZE faces; cc:323-:351, built there — no Rust InspectApiRecord
//     existed yet) and fed to PluginManager::load_plugins as the second
//     network_inspectors[] head (cc :52, via cc :59); nin_reputation is
//     exported from reputation_inspect.rs as a BaseApi head (the
//     reputation_api bridge + NIN_REPUTATION faces; cc:668-:703, built
//     there — task 7c) and fed to PluginManager::load_plugins as the
//     third network_inspectors[] head (cc :53, via cc :59); nin_appid is
//     exported from appid_inspector.rs as BaseApi heads (the record->BaseApi
//     bridges + the NIN_APPID faces; cc:375-:381) and fed to
//     PluginManager::load_plugins (cc :61); nin_packet_capture is exported
//     from packet_capture.rs as a BaseApi head (the pc_api bridge +
//     NIN_PACKET_CAPTURE faces; cc:384-:392) and fed to
//     PluginManager::load_plugins (cc :74, under #ifdef
//     STATIC_INSPECTORS); nin_port_scan is exported from port_scan.rs as a
//     BaseApi head (the sp_api bridge + NIN_PORT_SCAN faces; cc:515-:519)
//     and fed to PluginManager::load_plugins (cc :64); nin_arp_spoof is
//     exported from arp_spoof_impls.rs as a BaseApi head (the as_api
//     bridge + NIN_ARP_SPOOF faces; cc:314-:321) and fed to
//     PluginManager::load_plugins (cc :73, under #ifdef
//     STATIC_INSPECTORS); nin_perf_monitor is exported from
//     perf_monitor.rs as a BaseApi head (the pm_api bridge +
//     NIN_PERF_MONITOR faces; cc:576-:608) and fed to
//     PluginManager::load_plugins (cc :63). The PluginManager is
//     landed as a live struct at managers/plugin_manager.rs:125 with a
//     working load_plugins (:311) / register_plugin (:910). All nin_*
//     arrays are now exported from their Rust modules. nin_rna IS now
//     exported (task 11: the RNA_INSPECTOR_API record + the NIN_RNA
//     faces; rna_inspector.cc:318-:355) and wired below (cc :65) —
//     record-only registration face; the rna body (fingerprints, flows,
//     logging) is deferred. nin_extractor IS now exported (task 10: the
//     EXTRACTOR_API record + the NIN_EXTRACTOR faces; extractor.cc:338-:374)
//     and wired below (cc :62) — record-only registration face; the
//     per-protocol extractor body is deferred. nin_snort_ml_engine + nin_snort_ml ARE now
//     exported (task 9: the SNORT_ML_ENGINE_API + SNORT_ML_API records +
//     the NIN_SNORT_ML_ENGINE/NIN_SNORT_ML faces) and wired below under the
//     ground HAVE_LIBML/USE_LIBML_MOCK gate posture (cc :67-:70) —
//     record-only registration faces; the ML engine body is deferred.
//     port_scan now carries its BaseApi static
//     (NIN_PORT_SCAN_STORAGE / NIN_PORT_SCAN_REFS; cc:515-:519) in addition
//     to the name/count walk twin.
//   - The ground #ifdef gates (HAVE_LIBML/USE_LIBML_MOCK for the snort_ml pair;
//     STATIC_INSPECTORS for arp_spoof/packet_capture) are recorded in the
//     comments; the snort_ml pair, packet_capture + arp_spoof legs are wired
//     regardless of build config (the appid leg's posture; the snort_ml pair
//     rides the HAVE_LIBML gate posture — record-only faces, the engine
//     body deferred); the remaining legs stay unwired regardless.
//   - The C face is called from PluginManager::load_plugins' static-plugin chain
//     (ground plugin_manager.cc:620). The Rust PluginManager has no static-load
//     chain yet, so that call site is not wired; load_network_inspectors itself
//     is the landed face.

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
/// cc :57-:76 — the implementation. The binder + normalize + appid +
/// packet_capture + port_scan + arp_spoof + perf_monitor legs are WIRED:
/// nin_binder rides binder.rs's BaseApi face (the cc:1139-:1167 record:
/// the nin_binder head cc:1167) and goes into PluginManager::load_plugins
/// as the first network_inspectors[] head
/// (network_inspectors.cc:51 via cc:59); nin_normalize rides
/// normalize_impls.rs's BaseApi face (the cc:323-:351 record: the
/// nin_normalize head cc:351) and goes into PluginManager::load_plugins
/// as the second network_inspectors[] head
/// (network_inspectors.cc:52 via cc:59); nin_reputation rides
/// reputation_inspect.rs's BaseApi face (the cc:668-:703 record: the
/// nin_reputation head cc:703) and goes into PluginManager::load_plugins
/// as the third network_inspectors[] head
/// (network_inspectors.cc:53 via cc:59); nin_appid rides
/// appid_inspector.rs's BaseApi faces (the cc:375-:381 array:
/// NIN_APPID_INSPECTOR cc:378 + NIN_APPID_OPTION cc:379) and goes into
/// PluginManager::load_plugins (network_inspectors.cc:61); nin_packet_capture
/// rides packet_capture.rs's BaseApi face (the cc:384-:392 array: the pc_api
/// head cc:390) and goes into PluginManager::load_plugins
/// (network_inspectors.cc:74, ground order after appid under #ifdef
/// STATIC_INSPECTORS); nin_port_scan rides port_scan.rs's BaseApi face (the
/// cc:515-:519 array: the sp_api head cc:518) and goes into
/// PluginManager::load_plugins (network_inspectors.cc:64); nin_arp_spoof
/// rides arp_spoof_impls.rs's BaseApi face (the cc:314-:321 array: the as_api
/// head cc:319) and goes into PluginManager::load_plugins
/// (network_inspectors.cc:73, under #ifdef STATIC_INSPECTORS); nin_perf_monitor
/// rides perf_monitor.rs's BaseApi face (the cc:576-:608 array: the pm_api
/// head cc:606) and goes into PluginManager::load_plugins
/// (network_inspectors.cc:63). nin_extractor rides extractor.rs's BaseApi
/// face (the cc:369-:374 array: the cc:372 &extractor_api.base head) and
/// goes into PluginManager::load_plugins (network_inspectors.cc:62) — task
/// 10, registration face only. nin_rna rides rna_inspector.rs's BaseApi
/// face (the cc:346-:355 array: the cc:352 &rna_inspector_api.base head)
/// and goes into PluginManager::load_plugins (network_inspectors.cc:65) —
/// task 11, registration face only; the rna body (fingerprints, flows,
/// logging) is deferred. Every nin_* leg of the walk is now wired.
pub fn load_network_inspectors() {
    // cc :49-:55 + :59 — static const BaseApi* network_inspectors[] =
    // { nin_binder, nin_normalize, nin_reputation, nullptr };
    // PluginManager::load_plugins(network_inspectors); — the binder leg
    // WIRED (Class A campaign task 5). ONE real head (the binder.cc:1167
    // nin_binder = &bind_api.base entry, network_inspectors.cc:51); the
    // cc:54 nullptr rides the slice length. The &'static storage face
    // (NIN_BINDER_REFS, binder.rs) keeps the stored api pointer alive for
    // the process life (plugin_manager.rs:962). normalize rides the
    // NIN_NORMALIZE_REFS face right below (task 6); reputation rides
    // the NIN_REPUTATION_REFS face right below (task 7c).
    let binder_apis = crate::network_inspectors::binder::binder::nin_binder_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(binder_apis);
    // cc :59 — PluginManager::load_plugins(network_inspectors);
    // cc :52 — the network_inspectors[] array's second head `nin_normalize,`
    // is now WIRED too (Class A campaign task 6): normalize_impls.rs builds
    // the cc:323-:349 no_api record (the tinit/ctor/dtor=true wrinkle), bridges
    // it via inspector_record_to_base_api (base_api.h:74-:86), parks it in the
    // NIN_NORMALIZE_STORAGE 'static seat, and exports it through
    // nin_normalize_api_refs() — ONE real head (the cc:351
    // `&no_api.base` entry); the cc:54 nullptr rides the slice length.
    let norm_apis = crate::network_inspectors::normalize::normalize_impls::nin_normalize_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(norm_apis);
    // cc :53 — the network_inspectors[] array's third head `nin_reputation,`
    // is now WIRED (task 7c): reputation_inspect.rs builds the cc:668-:694
    // reputation_api record (features=PLUGIN_SO_RELOAD, ctor/dtor=true), bridges
    // it via inspector_record_to_base_api, parks it in the NIN_REPUTATION_STORAGE
    // 'static seat, and exports it through nin_reputation_api_refs() — ONE real
    // head (the cc:703 `&reputation_api.base` entry); the cc:54 nullptr rides the
    // slice length.
    let rep_apis = crate::network_inspectors::reputation::reputation_inspect::nin_reputation_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(rep_apis);
    // cc :61 — PluginManager::load_plugins(nin_appid); — WIRED (Unit C).
    // The &'static slice face (NIN_APPID_REFS) keeps the api pointers the
    // plug map stores (plugin_manager.rs:962) alive for the process life —
    // a call-local Vec would dangle in the map once this fn returns.
    let apis = crate::network_inspectors::appid::appid_inspector::nin_appid_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(apis);
    // cc :62 — PluginManager::load_plugins(nin_extractor); — WIRED (task 10).
    // nin_extractor rides extractor.rs's BaseApi face (the cc:369-:374
    // nin_extractor array: the cc:372 &extractor_api.base head) and goes
    // into PluginManager::load_plugins — ONE real head; the cc:373 nullptr
    // terminator rides the slice length (the 19p posture). The &'static
    // storage face (NIN_EXTRACTOR_REFS, extractor.rs) keeps the stored api
    // pointer alive for the process life (same law as the appid/perf legs).
    let extractor_apis =
        crate::network_inspectors::extractor::extractor::nin_extractor_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(extractor_apis);
    // cc :63 — PluginManager::load_plugins(nin_perf_monitor);
    // cc :64 — PluginManager::load_plugins(nin_port_scan); — WIRED below
    // (Class A campaign task 2; the leg lands after the packet_capture leg).
    // cc :65 — PluginManager::load_plugins(nin_rna); — WIRED (task 11).
    // nin_rna rides rna_inspector.rs's BaseApi face (the cc:346-:355
    // nin_rna array: the cc:352 &rna_inspector_api.base head) and goes
    // into PluginManager::load_plugins — ONE real head; the cc:353 nullptr
    // terminator rides the slice length (the 19p posture). The &'static
    // storage face (NIN_RNA_REFS, rna_inspector.rs) keeps the stored api
    // pointer alive for the process life (same law as the appid/extractor
    // legs). The rna record wrinkle: IT_CONTROL (cc:332) + PROTO_BIT__ETH
    // (cc:333), and pinit/pterm non-null (cc:336-:337) — the one inspector
    // that registers global init/cleanup; registration face only, the rna
    // body (fingerprints, flows, logging) is deferred.
    let rna_apis = crate::network_inspectors::rna::rna_inspector::nin_rna_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(rna_apis);
    // cc :68-:70 — #if defined(HAVE_LIBML) || defined(USE_LIBML_MOCK):
    // nin_snort_ml_engine, nin_snort_ml — WIRED (task 9; the ground cc:67
    // gate rides the record-only posture: the registration faces land, the
    // ML engine body is deferred). cc :68 —
    // PluginManager::load_plugins(nin_snort_ml_engine); — ONE real head (the
    // snort_ml_engine.cc:409 &snort_ml_engine_api.base entry); the cc:410
    // nullptr terminator rides the slice length. The &'static storage face
    // (NIN_SNORT_ML_ENGINE_REFS, snort_ml_engine.rs) keeps the stored api
    // pointer alive (same law as the appid/packet_capture legs).
    let ml_engine_apis =
        crate::network_inspectors::snort_ml::snort_ml_engine::nin_snort_ml_engine_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(ml_engine_apis);
    // cc :69 — PluginManager::load_plugins(nin_snort_ml); — ground order:
    // the engine leg (cc:68) first, then this inspector leg. ONE real head
    // (the snort_ml_inspector.cc:304 &snort_ml_api.base entry); the cc:305
    // nullptr terminator rides the slice length. The &'static storage face
    // (NIN_SNORT_ML_REFS, snort_ml_inspector.rs) keeps the stored api
    // pointer alive (same law as the engine leg above).
    let ml_apis = crate::network_inspectors::snort_ml::snort_ml_inspector::nin_snort_ml_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(ml_apis);
    // cc :72-:75 — #ifdef STATIC_INSPECTORS: nin_arp_spoof, nin_packet_capture.
    // cc :74 — PluginManager::load_plugins(nin_packet_capture); — WIRED.
    // ONE real head (the cc:390 &pc_api.base entry); the cc:391 nullptr rides
    // the slice length. The &'static storage face (NIN_PACKET_CAPTURE_REFS)
    // keeps the stored api pointer alive (same law as the appid leg).
    let pc_apis = crate::network_inspectors::packet_capture::packet_capture::nin_packet_capture_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(pc_apis);
    // cc :64 — PluginManager::load_plugins(nin_port_scan); — WIRED (Class A
    // campaign task 2; ground network_inspectors.cc:64). ONE real head (the
    // port_scan.cc:518 &sp_api.base entry); the cc:519 nullptr rides the
    // slice length. The &'static storage face (NIN_PORT_SCAN_REFS,
    // port_scan.rs) keeps the stored api pointer alive (same law as the
    // appid/packet_capture legs).
    let ps_apis = crate::network_inspectors::port_scan::port_scan::nin_port_scan_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(ps_apis);
    // cc :72-:75 — #ifdef STATIC_INSPECTORS: nin_arp_spoof, nin_packet_capture.
    // cc :73 — PluginManager::load_plugins(nin_arp_spoof); — WIRED (Class A
    // campaign task 3; ground network_inspectors.cc:73). ONE real head (the
    // arp_spoof.cc:319 &as_api.base entry); the cc:320 nullptr rides the
    // slice length. The &'static storage face (NIN_ARP_SPOOF_REFS,
    // arp_spoof_impls.rs) keeps the stored api pointer alive (same law as
    // the appid/packet_capture/port_scan legs).
    let as_apis = crate::network_inspectors::arp_spoof::arp_spoof_impls::nin_arp_spoof_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(as_apis);
    // cc :63 — PluginManager::load_plugins(nin_perf_monitor); — WIRED (Class A
    // campaign task 4; ground network_inspectors.cc:63). ONE real head (the
    // perf_monitor.cc:606 &pm_api.base entry); the cc:607 nullptr rides the
    // slice length. The &'static storage face (NIN_PERF_MONITOR_REFS,
    // perf_monitor.rs) keeps the stored api pointer alive (same law as the
    // appid/packet_capture/port_scan/arp_spoof legs).
    let pm_apis = crate::network_inspectors::perf_monitor::perf_monitor::nin_perf_monitor_api_refs();
    crate::managers::plugin_manager::PluginManager::load_plugins(pm_apis);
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