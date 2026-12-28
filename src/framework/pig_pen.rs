// pig_pen — ported from framework/pig_pen.h (84 L / 2689 B, md5 cee0f3d84418c991b48c8cbc71ae13c4)
//                                          + framework/pig_pen.cc (145 L / 4669 B, md5 a3a4f0576e0e109bcb97f5d3b0cf3359)
//
// FACES LANDED (row 959):
//   PigPen struct (h :34-:80 `struct SO_PUBLIC PigPen` — the pig pen utility struct)
//     get_module(s) (h :37 static; cc :46-:47)
//     get_binder() (h :40 static; cc :53-:54)
//     get_file_inspector(sc) (h :42 static; cc :56-:57)
//     acquire_file_inspector() (h :43 static; cc :59-:60)
//     get_service_inspector(id) (h :45 static; cc :62-:63)
//     get_service_inspector(svc) (h :46 static; cc :65-:66)
//     get_inspector(key, usage) (h :49 static; cc :68-:69)
//     get_new_inspector(key) (h :52 static; cc :71-:72)
//     get_old_inspector(key, usage) (h :55 static; cc :74-:75)
//     release(inspector) (h :57 static; cc :77-:78)
//     snort_started() (h :60 static; cc :84-:85)
//     snort_is_reloading() (h :61 static; cc :87-:88)
//     open_syslog() (h :62 static; cc :98-:102)
//     close_syslog() (h :63 static; cc :104-:109)
//     install_oops_handler() (h :65 static; cc :90-:91)
//     remove_oops_handler() (h :66 static; cc :93-:94)
//     inspect_rebuilt(pdu) (h :69 static; cc :116-:119)
//     get_packet_number() (h :72 static; cc :126-:127)
//     show_runtime_memory_stats() (h :73 static; cc :129-:130)
//     get_protocol_name(ip_proto) (h :76 static; cc :136-:137)
//     add_shutdown_hook(func) (h :79 static; cc :143-:144)
//
// DEVIATIONS (row 959):
//   - Module (h :37; cc :46-:47) — WIRED (unit 20): get_module delegates to
//     the landed PluginManager::get_module (plugin_manager.rs:286); the
//     opaque *mut c_void type-erasure posture rides the registry.
//   - Inspector (h :40-:57; cc :53-:78) — PARTIALLY WIRED (P3o):
//     get_binder/get_file_inspector/acquire_file_inspector/
//     get_service_inspector(id|svc) now delegate to the landed
//     InspectorManager faces (inspector_manager.rs:1350/:1373/:1363/
//     :1402/:1442) — ground pig_pen.cc:53-66 is pure delegation, mirrored
//     1:1. get_inspector/get_new_inspector/get_old_inspector/release stay
//     null placeholders pending Module::get_usage + real instantiate.
//     The C face returns Inspector pointers; the Rust face's Inspector
//     seam stays *mut c_void (opaque type-erasure posture).
//   - SnortConfig (h :42; cc :56-:57) not landed — the C face has SnortConfig pointers; the Rust
//     face uses *mut c_void placeholders.
//   - Packet (h :69; cc :116-:119) not landed — the C face constructs DetectionEngine and inspects;
//     the Rust face is a placeholder.
//   - DetectionEngine (cc :117) not landed — the C face constructs a local DetectionEngine.
//   - pc.analyzed_pkts (cc :127) — WIRED (unit 20): get_packet_number reads
//     field 0 of the landed packet_count::pc_snapshot() twin.
//   - Profiler::show_runtime_memory_stats (cc :130) not landed — the Rust face is a no-op.
//   - Snort::add_shutdown_hook (cc :144) not landed — the Rust face is a no-op.
//   - openlog/closelog with the s_opens counter (cc :96-:109) — the Rust faces are no-ops.

use std::os::raw::c_void;

/// The pig pen utility struct (h :34-:80 `struct SO_PUBLIC PigPen`)
/// cc :46-:144 — the implementation
/// The C face is a static-method utility struct (module/inspector/foo lookups, syslog, oops handler,
/// detection, stats, log); the Rust face is a placeholder struct with static method placeholders.
pub struct PigPen;

impl PigPen {
    /// h :37 `static Module* get_module(const char*);`
    /// cc :46-:47 — `return PluginManager::get_module(s);`
    /// 2026-12-20: WIRED (unit 20) — the Rust PluginManager::get_module
    /// face is landed (plugin_manager.rs:286, ground cc:998-1002 pure
    /// delegation to the (s, api) overload cc:987-996); null-for-missing
    /// name matches the ground get_plugin posture.
    pub unsafe fn get_module(s: *const std::os::raw::c_char) -> *mut c_void {
        if s.is_null() {
            return std::ptr::null_mut();
        }
        // RAW-POINTER LAW: explicit unsafe block around the raw-ptr deref
        // (edition-2024 unsafe bodies are safe-by-default; E0133 otherwise).
        let name = unsafe { std::ffi::CStr::from_ptr(s) }.to_string_lossy();
        crate::managers::plugin_manager::PluginManager::get_module(&name)
    }

    /// h :40 `static Inspector* get_binder();`
    /// cc :53-:54 — `return InspectorManager::get_binder();`
    /// 2026-12-22: WIRED (P3o) — delegates to the landed
    /// InspectorManager::get_binder (inspector_manager.rs:1350).
    pub fn get_binder() -> *mut c_void {
        crate::managers::inspector_manager::InspectorManager::get_binder()
    }

    /// h :42 `static Inspector* get_file_inspector(const SnortConfig* = nullptr);`
    /// cc :56-:57 — `return InspectorManager::get_file_inspector(sc);`
    /// 2026-12-22: WIRED (P3o) — delegates to the landed
    /// InspectorManager::get_file_inspector (inspector_manager.rs:1373,
    /// ground cc:1900-1903 get_inspector(file_id, Module::GLOBAL)).
    pub fn get_file_inspector(_sc: *mut c_void) -> *mut c_void {
        crate::managers::inspector_manager::InspectorManager::get_file_inspector(_sc as *const c_void)
    }

    /// h :43 `static Inspector* acquire_file_inspector();`
    /// cc :59-:60 — `return InspectorManager::acquire_file_inspector();`
    /// 2026-12-22: WIRED (P3o) — delegates to the landed
    /// InspectorManager::acquire_file_inspector (inspector_manager.rs:1363;
    /// C43 DOCUMENT-DEFERRED leg, returns null until the refcount pins
    /// land — the delegation mirrors ground pig_pen.cc:59-60 1:1).
    pub fn acquire_file_inspector() -> *mut c_void {
        crate::managers::inspector_manager::InspectorManager::acquire_file_inspector()
    }

    /// h :45 `static Inspector* get_service_inspector(const SnortProtocolId);`
    /// cc :62-:63 — `return InspectorManager::get_service_inspector(id);`
    /// 2026-12-22: WIRED (P3o) — delegates to the landed P3n read face
    /// InspectorManager::get_service_inspector_by_protocol
    /// (inspector_manager.rs:1402, ground cc:1207-1213 find-by-id arm).
    /// The param type is the ground h:45 `SnortProtocolId` = u16
    /// (target_based/snort_protocols.rs:14) — no truncation leg.
    pub fn get_service_inspector(id: u16) -> *mut c_void {
        crate::managers::inspector_manager::InspectorManager::get_service_inspector_by_protocol(id)
    }

    /// h :46 `static Inspector* get_service_inspector(const char*);`
    /// cc :65-:66 — `return InspectorManager::get_service_inspector(svc);`
    /// 2026-12-22: WIRED (P3o) — delegates to the landed P3n read face
    /// InspectorManager::get_service_inspector_by_name
    /// (inspector_manager.rs:1442, ground cc:1200-1205 find-by-name arm).
    /// RAW-POINTER LAW: the *const i8 cast is the same caller-owned
    /// NUL-terminated C string the IM face decodes with CStr::from_ptr.
    pub fn get_service_inspector_by_name(svc: *const std::os::raw::c_char) -> *mut c_void {
        crate::managers::inspector_manager::InspectorManager::get_service_inspector_by_name(svc as *const i8)
    }

    /// h :49 `static Inspector* get_inspector(const char* key, Module::Usage);`
    /// cc :74-:75
    pub fn get_inspector(_key: *const std::os::raw::c_char, _usage: u32) -> *mut c_void {
        std::ptr::null_mut() // placeholder: InspectorManager not yet ported
    }

    /// h :52 `static Inspector* get_new_inspector(const char* key);`
    /// cc :77-:78
    pub fn get_new_inspector(_key: *const std::os::raw::c_char) -> *mut c_void {
        std::ptr::null_mut() // placeholder: InspectorManager not yet ported
    }

    /// h :55 `static Inspector* get_old_inspector(const char* key, Module::Usage);`
    /// cc :74-:75
    pub fn get_old_inspector(_key: *const std::os::raw::c_char, _usage: u32) -> *mut c_void {
        std::ptr::null_mut() // placeholder: InspectorManager not yet ported
    }

    /// h :57 `static void release(Inspector*);`
    /// cc :77-:78
    pub fn release(_inspector: *mut c_void) {
        // placeholder: InspectorManager not yet ported
    }

    /// h :60 `static bool snort_started();`
    /// cc :84-:85 — `return Snort::is_started();`
    pub fn snort_started() -> bool {
        true // placeholder: Snort::is_started not yet ported
    }

    /// h :61 `static bool snort_is_reloading();`
    /// cc :87-:88 — `return Snort::is_reloading();`
    pub fn snort_is_reloading() -> bool {
        false // placeholder: Snort::is_reloading not yet ported
    }

    /// h :62 `static void open_syslog();`
    /// cc :98-:102 — openlog with the s_opens counter
    pub fn open_syslog() {
        // placeholder: openlog not yet ported
    }

    /// h :63 `static void close_syslog();`
    /// cc :104-:109 — closelog with the s_opens counter
    pub fn close_syslog() {
        // placeholder: closelog not yet ported
    }

    /// h :65 `static void install_oops_handler();`
    /// cc :90-:91 — `::install_oops_handler();`
    pub fn install_oops_handler() {
        // placeholder: ::install_oops_handler not yet ported
    }

    /// h :66 `static void remove_oops_handler();`
    /// cc :93-:94 — `::remove_oops_handler();`
    pub fn remove_oops_handler() {
        // placeholder: ::remove_oops_handler not yet ported
    }

    /// h :69 `static bool inspect_rebuilt(Packet*);`
    /// cc :116-:119 — constructs a local DetectionEngine and inspects
    pub fn inspect_rebuilt(_pdu: *mut c_void) -> bool {
        true // placeholder: DetectionEngine not yet ported
    }

    /// h :72 `static uint64_t get_packet_number();`
    /// cc :126-:127 — `return pc.analyzed_pkts;`
    /// 2026-12-20: WIRED (unit 20) — the global PacketCount pc twin is
    /// landed (utils/stats/packet_count.rs, unit 17); the analyzed counter
    /// rides field 0 of pc_snapshot() (PC_NAMES row 0 "analyzed",
    /// stats.cc:139 NOW). NOTE: the spine read-leg bumps the SEPARATE
    /// context_switcher::csw_analyzed_pkts counter (spine_world.rs:212);
    /// the pc thread-local analyzed field stays 0 until a producer writes
    /// it — the face still mirrors ground 1:1 (reads pc.analyzed_pkts).
    pub fn get_packet_number() -> u64 {
        crate::utils::stats::packet_count::pc_snapshot()[0]
    }

    /// h :73 `static void show_runtime_memory_stats();`
    /// cc :129-:130 — `Profiler::show_runtime_memory_stats();`
    pub fn show_runtime_memory_stats() {
        // placeholder: Profiler not yet ported
    }

    /// h :76 `static const char* get_protocol_name(uint8_t ip_proto);`
    /// cc :136-:137 — `return ::get_protocol_name(ip_proto);`
    /// 2026-12-13: WIRED — delegates to the live log::log face (was a
    /// null placeholder). Ground pig_pen.cc:136-137 is a pure delegation
    /// to ::get_protocol_name, so the Rust face mirrors it 1:1.
    pub fn get_protocol_name(ip_proto: u8) -> *const std::os::raw::c_char {
        crate::log::log::get_protocol_name(ip_proto)
    }

    /// h :79 `static void add_shutdown_hook(void (*func)());`
    /// cc :143-:144 — `Snort::add_shutdown_hook(f);`
    pub fn add_shutdown_hook(_func: Option<unsafe extern "C" fn()>) {
        // placeholder: Snort::add_shutdown_hook not yet ported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// get_packet_number reads pc.analyzed_pkts (pig_pen.cc:126-127) via
    /// the landed packet_count twin; a fresh thread-local is 0.
    #[test]
    fn test_get_packet_number_reads_pc() {
        assert_eq!(PigPen::get_packet_number(), 0);
        crate::utils::stats::packet_count::with_pc(|pc| pc.analyzed_pkts = 42);
        assert_eq!(PigPen::get_packet_number(), 42);
        crate::utils::stats::packet_count::with_pc(|pc| pc.analyzed_pkts = 0);
    }

    /// get_module(null) is null; an unregistered name is null (the ground
    /// get_plugin nullptr posture, plugin_manager.cc:987-996).
    #[test]
    fn test_get_module_null_and_missing() {
        assert!(unsafe { PigPen::get_module(std::ptr::null()) }.is_null());
        let name = std::ffi::CString::new("no_such_module_xyz").unwrap();
        assert!(unsafe { PigPen::get_module(name.as_ptr()) }.is_null());
    }
}