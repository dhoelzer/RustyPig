// rna_config.rs — ported from network_inspectors/rna/rna_config.h (61 L).
// Ground md5: 91bb1cd7889d0f0f637cac9b38496783 (verified 2026-12-25).
//
// Deviations (CITED-DEV):
//   - The 5 snort::*FpProcessor* fields (h:40-44) are UNPORTED classes; they
//     land as raw `*mut c_void` seats (tp_lib_handler.rs / data_purge_cmd.rs
//     house raw-pointer posture). The struct fields hold the seat; typed
//     faces are unported.
//   - `static unsigned pub_id` (h:58) is a static class member. The Rust seat
//     is `pub static RNA_CONFIG_PUB_ID: std::sync::atomic::AtomicU32` following
//     the inspector_manager.rs:138/141 AtomicU64 process-wide counter precedent
//     (C43). Ground cc:65 defines `unsigned RnaConfig::pub_id = 0`; the Rust
//     atomic seat initialises to 0, matching the C static member's default.

use std::os::raw::c_void;

/// Ground h:35-45 `struct RnaModuleConfig` — module-level RNA config.
#[derive(Debug)]
pub struct RnaModuleConfig {
    /// h:37 `std::string rna_conf_path;` — default empty string.
    pub rna_conf_path: String,

    /// h:38 `bool enable_logger = true;` — enable RNA event logging.
    pub enable_logger: bool,

    /// h:39 `bool log_when_idle = false;` — log when no new events.
    pub log_when_idle: bool,

    /// h:40 `snort::TcpFpProcessor* tcp_processor = nullptr;` — raw seat (CITED-DEV: TcpFpProcessor is unported).
    pub tcp_processor: *mut c_void,

    /// h:41 `snort::UaFpProcessor* ua_processor = nullptr;` — raw seat (CITED-DEV: UaFpProcessor is unported).
    pub ua_processor: *mut c_void,

    /// h:42 `snort::UdpFpProcessor* udp_processor = nullptr;` — raw seat (CITED-DEV: UdpFpProcessor is unported).
    pub udp_processor: *mut c_void,

    /// h:43 `snort::SmbFpProcessor* smb_processor = nullptr;` — raw seat (CITED-DEV: SmbFpProcessor is unported).
    pub smb_processor: *mut c_void,

    /// h:44 `snort::DeviceInfoFpProcessor* deviceinfo_processor = nullptr;` — raw seat (CITED-DEV: DeviceInfoFpProcessor is unported).
    pub deviceinfo_processor: *mut c_void,
}

impl Default for RnaModuleConfig {
    fn default() -> Self {
        Self {
            rna_conf_path: String::new(), // h:37 std::string default empty
            enable_logger: true,           // h:38 `bool enable_logger = true;`
            log_when_idle: false,          // h:39 `bool log_when_idle = false;`
            tcp_processor: std::ptr::null_mut(),      // h:40 `= nullptr;`
            ua_processor: std::ptr::null_mut(),       // h:41 `= nullptr;`
            udp_processor: std::ptr::null_mut(),      // h:42 `= nullptr;`
            smb_processor: std::ptr::null_mut(),      // h:43 `= nullptr;`
            deviceinfo_processor: std::ptr::null_mut(), // h:44 `= nullptr;`
        }
    }
}

impl RnaModuleConfig {
    /// Explicit constructor matching ground NSDMI defaults.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Ground h:48-59 `struct RnaConfig` — runtime RNA configuration.
/// Comment h:47: "Give default values so that RNA can work even if rna_conf_path is not provided"
#[derive(Debug)]
pub struct RnaConfig {
    /// h:50 `uint32_t update_timeout = 3600;` — 1-hour timeout in seconds.
    pub update_timeout: u32,

    /// h:51 `uint16_t max_host_client_apps = 16;` — cap on client apps per host.
    pub max_host_client_apps: u16,

    /// h:52 `uint16_t max_payloads = 100;` — cap on payloads per host.
    pub max_payloads: u16,

    /// h:53 `uint16_t max_host_services = 100;` — cap on services per host.
    pub max_host_services: u16,

    /// h:54 `uint16_t max_host_service_info = 16;` — cap on service info entries per host.
    pub max_host_service_info: u16,

    /// h:55 `bool enable_banner_grab = false;` — enable banner grabbing.
    pub enable_banner_grab: bool,

    /// h:56 `bool log_when_idle = false;` — log when idle (redundant with RnaModuleConfig? ground has both).
    pub log_when_idle: bool,

    // h:58 `static unsigned pub_id;` — the static seat is RNA_CONFIG_PUB_ID below (CITED-DEV).
}

impl Default for RnaConfig {
    fn default() -> Self {
        Self {
            update_timeout: 3600,           // h:50 `uint32_t update_timeout = 3600;`
            max_host_client_apps: 16,       // h:51 `uint16_t max_host_client_apps = 16;`
            max_payloads: 100,              // h:52 `uint16_t max_payloads = 100;`
            max_host_services: 100,         // h:53 `uint16_t max_host_services = 100;`
            max_host_service_info: 16,      // h:54 `uint16_t max_host_service_info = 16;`
            enable_banner_grab: false,      // h:55 `bool enable_banner_grab = false;`
            log_when_idle: false,           // h:56 `bool log_when_idle = false;`
        }
    }
}

impl RnaConfig {
    /// Explicit constructor matching ground NSDMI defaults.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Ground h:58 `static unsigned pub_id;` — the process-wide publisher ID for RNA events.
/// Defined in cc:65 `unsigned RnaConfig::pub_id = 0;`; cc:100-101 lazily assigns via DataBus::get_id.
/// The Rust seat is an AtomicU32 following inspector_manager.rs:138/141 AtomicU64 precedent (C43).
/// Initialised to 0, matching the C static member's default zero-init.
pub static RNA_CONFIG_PUB_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);