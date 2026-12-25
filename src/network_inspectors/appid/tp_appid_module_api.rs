//! Port of snort3 src/network_inspectors/appid/tp_appid_module_api.h:
//! the third-party (TP) module data faces — API version, profiler
//! function table and module config. Ground: tp_appid_module_api.h
//! 96 L.
//!
//! Fold notes (house style — every implemented face cites its ground
//! line range):
//! * `#define THIRD_PARTY_APPID_API_VERSION 6` (h:31) folds to a const.
//! * `struct TPAppidProfilerFunctions` (h:33-37) folds to a struct of
//!   raw function pointers (ground `void* (*appid_malloc)(size_t)` /
//!   `void (*appid_free)(void*)`).
//! * `class ThirdPartyConfig` (h:39-50) is a pure data struct — folds
//!   to a Rust struct with the ground NSDMI defaults. The ground
//!   `std::string tp_appid_config` folds to `String`.
//! * `class ThirdPartyAppIdContext` (h:52-95) DOCUMENTED-DEFERRED —
//!   the virtual context class needs the TP library load / version
//!   counter / reload-in-progress seats (dlopen face unported).

/// Ground h:31 `THIRD_PARTY_APPID_API_VERSION 6`.
pub const THIRD_PARTY_APPID_API_VERSION: u32 = 6;

/// Port of the ground `struct TPAppidProfilerFunctions` (h:33-37).
/// Function-pointer seat (ground `void* (*appid_malloc)(size_t)` and
/// `void (*appid_free)(void*)`); both default to null.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TpAppidProfilerFunctions {
    /// Ground h:35 `void* (*appid_malloc)(size_t)`.
    pub appid_malloc: Option<unsafe extern "C" fn(usize) -> *mut core::ffi::c_void>,
    /// Ground h:36 `void (*appid_free)(void*)`.
    pub appid_free: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>,
}

impl Default for TpAppidProfilerFunctions {
    fn default() -> Self {
        Self {
            appid_malloc: None,
            appid_free: None,
        }
    }
}

/// Port of the ground `class ThirdPartyConfig` (h:39-50). Pure data
/// struct; ground NSDMI defaults preserved.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ThirdPartyConfig {
    /// Ground h:42 `uint32_t chp_body_collection_max = 0`.
    pub chp_body_collection_max: u32,
    /// Ground h:43 `bool ftp_userid_disabled = false`.
    pub ftp_userid_disabled: bool,
    /// Ground h:44 `bool chp_body_collection_disabled = false`.
    pub chp_body_collection_disabled: bool,
    /// Ground h:45 `bool tp_allow_probes = false`.
    pub tp_allow_probes: bool,
    /// Ground h:46 `std::string tp_appid_config` (default empty).
    pub tp_appid_config: String,
    /// Ground h:47 `bool tp_appid_stats_enable = false`.
    pub tp_appid_stats_enable: bool,
    /// Ground h:48 `bool tp_appid_config_dump = false`.
    pub tp_appid_config_dump: bool,
    /// Ground h:49 `TPAppidProfilerFunctions tp_appid_profiler_functions = {}`.
    pub tp_appid_profiler_functions: TpAppidProfilerFunctions,
}

// Ground `class ThirdPartyAppIdContext` (h:52-95) — DOCUMENTED-DEFERRED:
// the virtual context class needs the TP library load / version counter
// / reload-in-progress seats (dlopen face unported).
