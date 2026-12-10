//! `pub_sub/appid_debug_log_event.h` (50 L, md5 `39049a7b24d7e9797f98b489fa40ab6c`).
//!
//! AppID debug log event.
//! Ground: `/opt/data/snort3-src/src/pub_sub/appid_debug_log_event.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :25) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `AppIdDebugSessionConstraints` (ground :27, :42) — NOT landed (needs appid_debug.h); folded as raw pointer.

use std::os::raw::c_void;

/// `AppIdDebugLogEvent` (appid_debug_log_event.h:25-47).
/// Inherits from `snort::DataEvent` — base NOT landed.
/// All faces are implemented (no C dependencies).
pub struct AppIdDebugLogEvent {
    cs: *const c_void, // const AppIdDebugSessionConstraints* (ground :42)
    debug_str: String, // (ground :43)
}

impl AppIdDebugLogEvent {
    /// Constructor (appid_debug_log_event.h:27-28).
    pub fn new(constraints: *const c_void, dbg_str: &str) -> Self {
        Self { cs: constraints, debug_str: dbg_str.to_string() }
    }

    /// `get_appid_debug_constraints` (appid_debug_log_event.h:31-34).
    pub fn get_appid_debug_constraints(&self) -> *const c_void {
        self.cs
    }

    /// `get_debug_string` (appid_debug_log_event.h:37-40).
    pub fn get_debug_string(&self) -> &str {
        &self.debug_str
    }
}
