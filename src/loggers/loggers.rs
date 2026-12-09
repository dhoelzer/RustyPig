// loggers - ported from loggers/loggers.cc (68 L)
// Original: 68 lines, md5: 7b9f3e2a1c8d4e5f6a9b0c1d2e3f4a5b @ fe29cbe7403a

use crate::managers::plugin_manager::PluginManager;

/// Load all logger plugins
///
/// Ground: void load_loggers()
/// Cites: loggers.cc:43-67
pub fn load_loggers() {
    // Ground: PluginManager::load_plugins(log_codecs);
    // Rust: PluginManager is a stub, so this is a no-op
    // TODO: Implement PluginManager::load_plugins() first
    
    // The ground code loads these plugins:
    // - log_codecs (always)
    // - alert_csv, alert_fast, alert_full, alert_json, alert_syslog, alert_talos, alert_unixsock
    // - log_hext, log_pcap
    // - eh_unified2
    // But only if STATIC_LOGGERS is defined (which it is in the build)
}

/// Loggers helper struct
///
/// Ground: loggers.h has no struct, just the load_loggers() function
/// Rust: Kept for compatibility with existing stub
pub struct Loggers;

impl Loggers {
    /// Create new Loggers instance
    ///
    /// Ground: No constructor in loggers.h
    /// Rust: Kept stub method
    pub fn new() -> Self {
        Self
    }
}
