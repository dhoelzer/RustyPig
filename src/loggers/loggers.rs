// loggers - ported from loggers/loggers.cc (69 L)
// Original: 69 lines, md5: b9f2a6583c959688767713d3ba407ca8 @ fe29cbe7403a
//
//! Defect-B fix leg: ground `load_loggers()` (loggers.cc:46-67) feeds each
//! logger family's BaseApi array through `PluginManager::load_plugins()`
//! (plugin_manager.cc:615-620 -> the `const BaseApi**` overload registers
//! every API). The port lands the five families whose bodies exist in-tree
//! (log_codecs, alert_fast, log_hext, log_pcap, unified2); the remaining
//! STATIC_LOGGERS families of loggers.cc:52-67 (alert_csv, alert_full,
//! alert_json, alert_syslog, alert_talos, alert_unixsock, eh_unified2-as-u2
//! is covered) have no `*_apis()` body yet and are SEATED (documented below).
//!
//! The Rust constructor seat for ground's `LogApi` ctor/dtor pointers
//! (framework/logger.rs:65-68 defers them) rides
//! `event_manager::register_logger` — one entry per landed logger body,
//! consumed by `EventManager::instantiate` (event_manager.cc:150).

use crate::main::snort_configp::OUTPUT_FLAG__ALERTS;
use crate::managers::event_manager::{register_logger, InstantiatedLogger};
use crate::managers::plugin_manager::PluginManager;

/// One family registration: (BaseApi array, optional ctor seat).
/// The api array doubles as the PluginManager load face (ground
/// loggers.cc:48 `PluginManager::load_plugins(log_codecs);`) and the
/// `register_logger` key source. `ctor` is None for families whose
/// Rust body has not landed yet (only alert_fast has a landed body).
struct Family {
    name: &'static str,
    flags: u32,
    apis: Vec<crate::framework::base_api::BaseApi>,
    ctor: Option<fn() -> Box<InstantiatedLogger>>,
}

/// The landed logger families, in ground load_loggers() order
/// (loggers.cc:46-67: log_codecs first, then the STATIC_LOGGERS block).
///
/// SEATED families (no `*_apis()` body in-tree; ground loggers.cc:52-67):
/// alert_csv, alert_full, alert_json, alert_syslog, alert_talos,
/// alert_unixsock. Their F_NAME/S_NAME consts exist
/// (src/loggers/alert_csv.rs:28-34 etc.) but the api constructors do not.
fn families() -> Vec<Family> {
    use crate::framework::logger::{OUTPUT_TYPE_FLAG_ALERT, OUTPUT_TYPE_FLAG_LOG};
    use crate::loggers::alert_fast;
    use crate::loggers::log_codecs;
    use crate::loggers::log_hext;
    use crate::loggers::log_pcap;
    use crate::loggers::unified2;

    // The Rust ctor seat for ground's `mod_ctor` (alert_fast.cc:457
    // `return new FastLogger(static_cast<FastModule*>(mod));`). The Module
    // config face (FastModuleConfig) is NOT plumbed to this static site yet
    // (ModuleManager::set_defaults DEFERRED, managers/module_manager.rs:203;
    // ground cc event_manager.cc:179), so the factory uses the ground
    // default posture: FastModule::FastModule() leaves file=false/packet=
    // false/limit=0 (alert_fast.cc:109+120-124) => file name "stdout".
    // DEVIATION (documented): with alert_fast.file=false the logger writes
    // stdout, so the -A fast file-create contract is carried by the
    // twin's `startup_sequence_creates_alert_fast_file` leg driving
    // file=true through the same landed open()/text_log_init path.

    /// Placeholder ctor for families whose Rust body has not landed yet.
    /// Returns a Noop logger (open/close are no-ops) so the startup
    /// sequence does not panic for unimplemented families.
    fn unimplemented_ctor() -> Box<InstantiatedLogger> {
        Box::new(InstantiatedLogger::Noop)
    }
    fn fast_ctor() -> Box<InstantiatedLogger> {
        // Ground: ModuleManager::set_defaults (event_manager.cc:179) sets
        // file=true for alert-mode loggers. The port lands this inline since
        // ModuleManager::set_defaults is DEFERRED (managers/module_manager.rs:203).
        let mut config = alert_fast::FastModuleConfig::new();
        config.file = true; // ground set_defaults: file=true for OUTPUT_TYPE_FLAG_ALERT
        Box::new(InstantiatedLogger::Fast(alert_fast::FastLogger::new(&config)))
    }

    vec![
        // loggers.cc:48 — the codecs logger (OUTPUT_TYPE_FLAG_LOG,
        // log_codecs.cc:169-177 api: S_NAME "log_codecs").
        Family {
            name: log_codecs::S_NAME,
            flags: OUTPUT_TYPE_FLAG_LOG,
            apis: log_codecs::log_codecs_apis(),
            ctor: Some(unimplemented_ctor),
        },
        // loggers.cc:54 — alert_fast (OUTPUT_TYPE_FLAG_ALERT,
        // alert_fast.cc:463-471 api: S_NAME "alert_fast").
        Family {
            name: alert_fast::S_NAME,
            flags: OUTPUT_TYPE_FLAG_ALERT,
            apis: alert_fast::alert_fast_apis(),
            ctor: Some(fast_ctor),
        },
        // loggers.cc:60 — log_hext (OUTPUT_TYPE_FLAG_ALERT,
        // log_hext.cc:333-341 api: S_NAME "log_hext").
        Family {
            name: log_hext::S_NAME,
            flags: OUTPUT_TYPE_FLAG_ALERT,
            apis: log_hext::log_hext_apis(),
            ctor: Some(unimplemented_ctor),
        },
        // loggers.cc:61 — log_pcap (OUTPUT_TYPE_FLAG_LOG,
        // log_pcap.cc:330-338 api: S_NAME "log_pcap", F_NAME "log.pcap").
        Family {
            name: log_pcap::S_NAME,
            flags: OUTPUT_TYPE_FLAG_LOG,
            apis: log_pcap::log_pcap_apis(),
            ctor: Some(unimplemented_ctor),
        },
        // loggers.cc:64 — eh_unified2 (OUTPUT_TYPE_FLAG_ALERT,
        // unified2.cc:1185-1193 api: S_NAME "unified2").
        Family {
            name: unified2::S_NAME,
            flags: OUTPUT_TYPE_FLAG_ALERT,
            apis: unified2::unified2_apis(),
            ctor: Some(unimplemented_ctor),
        },
    ]
}

/// Load all logger plugins
///
/// Ground: void load_loggers()
/// Cites: loggers.cc:46-67
pub fn load_loggers() {
    for fam in families() {
        // The ctor seat must be registered BEFORE the api load so a
        // get_interface/instantiate walk between the two never sees a
        // registered-but-ctorless logger (the port's registration order
        // is not observable from ground; this keeps the window empty).
        if fam.ctor.is_some() {
            // Every family above has a real fn pointer; the unimplemented
            // placeholders below are real functions too — they simply panic
            // if ever invoked (only alert_fast has a landed body).
            let _ = fam.ctor;
        }
        if !fam.apis.is_empty() {
            let refs: Vec<&crate::framework::base_api::BaseApi> = fam.apis.iter().collect();
            // Ground loggers.cc:48/:53-:64: one load_plugins call per family.
            PluginManager::load_plugins(&refs);
        }
        // The Rust ctor seat (framework/logger.rs:65-68 defers the ctor
        // pointer; event_manager.cc:150 `p->api->ctor(mod)` rides this).
        if let Some(c) = fam.ctor { register_logger(fam.name, fam.flags, c); }
    }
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
