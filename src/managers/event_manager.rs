//! `managers/event_manager.h` (75 L, md5 `e3f1dd80478e29b406ac46a484cdc341`).
//!
//! Factory for Loggers. OutputSet is a group of Loggers that can be attached to external data.
//! Also provides runtime logging.
//! Ground: `/opt/data/snort3-src/src/managers/event_manager.h`.
//!
//! Deviations:
//! - The C `EventManager` class — the Rust landing integrates this into this module.
//! - `Logger`, `LogApi`, `Module`, `SnortConfig`, `Packet`, `Event`, `OutputSet` — folded as raw pointers per the KD sections.
//! - `PlugInterface` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;
use std::cell::RefCell;

/// `OUTPUT_TYPE_FLAG__NONE` (event_manager.h:31).
pub const OUTPUT_TYPE_FLAG__NONE: u32 = 0x0;

/// `OUTPUT_TYPE_FLAG__ALERT` (event_manager.h:32).
pub const OUTPUT_TYPE_FLAG__ALERT: u32 = 0x1;

/// `OUTPUT_TYPE_FLAG__LOG` (event_manager.h:33).
pub const OUTPUT_TYPE_FLAG__LOG: u32 = 0x2;

/// `Output` class (event_manager.cc:39-54).
/// Wraps LogApi and Logger handler.
/// U51: made `pub` so PluginManager's pin deleter can `Box::from_raw` it
/// (mirrors ground `delete pin` polymorphism, plugin_manager.cc:172).
pub struct Output {
    #[allow(dead_code)]
    api: *const c_void,      // const LogApi*
    #[allow(dead_code)]
    handler: *mut c_void,    // Logger*
}

impl Output {
    fn new(api: *const c_void) -> Self {
        Self { api, handler: std::ptr::null_mut() }
    }
}

/// `OutputSet` struct (event_manager.cc:58-61).
/// List of Logger pointers.
struct OutputSet {
    outputs: Vec<*mut c_void>,  // list<Logger*>
}

impl OutputSet {
    fn new() -> Self {
        Self { outputs: Vec::new() }
    }
}

thread_local! {
    /// Static s_loggers (event_manager.cc:63).
    static S_LOGGERS: RefCell<OutputSet> = RefCell::new(OutputSet::new());
    
    /// Static alert_enabled (event_manager.cc:65).
    static ALERT_ENABLED: RefCell<bool> = RefCell::new(true);
    
    /// Static log_enabled (event_manager.cc:66).
    static LOG_ENABLED: RefCell<bool> = RefCell::new(true);
}

/// `EventManager` (event_manager.h:43-72).
/// Factory for Loggers.
pub struct EventManager {
    // Stub: C integration point.
}

impl EventManager {
    /// `get_interface` (event_manager.h:46).
    /// Ground: event_manager.cc:73-77
    /// Creates Output wrapper for LogApi.
    pub fn get_interface(api: *const c_void) -> *mut c_void {
        if api.is_null() {
            return std::ptr::null_mut();
        }
        let output = Box::new(Output::new(api));
        Box::into_raw(output) as *mut c_void
    }

    /// `release_plugins` (event_manager.h:47).
    /// Ground: event_manager.cc:79-82
    /// Clears the logger list.
    pub fn release_plugins() {
        S_LOGGERS.with(|loggers| {
            loggers.borrow_mut().outputs.clear();
        });
    }

    /// `instantiate` (event_manager.h:49).
    pub fn instantiate(_name: *const i8, _config: *mut c_void) {
        // Stub: C integration point.
    }

    /// `add_output` (event_manager.h:51).
    pub fn add_output(_output_set: *mut *mut c_void, _logger: *mut c_void) {
        // Stub: C integration point.
    }

    /// `copy_outputs` (event_manager.h:52).
    pub fn copy_outputs(_dst: *mut c_void, _src: *const c_void) {
        // Stub: C integration point.
    }

    /// `release_outputs` (event_manager.h:53).
    pub fn release_outputs(_output_set: *mut c_void) {
        // Stub: C integration point.
    }

    /// `open_outputs` (event_manager.h:55).
    pub fn open_outputs() {
        // Stub: C integration point.
    }

    /// `close_outputs` (event_manager.h:56).
    pub fn close_outputs() {
        // Stub: C integration point.
    }

    /// `reload_outputs` (event_manager.h:57).
    pub fn reload_outputs() {
        // Stub: C integration point.
    }

    /// `call_alerters` (event_manager.h:59).
    pub fn call_alerters(
        _output_set: *const c_void,
        _packet: *mut c_void,
        _message: *const i8,
        _event: *const c_void,
    ) {
        // Stub: C integration point.
    }

    /// `call_loggers` (event_manager.h:60).
    pub fn call_loggers(
        _output_set: *const c_void,
        _packet: *mut c_void,
        _message: *const i8,
        _event: *mut c_void,
    ) {
        // Stub: C integration point.
    }

    /// `enable_alerts` (event_manager.h:62).
    /// Ground: event_manager.cc:230-232
    /// Sets the alert_enabled flag.
    pub fn enable_alerts(b: bool) {
        ALERT_ENABLED.with(|flag| {
            *flag.borrow_mut() = b;
        });
    }

    /// `enable_logs` (event_manager.h:63).
    /// Ground: event_manager.cc:234-236
    /// Sets the log_enabled flag.
    pub fn enable_logs(b: bool) {
        LOG_ENABLED.with(|flag| {
            *flag.borrow_mut() = b;
        });
    }
}
