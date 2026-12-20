//! `managers/trace_logger_manager.h` (51 L, md5 `132e1246a32b1ccd8e3ee9b59460730f`).
//!
//! Central manager for trace logger plugins.
//! Ground: `/opt/data/snort3-src/src/managers/trace_logger_manager.h`.
//!
//! Deviations:
//! - The C `TraceLoggerManager` class — the Rust landing integrates this into this module.
//! - `TraceLogApi`, `TraceLoggerPlug`, `TraceConfig` — folded as raw pointers per the KD sections.
//! - `PlugInterface` — folded as raw pointer per the KD sections.

use std::os::raw::c_void;
use std::cell::RefCell;
use std::collections::HashMap;

use crate::framework::tracer::TraceLogApiRecord;
use crate::managers::plug_interface::PlugInterface;

/// PlugInterface subclass for trace loggers (trace_logger_manager.cc:46-68).
///
/// Ground `TracePlugIntf`: `PlugInterface` base + `api` seat (:66) +
/// `thread_loggers` vector (:67). The ground ctor (:48) just stores `api`;
/// the dtor (:50-54) `term_logger(i)`s every seat. The lifecycle faces
/// (`thread_init`/`thread_term` :101-114, `instantiate` :94-98) and
/// `init_logger`/`term_logger` (:73-91) drive `api->ctor`/`api->dtor` +
/// `PluginManager::get_module` + `ThreadConfig::get_instance_max` — the
/// Module/search/trace-logger runtime (WALLED), so their bodies are NOT
/// ported (CITED-DEV). The wrapper itself + the api seat ARE landed.
pub struct TracePlugIntf {
    pub base: PlugInterface,
    pub api: *const TraceLogApiRecord,
    /// `thread_loggers` vector (:67) — TraceLoggerPlug* seats, WALLED (empty).
    pub thread_loggers: Vec<*mut c_void>,
}

impl TracePlugIntf {
    /// Constructor (trace_logger_manager.cc:48) — stores api.
    pub fn new(api: *const TraceLogApiRecord) -> Self {
        TracePlugIntf {
            base: PlugInterface::new(),
            api,
            thread_loggers: Vec::new(),
        }
    }
}

/// `TraceLoggerManager` (trace_logger_manager.h:30-40).
/// Central manager for trace logger plugins.
pub struct TraceLoggerManager {
    // Stub: C integration point.
}

thread_local! {
    /// Thread-local trace logger instances map (trace_logger_manager.cc).
    /// Key: logger_name, Value: TracePlugIntf*
    static TRACE_LOGGERS: RefCell<HashMap<String, *mut c_void>> = RefCell::new(HashMap::new());
}

impl TraceLoggerManager {
    /// `get_interface` (trace_logger_manager.cc:70-71).
    ///
    /// Ground (verbatim):
    /// ```text
    /// class PlugInterface* TraceLoggerManager::get_interface(const snort::TraceLogApi* api)
    /// { return new TracePlugIntf(api); }
    /// ```
    /// UNCONDITIONAL: no null guard — the ground ctor just stores `api`
    /// (trace_logger_manager.cc:48), so a null api still boxes a wrapper.
    /// The wrapper's lifecycle faces (thread_init/thread_term/instantiate)
    /// are NOT ported — they drive the trace-logger/Module runtime (WALLED,
    /// CITED-DEV in the TracePlugIntf doc).
    pub fn get_interface(api: *const c_void) -> *mut c_void {
        let plug = Box::new(TracePlugIntf::new(api as *const TraceLogApiRecord));
        Box::into_raw(plug) as *mut c_void
    }

    /// `get_logger` (trace_logger_manager.h:34).
    /// Ground: trace_logger_manager.cc:112-119
    /// Returns the trace logger for the current thread instance.
    pub fn get_logger(name: *const i8) -> *mut c_void {
        if name.is_null() {
            return std::ptr::null_mut();
        }
        unsafe {
            let name_str = std::ffi::CStr::from_ptr(name).to_str().unwrap_or("");
            TRACE_LOGGERS.with(|loggers| {
                let loggers = loggers.borrow();
                *loggers.get(name_str).unwrap_or(&std::ptr::null_mut())
            })
        }
    }

    /// `set_logger` (trace_logger_manager.h:35).
    /// Ground: trace_logger_manager.cc:121-129
    /// Instantiates and returns the trace logger for the current thread instance.
    pub fn set_logger(name: *const i8) -> *mut c_void {
        if name.is_null() {
            return std::ptr::null_mut();
        }
        unsafe {
            let name_str = std::ffi::CStr::from_ptr(name).to_str().unwrap_or("");
            // Ground: PluginManager::get_interface(name) -> TracePlugIntf
            // Ground: PluginManager::get_module(name) -> Module
            // Ground: intf->init_logger(instance, mod)
            // For now, just store the api pointer
            TRACE_LOGGERS.with(|loggers| {
                let mut loggers = loggers.borrow_mut();
                // Placeholder: store a null pointer for this logger
                loggers.insert(name_str.to_string(), std::ptr::null_mut());
                std::ptr::null_mut()
            })
        }
    }

    /// `instantiate_default_loggers` (trace_logger_manager.h:36).
    /// Ground: trace_logger_manager.cc:131-142
    /// Instantiates default trace loggers from TraceConfig::output_traces.
    pub fn instantiate_default_loggers(_config: *const c_void) {
        // Ground: for ( const auto& s : tc->output_traces ) { ... }
        // Stub: pending PluginManager integration
    }
}
