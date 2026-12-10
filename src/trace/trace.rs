//! trace.h — trace facility (row 993).
//!
//! Ground: trace.h :20-:100 (101 L),
//! trace.cc :1-:195 (195 L).

/// DEFAULT_TRACE_LOG_LEVEL (trace.h :31).
pub const DEFAULT_TRACE_LOG_LEVEL: u8 = 1;

/// TRACE_CRITICAL_LEVEL (trace.h :32).
pub const TRACE_CRITICAL_LEVEL: u8 = 2;

/// TRACE_ERROR_LEVEL (trace.h :33).
pub const TRACE_ERROR_LEVEL: u8 = 3;

/// TRACE_WARNING_LEVEL (trace.h :34).
pub const TRACE_WARNING_LEVEL: u8 = 4;

/// TRACE_INFO_LEVEL (trace.h :35).
pub const TRACE_INFO_LEVEL: u8 = 6;

/// TRACE_DEBUG_LEVEL (trace.h :36).
pub const TRACE_DEBUG_LEVEL: u8 = 7;

/// DEFAULT_TRACE_OPTION_ID (trace.h :37).
pub const DEFAULT_TRACE_OPTION_ID: u8 = 0;

/// DEFAULT_TRACE_OPTION_NAME (trace.h :38).
pub const DEFAULT_TRACE_OPTION_NAME: &str = "all";

/// TraceOptionID (trace.h :45).
pub type TraceOptionID = u8;

/// TraceLevel (trace.h :46).
pub type TraceLevel = u8;

/// TraceOption (trace.h :55-:63).
#[derive(Debug, Clone)]
pub struct TraceOption {
    pub name: String,
    pub id: TraceOptionID,
    pub help: String,
}

impl TraceOption {
    pub fn new(name: &str, id: TraceOptionID, help: &str) -> Self {
        Self {
            name: name.to_string(),
            id,
            help: help.to_string(),
        }
    }
}

/// Trace (trace.h :65-:97).
#[derive(Debug)]
pub struct Trace {
    mod_name: String,
    option_levels: Vec<TraceLevel>,
    option_names: Vec<String>,
}

impl Trace {
    /// Create a new Trace (trace.h :68).
    pub fn new(_module: *const std::os::raw::c_void) -> Self {
        Self {
            mod_name: String::new(),
            option_levels: Vec::new(),
            option_names: Vec::new(),
        }
    }

    /// Set option (trace.h :70).
    pub fn set(&mut self, _option_name: &str, _option_level: u8, _module: *const std::os::raw::c_void) -> bool {
        // Placeholder — will be implemented when Module is landed
        false
    }

    /// Set module trace (trace.h :71).
    pub fn set_module_trace(&self) {
        // Placeholder — will be implemented when Module is landed
    }

    /// Clear (trace.h :73).
    pub fn clear(&mut self) {
        self.option_levels.clear();
        self.option_names.clear();
    }

    /// Module name (trace.h :75-:76).
    pub fn module_name(&self) -> &str {
        &self.mod_name
    }

    /// Option name (trace.h :78-:82).
    pub fn option_name(&self, index: usize) -> Option<&str> {
        self.option_names.get(index).map(|s| s.as_str())
    }

    /// Enabled (trace.h :84-:88).
    pub fn enabled(&self, trace_option_id: TraceOptionID, log_level: TraceLevel) -> bool {
        self.option_levels
            .get(trace_option_id as usize)
            .map(|&level| level >= log_level)
            .unwrap_or(false)
    }
}
