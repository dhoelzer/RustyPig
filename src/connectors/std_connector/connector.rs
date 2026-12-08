//! Standard connector — `connectors/std_connector/std_connector.h` (row 156).
//!
//! Ground: `connectors/std_connector/std_connector.h` (112 L, md5 ec7cb5eab441d57e7410dedf0ec21d9f).
//! Author: Vitalii Horbatov <vhorbato@cisco.com>

use std::ffi::c_void;
use std::ptr;

/// Standard connector name constant (h:35).
pub const STD_CONNECTOR_NAME: &str = "std_connector";

/// Standard connector help text constant (h:36).
pub const STD_CONNECTOR_HELP: &str = "implement the stdout/stdin based connector";

/// Standard connector config (h:46-51).
///
/// The C class inherits from `snort::ConnectorConfig` with fields `buffer_size`, `buffer`, and `output`.
pub struct StdConnectorConfig {
    /// Buffer size (h:49).
    pub buffer_size: u32,
    /// Buffer pointer (h:50).
    pub buffer: *mut c_void,
    /// Output target (h:51).
    pub output: String,
}

impl Default for StdConnectorConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl StdConnectorConfig {
    /// Create a new config (h:47).
    pub fn new() -> Self {
        Self {
            buffer_size: 0,
            buffer: ptr::null_mut(),
            output: String::from("stdout"),
        }
    }
}

/// Standard connector module (h:57-83).
///
/// The C class inherits from `snort::Module` and implements the standard connector plugin.
pub struct StdConnectorModule {
    /// Configuration set (h:81).
    pub config_set: *mut c_void,
    /// Configuration pointer (h:82).
    pub config: *mut c_void,
}

impl Default for StdConnectorModule {
    fn default() -> Self {
        Self::new()
    }
}

impl StdConnectorModule {
    /// Create a new module instance (h:59).
    pub fn new() -> Self {
        Self {
            config_set: ptr::null_mut(),
            config: ptr::null_mut(),
        }
    }
}

/// Standard connector common (h:89-95).
///
/// The C class inherits from `snort::ConnectorCommon`.
pub struct StdConnectorCommon {
    /// Buffer list pointer (h:94).
    pub buffers: *mut c_void,
}

/// Standard connector (h:97-112).
///
/// The C class inherits from `snort::Connector`.
pub struct StdConnector {
    /// Buffered flag (h:110).
    pub buffered: bool,
    /// Text log pointer (h:111).
    pub text_log: *mut c_void,
    /// Writer pointer (h:112).
    pub writer: *mut c_void,
}

impl Default for StdConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl StdConnector {
    /// Create a new connector (h:99).
    pub fn new() -> Self {
        Self {
            buffered: false,
            text_log: ptr::null_mut(),
            writer: ptr::null_mut(),
        }
    }
}
