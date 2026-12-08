//! TCP connector module — `connectors/tcp_connector/tcp_connector_module.h` (row 160).
//!
//! Ground: `connectors/tcp_connector/tcp_connector_module.h` (59 L, md5 6bf5ec8294270415dc0a44ffa6e8aa6d).
//! Author: Ed Borgoyn

use std::ffi::c_void;
use std::ptr;

/// TCP connector name (h:26).
pub const TCP_CONNECTOR_NAME: &str = "tcp_connector";

/// TCP connector help text (h:27).
pub const TCP_CONNECTOR_HELP: &str = "implement the tcp stream connector";

/// TCP connector module (h:29-55).
///
/// The C class inherits from `snort::Module` and manages TCP connector configuration.
pub struct TcpConnectorModule {
    /// Config set pointer (h:52).
    pub config_set: *mut c_void,
    /// Config pointer (h:53).
    pub config: *mut c_void,
}

impl TcpConnectorModule {
    /// Create a new module instance (h:31).
    pub fn new() -> Self {
        Self {
            config_set: ptr::null_mut(),
            config: ptr::null_mut(),
        }
    }
}

impl Default for TcpConnectorModule {
    fn default() -> Self {
        Self::new()
    }
}
