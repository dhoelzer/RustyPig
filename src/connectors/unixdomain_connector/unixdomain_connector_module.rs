//! Unix domain connector module — `connectors/unixdomain_connector/unixdomain_connector_module.h` (row 163).
//!
//! Ground: `connectors/unixdomain_connector/unixdomain_connector_module.h` (57 L, md5 6fe8503dfe84a32f9a3808998c378eec).
//! Author: Umang Sharma

use std::ffi::c_void;
use std::ptr;

/// Unix domain connector name (h:26).
pub const UNIXDOMAIN_CONNECTOR_NAME: &str = "unixdomain_connector";

/// Unix domain connector help text (h:27).
pub const UNIXDOMAIN_CONNECTOR_HELP: &str = "implement the unix domain stream connector";

/// Unix domain connector module (h:29-55).
///
/// The C class inherits from `snort::Module` and manages Unix domain connector configuration.
pub struct UnixDomainConnectorModule {
    /// Config set pointer (h:52).
    pub config_set: *mut c_void,
    /// Config pointer (h:53).
    pub config: *mut c_void,
}

impl UnixDomainConnectorModule {
    /// Create a new module instance (h:31).
    pub fn new() -> Self {
        Self {
            config_set: ptr::null_mut(),
            config: ptr::null_mut(),
        }
    }
}

impl Default for UnixDomainConnectorModule {
    fn default() -> Self {
        Self::new()
    }
}
