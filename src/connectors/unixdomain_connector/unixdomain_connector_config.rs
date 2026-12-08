//! Unix domain connector config — `connectors/unixdomain_connector/unixdomain_connector_config.h` (row 162).
//!
//! Ground: `connectors/unixdomain_connector/unixdomain_connector_config.h` (51 L, md5 b45ed416f4103bd80ac9b5f868c8a7f2).
//! Author: Umang Sharma

/// Unix domain connector configuration (h:25-50).
///
/// The C class inherits from `snort::ConnectorConfig` and manages Unix domain socket connection parameters.
pub struct UnixDomainConnectorConfig {
    /// Paths (h:44).
    pub paths: Vec<String>,
    /// Setup (h:45).
    pub setup: UnixDomainConnectorSetup,
    /// Connection retries enabled (h:46).
    pub conn_retries: bool,
    /// Retry interval (h:47).
    pub retry_interval: u32,
    /// Max retries (h:48).
    pub max_retries: u32,
    /// Connect timeout seconds (h:49).
    pub connect_timeout_seconds: u32,
    /// Async receive (h:50).
    pub async_receive: bool,
}

/// Unix domain connector setup enum (h:27).
pub enum UnixDomainConnectorSetup {
    Call,
    Answer,
}

impl UnixDomainConnectorConfig {
    /// Create a new config instance (h:29-31).
    pub fn new() -> Self {
        Self {
            paths: vec![],
            setup: UnixDomainConnectorSetup::Call,
            conn_retries: false,
            retry_interval: 4,
            max_retries: 5,
            connect_timeout_seconds: 30,
            async_receive: true,
        }
    }
}

impl Default for UnixDomainConnectorConfig {
    fn default() -> Self {
        Self::new()
    }
}
