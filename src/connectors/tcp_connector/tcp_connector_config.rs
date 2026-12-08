//! TCP connector configuration — `connectors/tcp_connector/tcp_connector_config.h` (row 159).
//!
//! Ground: `connectors/tcp_connector/tcp_connector_config.h` (44 L, md5 178af0e138fe285436ac5b2745e1d43b).
//! Author: Ed Borgoyn

/// TCP connector setup mode (h:27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpConnectorSetup {
    Call,
    Answer,
}

/// TCP connector configuration (h:25-39).
///
/// The C class inherits from `snort::ConnectorConfig` and manages TCP connection parameters.
pub struct TcpConnectorConfig {
    /// Ports list (h:33).
    pub ports: Vec<String>,
    /// Address (h:34).
    pub address: String,
    /// Setup mode (h:35).
    pub setup: TcpConnectorSetup,
    /// Async receive flag (h:36).
    pub async_receive: bool,
}

impl TcpConnectorConfig {
    /// Create a new config (h:29-31).
    pub fn new() -> Self {
        Self {
            ports: Vec::new(),
            address: String::new(),
            setup: TcpConnectorSetup::Call,
            async_receive: true,
        }
    }
}

impl Default for TcpConnectorConfig {
    fn default() -> Self {
        Self::new()
    }
}
