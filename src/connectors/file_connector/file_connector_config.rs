//! File connector config — `connectors/file_connector/file_connector_config.h` (row 154).
//!
//! Ground: `connectors/file_connector/file_connector_config.h` (40 L, md5 ad51961c48cdacfa091a25ed4664206b).
//! Author: Ed Borgoyn <eborgoyn@cisco.com>

/// File connector configuration (h:28-35).
///
/// The C class inherits from `snort::ConnectorConfig` and adds text_format and name fields.
pub struct FileConnectorConfig {
    /// Text format flag (h:33).
    pub text_format: bool,
    /// Name field (h:34).
    pub name: String,
}

impl Default for FileConnectorConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl FileConnectorConfig {
    /// Create a new configuration with default values (h:30-31).
    pub fn new() -> Self {
        Self {
            text_format: false,
            name: String::new(),
        }
    }
}
