//! Unix domain connector config parity — ground `connectors/unixdomain_connector/unixdomain_connector_config.h` (row 891).
//!
//! The C header declares the class `UnixDomainConnectorConfig` (h:25-50) managing Unix domain socket connection parameters.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/connectors/unixdomain_connector/unixdomain_connector_config.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn unixdomain_connector_config_functional() {
    // The C class UnixDomainConnectorConfig exists.
    let landing = read("/opt/data/snort3-rust/src/connectors/unixdomain_connector/unixdomain_connector_config.rs");
    assert!(landing.contains("pub struct UnixDomainConnectorConfig"));
    assert!(landing.contains("pub paths: Vec<String>"));
    assert!(landing.contains("pub setup: UnixDomainConnectorSetup"));
    assert!(landing.contains("pub conn_retries: bool"));
    assert!(landing.contains("pub retry_interval: u32"));
    assert!(landing.contains("pub max_retries: u32"));
    assert!(landing.contains("pub connect_timeout_seconds: u32"));
    assert!(landing.contains("pub async_receive: bool"));
}

#[test]
fn unixdomain_connector_config_faces() {
    // The C class has a new method and enum.
    let landing = read("/opt/data/snort3-rust/src/connectors/unixdomain_connector/unixdomain_connector_config.rs");
    assert!(landing.contains("pub fn new"));
    assert!(landing.contains("pub enum UnixDomainConnectorSetup"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/connectors/unixdomain_connector/unixdomain_connector_config.rs");
    assert!(landing.contains("unixdomain_connector_config.h"));
    assert!(landing.contains("51 L"));
    assert!(landing.contains("md5 b45ed416f4103bd80ac9b5f868c8a7f2"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef UNIXDOMAIN_CONNECTOR_CONFIG_H"));
    assert!(ground.contains("class UnixDomainConnectorConfig : public snort::ConnectorConfig"));
    assert!(ground.contains("enum Setup { CALL, ANSWER }"));
    assert!(ground.contains("#endif"));
}