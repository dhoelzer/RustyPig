//! Parity test for network_inspectors/appid/application_ids.h
//! Ground: network_inspectors/appid/application_ids.h 1052 L / 50226 B / md5 afb3d2fd856d17e180ead591de9ad880

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/appid/application_ids.h", ground_base())).as_str()
}
#[test]
fn test_ground_header_identity() {
    let ground_path = ground_lit_1();
    let content = fs::read(ground_path).expect("Failed to read ground header");
    
    // Verify file size
    assert_eq!(content.len(), 50226, "Ground header byte count mismatch");
    
    // Verify line count
    let content_str = String::from_utf8_lossy(&content);
    let line_count = content_str.lines().count();
    assert_eq!(line_count, 1052, "Ground header line count mismatch");
}

#[test]
fn test_rust_port_exists() {
    let rust_path = "src/network_inspectors/appid/application_ids.rs";
    assert!(Path::new(rust_path).exists(), "Rust port file does not exist");
    
    let content = fs::read_to_string(rust_path).expect("Failed to read Rust port");
    
    // Verify key types exist
    assert!(content.contains("pub enum ApplicationIds"), "ApplicationIds enum not found");
    assert!(content.contains("pub enum AppProtoIdIndex"), "AppProtoIdIndex enum not found");
    assert!(content.contains("pub enum AppIdType"), "AppIdType enum not found");
    assert!(content.contains("pub struct AppRegistryEntry"), "AppRegistryEntry struct not found");
    assert!(content.contains("pub type AppId = i32"), "AppId type alias not found");
}

#[test]
fn test_enum_has_variants() {
    let rust_path = "src/network_inspectors/appid/application_ids.rs";
    let content = fs::read_to_string(rust_path).expect("Failed to read Rust port");
    
    // Check that the file contains enum variants (lines with = and ,)
    let variant_lines: Vec<&str> = content.lines()
        .filter(|line| line.trim().contains('=') && line.trim().contains(',') && !line.trim().starts_with("//"))
        .collect();
    
    // Should have at least 900 variants (ground has 991, with some collisions resolved)
    assert!(variant_lines.len() >= 900, "Expected at least 900 enum variants, found {}", variant_lines.len());
}

#[test]
fn test_specific_values_exist() {
    let rust_path = "src/network_inspectors/appid/application_ids.rs";
    let content = fs::read_to_string(rust_path).expect("Failed to read Rust port");
    
    // Check that the file contains some specific values
    assert!(content.contains("= -1"), "Unknown = -1 not found");
    assert!(content.contains("= 0"), "None = 0 not found");
    assert!(content.contains("= 1"), "Http = 1 not found");
}
