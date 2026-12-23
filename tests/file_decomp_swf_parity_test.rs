//! SWF file decompression parity — ground `decompress/file_decomp_swf.h` (row 891).
//!
//! The C header declares the struct `fd_SWF_t` (h:57-65) representing the SWF file decompressor.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/decompress/file_decomp_swf.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn file_decomp_swf_functional() {
    // The C struct fd_SWF_t exists.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp_swf.rs");
    assert!(landing.contains("pub struct FileDecompSwf"));
    assert!(landing.contains("pub header_bytes: [u8; 14]"));
    assert!(landing.contains("pub state: SwfState"));
    assert!(landing.contains("pub header_len: u8"));
    assert!(landing.contains("pub header_cnt: u8"));
}

#[test]
fn file_decomp_swf_faces() {
    // The C struct has a new method.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp_swf.rs");
    assert!(landing.contains("pub fn new"));
    assert!(landing.contains("impl Default for FileDecompSwf"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp_swf.rs");
    assert!(landing.contains("file_decomp_swf.h"));
    assert!(landing.contains("87 L"));
    assert!(landing.contains("md5 e2427521a8d5d891c95203c9b2387a64"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef FILE_DECOMP_SWF_H"));
    assert!(ground.contains("struct fd_SWF_t"));
    assert!(ground.contains("uint8_t Header_Bytes[SWF_MAX_HEADER];"));
    assert!(ground.contains("uint8_t State;"));
    assert!(ground.contains("#endif"));
}