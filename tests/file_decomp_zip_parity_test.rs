//! ZIP file decompression parity — ground `decompress/file_decomp_zip.h` (row 891).
//!
//! The C header declares the struct `fd_ZIP_t` (h:80-104) representing the ZIP file decompressor.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/decompress/file_decomp_zip.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn file_decomp_zip_functional() {
    // The C struct fd_ZIP_t exists.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp_zip.rs");
    assert!(landing.contains("pub struct FileDecompZip"));
    assert!(landing.contains("pub progress: u32"));
    assert!(landing.contains("pub local_header: u32"));
    assert!(landing.contains("pub bitflag: u16"));
    assert!(landing.contains("pub data_descriptor: bool"));
    assert!(landing.contains("pub method: u16"));
    assert!(landing.contains("pub compressed_size: u32"));
    assert!(landing.contains("pub filename_length: u16"));
    assert!(landing.contains("pub extra_length: u16"));
    assert!(landing.contains("pub file_name: *const u8"));
    assert!(landing.contains("pub index: u32"));
    assert!(landing.contains("pub state: ZipState"));
    assert!(landing.contains("pub length: u32"));
    assert!(landing.contains("pub next: ZipState"));
    assert!(landing.contains("pub next_length: u32"));
}

#[test]
fn file_decomp_zip_faces() {
    // The C struct has a new method.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp_zip.rs");
    assert!(landing.contains("pub fn new"));
    assert!(landing.contains("impl Default for FileDecompZip"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_decomp_zip.rs");
    assert!(landing.contains("file_decomp_zip.h"));
    assert!(landing.contains("118 L"));
    assert!(landing.contains("md5 939e421bb5b8cd7c093f3ef0d4810dd5"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef FILE_DECOMP_ZIP_H"));
    assert!(ground.contains("struct fd_ZIP_t"));
    assert!(ground.contains("uint32_t progress;"));
    assert!(ground.contains("uint32_t local_header;"));
    assert!(ground.contains("uint16_t bitflag;"));
    assert!(ground.contains("bool data_descriptor;"));
    assert!(ground.contains("#endif"));
}