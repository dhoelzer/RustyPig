//! OLE header parsing parity — ground `decompress/file_oleheader.h` (row 891).
//!
//! The C header declares the class `OleHeader` (h:59-109) representing OLE file headers.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/decompress/file_oleheader.h", ground_base())).as_str()
}
fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn file_oleheader_functional() {
    // The C class OleHeader exists.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_oleheader.rs");
    assert!(landing.contains("pub struct OleHeader"));
    assert!(landing.contains("pub sig: [u8; 8]"));
    assert!(landing.contains("pub minor_version: u16"));
    assert!(landing.contains("pub major_version: u16"));
    assert!(landing.contains("pub byte_order: u16"));
    assert!(landing.contains("pub sector_size: u16"));
    assert!(landing.contains("pub mini_sector_size: u16"));
    assert!(landing.contains("pub dir_sector_count: i32"));
    assert!(landing.contains("pub first_dir: i32"));
    assert!(landing.contains("pub difat_count: i32"));
    assert!(landing.contains("pub fat_sector_count: i32"));
    assert!(landing.contains("pub minifat_cutoff: u32"));
    assert!(landing.contains("pub first_minifat: i32"));
    assert!(landing.contains("pub minifat_count: i32"));
    assert!(landing.contains("pub first_difat: i32"));
    assert!(landing.contains("pub difat_array: [i32; MAX_DIFAT_SECTORS]"));
    assert!(landing.contains("pub byte_order_endian: ByteOrderEndianess"));
}

#[test]
fn file_oleheader_faces() {
    // The C class has a new method.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_oleheader.rs");
    assert!(landing.contains("pub fn new"));
    assert!(landing.contains("impl Default for OleHeader"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_oleheader.rs");
    assert!(landing.contains("file_oleheader.h"));
    assert!(landing.contains("112 L"));
    assert!(landing.contains("md5 66fc9dcdaf8dceabc4f1e9a37575deac"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read(ground_lit_1());
    assert!(ground.contains("#ifndef FILE_OLE_HEADER_H"));
    assert!(ground.contains("class OleHeader"));
    assert!(ground.contains("unsigned char sig[8] = {};"));
    assert!(ground.contains("uint16_t minor_version = 0;"));
    assert!(ground.contains("int32_t first_dir = -1;"));
    assert!(ground.contains("#endif"));
}