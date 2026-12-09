//! OLE file decompression parity — ground `decompress/file_olefile.h` (row 260).
//!
//! The C header declares the class `FileProperty` (h:94-180) representing file properties in OLE containers.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn file_olefile_functional() {
    // The C class FileProperty exists.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_olefile.rs");
    assert!(landing.contains("pub struct FileProperty"));
    assert!(landing.contains("pub name: *const u8"));
    assert!(landing.contains("pub file_type: ObjectType"));
    assert!(landing.contains("pub color: ColorFlag"));
    assert!(landing.contains("pub lef_sib_id: i32"));
    assert!(landing.contains("pub rig_sib_id: i32"));
    assert!(landing.contains("pub root_node_id: i32"));
    assert!(landing.contains("pub cls_id: [u8; 16]"));
    assert!(landing.contains("pub starting_sector: i32"));
    assert!(landing.contains("pub stream_size: i32"));
}

#[test]
fn file_olefile_faces() {
    // The C class has a new method.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_olefile.rs");
    assert!(landing.contains("pub fn new"));
    assert!(landing.contains("impl Default for FileProperty"));
}

#[test]
fn landing_doc_cites_ground_identity() {
    // The landing doc cites the ground header identity.
    let landing = read("/opt/data/snort3-rust/src/decompress/file_olefile.rs");
    assert!(landing.contains("file_olefile.h"));
    assert!(landing.contains("295 L"));
    assert!(landing.contains("md5 ccb87c55050667b164ef4613b06b9c3b"));
}

#[test]
fn ground_header_identity() {
    // Verify the ground header identity.
    let ground = read("/opt/data/snort3-src/src/decompress/file_olefile.h");
    assert!(ground.contains("#ifndef FILE_OLE_H"));
    assert!(ground.contains("struct FileProperty"));
    assert!(ground.contains("char* name = nullptr;"));
    assert!(ground.contains("object_type file_type = EMPTY;"));
    assert!(ground.contains("color_flag color = RED;"));
    assert!(ground.contains("#endif"));
}