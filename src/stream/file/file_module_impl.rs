// file_module - ported from stream/file/file_module.cc (73 L)
// Original: 73 lines, md5: ee29b8ad90898ea7353c79c0a42dc625 @ fe29cbe7403a
//
// FileModule implementation.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.
// - ground FileModule (file_module.h) ported separately.

use crate::stream::file::file_module::FileModule;

/// FileModule::get_name - ground: file_module.cc:35-40
pub fn file_module_get_name() -> &'static str {
    // ground :37: return "file";
    "file"
}
