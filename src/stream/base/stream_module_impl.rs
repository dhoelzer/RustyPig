// stream_module - ported from stream/base/stream_module.cc (825 L)
// Original: 825 lines, md5: 4bed3731f6663e171a4bc5fe87734b35 @ fe29cbe7403a
//
// StreamModule implementation.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.
// - ground StreamModule (stream_module.h) ported separately.

use crate::stream::base::stream_module::StreamModule;

/// StreamModule::get_name - ground: stream_module.cc:35-40
pub fn stream_module_get_name() -> &'static str {
    // ground :37: return "stream";
    "stream"
}
