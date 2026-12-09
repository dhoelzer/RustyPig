// ips_stream_reassemble - ported from stream/tcp/ips_stream_reassemble.cc (319 L)
// Original: 319 lines, md5: 660abf22fa1038d4d6c1d61dbb913eb1 @ fe29cbe7403a
//
// IpsStreamReassemble implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground IpsStreamReassemble (ips_stream_reassemble.h) ported separately.

use crate::stream::tcp::ips_stream_reassemble::IpsStreamReassemble;

/// IpsStreamReassemble::process - ground: ips_stream_reassemble.cc:35-50
pub fn ips_stream_reassemble_process(_obj: &mut IpsStreamReassemble) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
