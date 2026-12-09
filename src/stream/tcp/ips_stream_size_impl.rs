// ips_stream_size - ported from stream/tcp/ips_stream_size.cc (228 L)
// Original: 228 lines, md5: 35918d2db54fc437f317a1df46ccd154 @ fe29cbe7403a
//
// IpsStreamSize implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground IpsStreamSize (ips_stream_size.h) ported separately.

use crate::stream::tcp::ips_stream_size::IpsStreamSize;

/// IpsStreamSize::process - ground: ips_stream_size.cc:35-50
pub fn ips_stream_size_process(_obj: &mut IpsStreamSize) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
