// tcp_normalizer - ported from stream/tcp/tcp_normalizer.cc (687 L)
// Original: 687 lines, md5: 94d5a142ae6d2f3a9568c68e7ddfbbb4 @ fe29cbe7403a
//
// Normalizer implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground Normalizer (tcp_normalizer.h) ported separately.

use crate::stream::tcp::tcp_normalizer::Normalizer;

/// Normalizer::process - ground: tcp_normalizer.cc:35-50
pub fn tcp_normalizer_process(_obj: &mut Normalizer) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
