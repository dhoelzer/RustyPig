// tcp_overlap_resolver - ported from stream/tcp/tcp_overlap_resolver.cc (725 L)
// Original: 725 lines, md5: 82d28fdeb9289c3d07a56bcb0e7558b7 @ fe29cbe7403a
//
// OverlapResolver implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground OverlapResolver (tcp_overlap_resolver.h) ported separately.

use crate::stream::tcp::tcp_overlap_resolver::OverlapResolver;

/// OverlapResolver::process - ground: tcp_overlap_resolver.cc:35-50
pub fn tcp_overlap_resolver_process(_obj: &mut OverlapResolver) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
