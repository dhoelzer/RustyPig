// stream_ha - ported from stream/base/stream_ha.cc (315 L)
// Original: 315 lines, md5: 70eb093d1c8b4f5728ddbbd1ff9e2bbc @ fe29cbe7403a
//
// StreamHA implementation.
//
// Deviations (documented):
// - ground uses HA base class; the Rust port uses a struct.
// - ground StreamHA (stream_ha.h) ported separately.

use crate::stream::base::stream_ha::StreamHA;

/// StreamHA::process - ground: stream_ha.cc:35-50
pub fn stream_ha_process(_ha: &mut StreamHA) {
    // ground :35-50: HA process logic
    // Rust: deferred to world shim
}
