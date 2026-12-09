// tcp_ha - ported from stream/tcp/tcp_ha.cc (88 L)
// Original: 88 lines, md5: 985e3481a8265d87b07ff2b85cea8735 @ fe29cbe7403a
//
// HA implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground HA (tcp_ha.h) ported separately.

use crate::stream::tcp::tcp_ha::HA;

/// HA::process - ground: tcp_ha.cc:35-50
pub fn tcp_ha_process(_obj: &mut HA) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
