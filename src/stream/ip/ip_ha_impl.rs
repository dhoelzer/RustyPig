// ip_ha - ported from stream/ip/ip_ha.cc (75 L)
// Original: 75 lines, md5: 13319ee0c334ec4a1212244831358f87 @ fe29cbe7403a
//
// IpHA implementation.
//
// Deviations (documented):
// - ground uses HA base class; the Rust port uses a struct.
// - ground IpHA (ip_ha.h) ported separately.

use crate::stream::ip::ip_ha::IpHA;

/// IpHA::process - ground: ip_ha.cc:35-50
pub fn ip_ha_process(_ha: &mut IpHA) {
    // ground :35-50: HA process logic
    // Rust: deferred to world shim
}
