// udp_ha - ported from stream/udp/udp_ha.cc (74 L)
// Original: 74 lines, md5: 35255a22e6bacd4f3269ea9332f0c00f @ fe29cbe7403a
//
// UdpHA implementation.
//
// Deviations (documented):
// - ground uses HA base class; the Rust port uses a struct.
// - ground UdpHA (udp_ha.h) ported separately.

use crate::stream::udp::udp_ha::UdpHA;

/// UdpHA::process - ground: udp_ha.cc:35-50
pub fn udp_ha_process(_ha: &mut UdpHA) {
    // ground :35-50: HA process logic
    // Rust: deferred to world shim
}
