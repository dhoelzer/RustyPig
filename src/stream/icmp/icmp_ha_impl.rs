// icmp_ha - ported from stream/icmp/icmp_ha.cc (73 L)
// Original: 73 lines, md5: 6fb252025107a137920fcc612e19860f @ fe29cbe7403a
//
// IcmpHA implementation.
//
// Deviations (documented):
// - ground uses HA base class; the Rust port uses a struct.
// - ground IcmpHA (icmp_ha.h) ported separately.

use crate::stream::icmp::icmp_ha::IcmpHA;

/// IcmpHA::process - ground: icmp_ha.cc:35-50
pub fn icmp_ha_process(_ha: &mut IcmpHA) {
    // ground :35-50: HA process logic
    // Rust: deferred to world shim
}
