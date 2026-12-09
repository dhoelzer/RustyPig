// udp_module - ported from stream/udp/udp_module.cc (99 L)
// Original: 99 lines, md5: e6b313a43e5168a99b45650ccd1f5584 @ fe29cbe7403a
//
// UdpModule implementation.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.
// - ground UdpModule (udp_module.h) ported separately.

use crate::stream::udp::udp_module::UdpModule;

/// UdpModule::get_name - ground: udp_module.cc:35-40
pub fn udp_module_get_name() -> &'static str {
    // ground :37: return "udp";
    "udp"
}
