// icmp_module - ported from stream/icmp/icmp_module.cc (100 L)
// Original: 100 lines, md5: 51120bcfe8c100702061f10c06b02c6e @ fe29cbe7403a
//
// IcmpModule implementation.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.
// - ground IcmpModule (icmp_module.h) ported separately.

use crate::stream::icmp::icmp_module::IcmpModule;

/// IcmpModule::get_name - ground: icmp_module.cc:35-40
pub fn icmp_module_get_name() -> &'static str {
    // ground :37: return "icmp";
    "icmp"
}
