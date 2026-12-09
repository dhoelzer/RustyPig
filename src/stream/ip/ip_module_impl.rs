// ip_module - ported from stream/ip/ip_module.cc (203 L)
// Original: 203 lines, md5: 3fb9b6dbceb2bb1889336aa49819cba3 @ fe29cbe7403a
//
// IpModule implementation.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.
// - ground IpModule (ip_module.h) ported separately.

use crate::stream::ip::ip_module::IpModule;

/// IpModule::get_name - ground: ip_module.cc:35-40
pub fn ip_module_get_name() -> &'static str {
    // ground :37: return "ip";
    "ip"
}
