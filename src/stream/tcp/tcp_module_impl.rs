// tcp_module - ported from stream/tcp/tcp_module.cc (461 L)
// Original: 461 lines, md5: 1a9088042b2cf0b08971113ded2d7e60 @ fe29cbe7403a
//
// TcpModule implementation.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.
// - ground TcpModule (tcp_module.h) ported separately.

use crate::stream::tcp::tcp_module::TcpModule;

/// TcpModule::get_name - ground: tcp_module.cc:35-40
pub fn tcp_module_get_name() -> &'static str {
    // ground :37: return "tcp";
    "tcp"
}
