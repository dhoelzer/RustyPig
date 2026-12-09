// user_module - ported from stream/user/user_module.cc (86 L)
// Original: 86 lines, md5: 26bb1d3da0310a020733614950c44bf3 @ fe29cbe7403a
//
// UserModule implementation.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.
// - ground UserModule (user_module.h) ported separately.

use crate::stream::user::user_module::UserModule;

/// UserModule::get_name - ground: user_module.cc:35-40
pub fn user_module_get_name() -> &'static str {
    // ground :37: return "user";
    "user"
}
