// stream_user - ported from stream/user/stream_user.cc (144 L)
// Original: 144 lines, md5: e6763219e4f3938cb33c044d7fa129cb @ fe29cbe7403a
//
// StreamUser implementation.
//
// Deviations (documented):
// - ground uses Stream base class; the Rust port uses a struct.
// - ground StreamUser (stream_user.h) ported separately.

use crate::stream::user::stream_user::StreamUser;

/// StreamUser::process - ground: stream_user.cc:35-50
pub fn stream_user_process(_user: &mut StreamUser) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
