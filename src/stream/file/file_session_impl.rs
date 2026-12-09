// file_session - ported from stream/file/file_session.cc (107 L)
// Original: 107 lines, md5: be03f4172e0c5e1c014c7330e9a9c3c9 @ fe29cbe7403a
//
// FileSession implementation.
//
// Deviations (documented):
// - ground uses Session base class; the Rust port uses a struct.
// - ground FileSession (file_session.h) ported separately.

use crate::stream::file::file_session::FileSession;

/// FileSession::process - ground: file_session.cc:35-50
pub fn file_session_process(_session: &mut FileSession) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
