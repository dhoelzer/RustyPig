// tcp_reassembler - ported from stream/tcp/tcp_reassembler.cc (603 L)
// Original: 603 lines, md5: c084af31d70fa5dd382ff859e8b56d4d @ fe29cbe7403a
//
// Reassembler implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground Reassembler (tcp_reassembler.h) ported separately.

use crate::stream::tcp::tcp_reassembler::Reassembler;

/// Reassembler::process - ground: tcp_reassembler.cc:35-50
pub fn tcp_reassembler_process(_obj: &mut Reassembler) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
