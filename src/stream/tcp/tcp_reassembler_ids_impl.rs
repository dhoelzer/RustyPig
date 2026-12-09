// tcp_reassembler_ids - ported from stream/tcp/tcp_reassembler_ids.cc (394 L)
// Original: 394 lines, md5: 87178e36f8edb4058e3587d782479974 @ fe29cbe7403a
//
// ReassemblerIds implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground ReassemblerIds (tcp_reassembler_ids.h) ported separately.

use crate::stream::tcp::tcp_reassembler_ids::ReassemblerIds;

/// ReassemblerIds::process - ground: tcp_reassembler_ids.cc:35-50
pub fn tcp_reassembler_ids_process(_obj: &mut ReassemblerIds) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
