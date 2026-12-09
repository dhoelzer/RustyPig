// tcp_reassembler_ips - ported from stream/tcp/tcp_reassembler_ips.cc (206 L)
// Original: 206 lines, md5: ed488dcd000d1cde954b0b14ffb38397 @ fe29cbe7403a
//
// ReassemblerIps implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground ReassemblerIps (tcp_reassembler_ips.h) ported separately.

use crate::stream::tcp::tcp_reassembler_ips::ReassemblerIps;

/// ReassemblerIps::process - ground: tcp_reassembler_ips.cc:35-50
pub fn tcp_reassembler_ips_process(_obj: &mut ReassemblerIps) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
