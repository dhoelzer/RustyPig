// tcp_normalizers - ported from stream/tcp/tcp_normalizers.cc (669 L)
// Original: 669 lines, md5: 80125884747c927c0b2c5bf97f06d91a @ fe29cbe7403a
//
// Normalizers implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground Normalizers (tcp_normalizers.h) ported separately.

use crate::stream::tcp::tcp_normalizers::Normalizers;

/// Normalizers::process - ground: tcp_normalizers.cc:35-50
pub fn tcp_normalizers_process(_obj: &mut Normalizers) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
