// tcp_normalizers - ported from stream/tcp/tcp_normalizers.h (157 L)
// Original: 157 lines, md5: f4b539bcf90f1066c1fa6307d90ae763 @ fe29cbe7403a
//
// Normalizers - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// Normalizers - ground: stream/tcp/tcp_normalizers.h:30-45 (class Normalizers)
pub struct Normalizers {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl Normalizers {
    /// ground: Normalizers() { } (tcp_normalizers.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for Normalizers {
    fn default() -> Self {
        Self::new()
    }
}
