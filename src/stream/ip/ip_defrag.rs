// ip_defrag - ported from stream/ip/ip_defrag.h (78 L)
// Original: 78 lines, md5: eb67c2d4e72312ed4684e1b12b6f5312 @ fe29cbe7403a
//
// IpDefrag - IP defragmentation support.
//
// Deviations (documented):
// - ground uses Defrag base class; the Rust port uses a struct.

/// IpDefrag - ground: stream/ip/ip_defrag.h:30-45 (class IpDefrag)
pub struct IpDefrag {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl IpDefrag {
    /// ground: IpDefrag() { } (ip_defrag.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for IpDefrag {
    fn default() -> Self {
        Self::new()
    }
}
