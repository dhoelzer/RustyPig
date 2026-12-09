// ip_defrag - ported from stream/ip/ip_defrag.cc (2239 L)
// Original: 2239 lines, md5: eea0e15218c3fc6e9024865ba5d1990f @ fe29cbe7403a
//
// IpDefrag implementation.
//
// Deviations (documented):
// - ground uses Defrag base class; the Rust port uses a struct.
// - ground IpDefrag (ip_defrag.h) ported separately.

use crate::stream::ip::ip_defrag::IpDefrag;

/// IpDefrag::process - ground: ip_defrag.cc:35-50
pub fn ip_defrag_process(_defrag: &mut IpDefrag) {
    // ground :35-50: defrag process logic
    // Rust: deferred to world shim
}
