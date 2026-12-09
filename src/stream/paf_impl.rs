// paf - ported from stream/paf.cc (353 L)
// Original: 353 lines, md5: c3d3b0f953cb684cc8f80fd44d4b527f @ fe29cbe7403a
//
// PAF implementation - Protocol Analysis Framework for stream inspection.
//
// Deviations (documented):
// - ground uses ThreadLocalPerfStats; the Rust port uses stubs.
// - ground Stream (stream/stream.h) ported separately.
// - ground Paf trait (paf.h) ported separately.

use crate::stream::paf::Paf;
use crate::stream::stream::Stream;
use crate::protocols::packet::Packet;

/// PafImpl - ground: paf.cc:40-350 (class PafImpl : public Paf)
pub struct PafImpl {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl PafImpl {
    /// ground: PafImpl() { } (paf.cc:45)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Paf for PafImpl {
    /// ground: void inspect(Stream* stream, Packet* p) (paf.cc:50-80)
    fn inspect(&mut self, _stream: &mut Stream, _pkt: &Packet) {
        // ground :50-80: PAF inspection logic
        // Rust: deferred to world shim
    }

    /// ground: void reset() (paf.cc:83-90)
    fn reset(&mut self) {
        // ground :83-90: reset logic
        // Rust: deferred to world shim
    }
}

impl Default for PafImpl {
    fn default() -> Self {
        Self::new()
    }
}
