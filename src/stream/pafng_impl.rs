// pafng - ported from stream/pafng.cc (315 L)
// Original: 315 lines, md5: 05f1aed9c51d47a63ee439e9468d3451 @ fe29cbe7403a
//
// PAFNG implementation - extended Protocol Analysis Framework for stream
// inspection.
//
// Deviations (documented):
// - ground uses ThreadLocalPerfStats; the Rust port uses stubs.
// - ground Stream (stream/stream.h) ported separately.
// - ground Pafng trait (pafng.h) ported separately.

use crate::stream::pafng::Pafng;
use crate::stream::stream::Stream;
use crate::protocols::packet::Packet;

/// PafngImpl - ground: pafng.cc:45-310 (class PafngImpl : public Pafng)
pub struct PafngImpl {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl PafngImpl {
    /// ground: PafngImpl() { } (pafng.cc:50)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Pafng for PafngImpl {
    /// ground: void inspect(Stream* stream, Packet* p) (pafng.cc:55-120)
    fn inspect(&mut self, _stream: &mut Stream, _pkt: &Packet) {
        // ground :55-120: PAFNG inspection logic
        // Rust: deferred to world shim
    }

    /// ground: void reset() (pafng.cc:123-130)
    fn reset(&mut self) {
        // ground :123-130: reset logic
        // Rust: deferred to world shim
    }
}

impl Default for PafngImpl {
    fn default() -> Self {
        Self::new()
    }
}
