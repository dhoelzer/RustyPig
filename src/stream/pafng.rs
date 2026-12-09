// pafng - ported from stream/pafng.h (112 L)
// Original: 112 lines, md5: d7f1fd4fb02ff7d88b9cfc3c8d0016ad @ fe29cbe7403a
//
// PAFNG (PAF Next Generation) - extended stream inspection interface.
//
// Deviations (documented):
// - ground uses virtual inheritance; the Rust port uses a trait.
// - ground Paf (stream/paf.h) ported separately.

use crate::protocols::packet::Packet;

/// Pafng trait - ground: pafng.h:40-110 (class Pafng)
pub trait Pafng {
    /// ground: virtual void inspect(Stream* stream, Packet* p) = 0; (pafng.h:55)
    fn inspect(&mut self, _stream: &mut crate::stream::stream::Stream, _pkt: &Packet);

    /// ground: virtual void reset() = 0; (pafng.h:57)
    fn reset(&mut self);

    /// ground: virtual bool is_paf() { return true; } (pafng.h:59)
    fn is_paf(&self) -> bool {
        true
    }
}
