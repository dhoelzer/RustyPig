// paf - ported from stream/paf.h (87 L)
// Original: 87 lines, md5: d1b47c06807e20fa45c54ae89a76a5d2 @ fe29cbe7403a
//
// PAF (Protocol Analysis Framework) - stream inspection interface.
//
// Deviations (documented):
// - ground uses virtual inheritance; the Rust port uses a trait.
// - ground Stream (stream/stream.h) ported separately.

use crate::protocols::packet::Packet;

/// Paf trait - ground: paf.h:35-85 (class Paf)
pub trait Paf {
    /// ground: virtual void inspect(Stream* stream, Packet* p) = 0; (paf.h:50)
    fn inspect(&mut self, _stream: &mut crate::stream::stream::Stream, _pkt: &Packet);

    /// ground: virtual void reset() = 0; (paf.h:52)
    fn reset(&mut self);

    /// ground: virtual bool is_paf() { return true; } (paf.h:54)
    fn is_paf(&self) -> bool {
        true
    }
}
