// held_packet_queue - ported from stream/tcp/held_packet_queue.h (117 L)
// Original: 117 lines, md5: 2cdaa3a17e97504d66aede8f6bdbd6eb @ fe29cbe7403a
//
// HeldPacketQueue - TCP stream component.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.

/// HeldPacketQueue - ground: stream/tcp/held_packet_queue.h:30-45 (class HeldPacketQueue)
pub struct HeldPacketQueue {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl HeldPacketQueue {
    /// ground: HeldPacketQueue() { } (held_packet_queue.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for HeldPacketQueue {
    fn default() -> Self {
        Self::new()
    }
}
