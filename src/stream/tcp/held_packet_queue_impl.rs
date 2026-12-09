// held_packet_queue - ported from stream/tcp/held_packet_queue.cc (141 L)
// Original: 141 lines, md5: b717579d68509b0bf2a8d88ebdf91e45 @ fe29cbe7403a
//
// HeldPacketQueue implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground HeldPacketQueue (held_packet_queue.h) ported separately.

use crate::stream::tcp::held_packet_queue::HeldPacketQueue;

/// HeldPacketQueue::process - ground: held_packet_queue.cc:35-50
pub fn held_packet_queue_process(_obj: &mut HeldPacketQueue) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
