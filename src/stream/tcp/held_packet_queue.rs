// held_packet_queue helpers - ported from stream/tcp/held_packet_queue.h
use std::os::raw::c_void;

pub struct HeldPacketQueue {
    // Stub: C integration point.
}

impl HeldPacketQueue {
    pub fn new() -> Self {
        Self {}
    }
}
