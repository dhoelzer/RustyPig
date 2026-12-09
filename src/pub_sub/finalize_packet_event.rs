// finalize_packet_event helpers - ported from pub_sub/finalize_packet_event.h
use std::os::raw::c_void;

pub struct FinalizePacketEvent {
    // Stub: C integration point.
}

impl FinalizePacketEvent {
    pub fn new() -> Self {
        Self {}
    }
}
