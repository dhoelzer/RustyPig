// quic_events helpers - ported from pub_sub/quic_events.h
use std::os::raw::c_void;

pub struct QuicEvents {
    // Stub: C integration point.
}

impl QuicEvents {
    pub fn new() -> Self {
        Self {}
    }
}
