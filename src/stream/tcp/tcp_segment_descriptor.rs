// tcp_segment_descriptor helpers - ported from stream/tcp/tcp_segment_descriptor.h
use std::os::raw::c_void;

pub struct TcpSegmentDescriptor {
    // Stub: C integration point.
}

impl TcpSegmentDescriptor {
    pub fn new() -> Self {
        Self {}
    }
}
