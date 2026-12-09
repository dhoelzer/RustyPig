// tcp_reassembly_segments helpers - ported from stream/tcp/tcp_reassembly_segments.h
use std::os::raw::c_void;

pub struct TcpReassemblySegments {
    // Stub: C integration point.
}

impl TcpReassemblySegments {
    pub fn new() -> Self {
        Self {}
    }
}
