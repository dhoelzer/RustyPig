// tcp_trace helpers - ported from stream/tcp/tcp_trace.h
use std::os::raw::c_void;

pub struct TcpTrace {
    // Stub: C integration point.
}

impl TcpTrace {
    pub fn new() -> Self {
        Self {}
    }
}
