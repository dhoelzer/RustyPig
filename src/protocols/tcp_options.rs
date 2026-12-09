// tcp_options helpers - ported from protocols/tcp_options.h
use std::os::raw::c_void;

pub struct TcpOptions {
    // Stub: C integration point.
}

impl TcpOptions {
    pub fn new() -> Self {
        Self {}
    }
}
