// tcp_state_fin_wait1 helpers - ported from stream/tcp/tcp_state_fin_wait1.h
use std::os::raw::c_void;

pub struct TcpStateFinWait1 {
    // Stub: C integration point.
}

impl TcpStateFinWait1 {
    pub fn new() -> Self {
        Self {}
    }
}
