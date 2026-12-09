// tcp_state_time_wait helpers - ported from stream/tcp/tcp_state_time_wait.h
use std::os::raw::c_void;

pub struct TcpStateTimeWait {
    // Stub: C integration point.
}

impl TcpStateTimeWait {
    pub fn new() -> Self {
        Self {}
    }
}
