// tcp_state_close_wait helpers - ported from stream/tcp/tcp_state_close_wait.h
use std::os::raw::c_void;

pub struct TcpStateCloseWait {
    // Stub: C integration point.
}

impl TcpStateCloseWait {
    pub fn new() -> Self {
        Self {}
    }
}
