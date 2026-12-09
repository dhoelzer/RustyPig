// tcp_state_syn_sent helpers - ported from stream/tcp/tcp_state_syn_sent.h
use std::os::raw::c_void;

pub struct TcpStateSynSent {
    // Stub: C integration point.
}

impl TcpStateSynSent {
    pub fn new() -> Self {
        Self {}
    }
}
