// tcp_reassembler_ids helpers - ported from stream/tcp/tcp_reassembler_ids.h
use std::os::raw::c_void;

pub struct TcpReassemblerIds {
    // Stub: C integration point.
}

impl TcpReassemblerIds {
    pub fn new() -> Self {
        Self {}
    }
}
