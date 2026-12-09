// tcp_event_logger helpers - ported from stream/tcp/tcp_event_logger.h
use std::os::raw::c_void;

pub struct TcpEventLogger {
    // Stub: C integration point.
}

impl TcpEventLogger {
    pub fn new() -> Self {
        Self {}
    }
}
