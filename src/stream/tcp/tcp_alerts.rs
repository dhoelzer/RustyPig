// tcp_alerts helpers - ported from stream/tcp/tcp_alerts.h
use std::os::raw::c_void;

pub struct TcpAlerts {
    // Stub: C integration point.
}

impl TcpAlerts {
    pub fn new() -> Self {
        Self {}
    }
}
