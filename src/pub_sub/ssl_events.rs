// ssl_events helpers - ported from pub_sub/ssl_events.h
use std::os::raw::c_void;

pub struct SslEvents {
    // Stub: C integration point.
}

impl SslEvents {
    pub fn new() -> Self {
        Self {}
    }
}
