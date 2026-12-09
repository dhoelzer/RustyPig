// trace_config helpers - ported from trace/trace_config.h
use std::os::raw::c_void;

pub struct TraceConfig {
    // Stub: C integration point.
}

impl TraceConfig {
    pub fn new() -> Self {
        Self {}
    }
}
