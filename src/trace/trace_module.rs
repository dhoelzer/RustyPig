// trace_module helpers - ported from trace/trace_module.h
use std::os::raw::c_void;

pub struct TraceModule {
    // Stub: C integration point.
}

impl TraceModule {
    pub fn new() -> Self {
        Self {}
    }
}
