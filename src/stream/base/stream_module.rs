// stream_module helpers - ported from stream/base/stream_module.h
use std::os::raw::c_void;

pub struct StreamModule {
    // Stub: C integration point.
}

impl StreamModule {
    pub fn new() -> Self {
        Self {}
    }
}
