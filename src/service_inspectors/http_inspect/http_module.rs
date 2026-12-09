// http_module helpers - ported from service_inspectors/http_inspect/http_module.h
use std::os::raw::c_void;

pub struct HttpModule {
    // Stub: C integration point.
}

impl HttpModule {
    pub fn new() -> Self {
        Self {}
    }
}
