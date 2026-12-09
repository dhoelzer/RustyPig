// http_test_manager helpers - ported from service_inspectors/http_inspect/http_test_manager.h
use std::os::raw::c_void;

pub struct HttpTestManager {
    // Stub: C integration point.
}

impl HttpTestManager {
    pub fn new() -> Self {
        Self {}
    }
}
