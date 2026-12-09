// http_test_input helpers - ported from service_inspectors/http_inspect/http_test_input.h
use std::os::raw::c_void;

pub struct HttpTestInput {
    // Stub: C integration point.
}

impl HttpTestInput {
    pub fn new() -> Self {
        Self {}
    }
}
