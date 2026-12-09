// http_context_data helpers - ported from service_inspectors/http_inspect/http_context_data.h
use std::os::raw::c_void;

pub struct HttpContextData {
    // Stub: C integration point.
}

impl HttpContextData {
    pub fn new() -> Self {
        Self {}
    }
}
