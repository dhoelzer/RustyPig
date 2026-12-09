// http_inspect_base helpers - ported from service_inspectors/http_inspect/http_inspect_base.h
use std::os::raw::c_void;

pub struct HttpInspectBase {
    // Stub: C integration point.
}

impl HttpInspectBase {
    pub fn new() -> Self {
        Self {}
    }
}
