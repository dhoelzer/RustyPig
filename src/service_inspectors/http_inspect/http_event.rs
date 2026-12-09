// http_event helpers - ported from service_inspectors/http_inspect/http_event.h
use std::os::raw::c_void;

pub struct HttpEvent {
    // Stub: C integration point.
}

impl HttpEvent {
    pub fn new() -> Self {
        Self {}
    }
}
