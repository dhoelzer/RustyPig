// http_msg_section helpers - ported from service_inspectors/http_inspect/http_msg_section.h
use std::os::raw::c_void;

pub struct HttpMsgSection {
    // Stub: C integration point.
}

impl HttpMsgSection {
    pub fn new() -> Self {
        Self {}
    }
}
