// http_msg_header helpers - ported from service_inspectors/http_inspect/http_msg_header.h
use std::os::raw::c_void;

pub struct HttpMsgHeader {
    // Stub: C integration point.
}

impl HttpMsgHeader {
    pub fn new() -> Self {
        Self {}
    }
}
