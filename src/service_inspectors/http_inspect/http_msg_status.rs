// http_msg_status helpers - ported from service_inspectors/http_inspect/http_msg_status.h
use std::os::raw::c_void;

pub struct HttpMsgStatus {
    // Stub: C integration point.
}

impl HttpMsgStatus {
    pub fn new() -> Self {
        Self {}
    }
}
