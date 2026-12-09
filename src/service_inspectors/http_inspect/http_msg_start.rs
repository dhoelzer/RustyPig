// http_msg_start helpers - ported from service_inspectors/http_inspect/http_msg_start.h
use std::os::raw::c_void;

pub struct HttpMsgStart {
    // Stub: C integration point.
}

impl HttpMsgStart {
    pub fn new() -> Self {
        Self {}
    }
}
