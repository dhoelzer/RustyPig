// http_msg_head_shared helpers - ported from service_inspectors/http_inspect/http_msg_head_shared.h
use std::os::raw::c_void;

pub struct HttpMsgHeadShared {
    // Stub: C integration point.
}

impl HttpMsgHeadShared {
    pub fn new() -> Self {
        Self {}
    }
}
