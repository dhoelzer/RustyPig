// http_msg_trailer helpers - ported from service_inspectors/http_inspect/http_msg_trailer.h
use std::os::raw::c_void;

pub struct HttpMsgTrailer {
    // Stub: C integration point.
}

impl HttpMsgTrailer {
    pub fn new() -> Self {
        Self {}
    }
}
