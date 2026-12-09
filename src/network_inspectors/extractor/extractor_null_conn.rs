// extractor_null_conn helpers - ported from network_inspectors/extractor/extractor_null_conn.h
use std::os::raw::c_void;

pub struct ExtractorNullConn {
    // Stub: C integration point.
}

impl ExtractorNullConn {
    pub fn new() -> Self {
        Self {}
    }
}
