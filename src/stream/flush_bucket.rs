// flush_bucket helpers - ported from stream/flush_bucket.h
use std::os::raw::c_void;

pub struct FlushBucket {
    // Stub: C integration point.
}

impl FlushBucket {
    pub fn new() -> Self {
        Self {}
    }
}
