// oops_handler helpers - ported from main/oops_handler.h
use std::os::raw::c_void;

pub struct OopsHandler {
    // Stub: C integration point.
}

impl OopsHandler {
    pub fn new() -> Self {
        Self {}
    }
}
