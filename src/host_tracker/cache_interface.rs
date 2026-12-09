// cache_interface helpers - ported from host_tracker/cache_interface.h
use std::os::raw::c_void;

pub struct CacheInterface {
    // Stub: C integration point.
}

impl CacheInterface {
    pub fn new() -> Self {
        Self {}
    }
}
