// cache_allocator helpers - ported from host_tracker/cache_allocator.h
use std::os::raw::c_void;

pub struct CacheAllocator {
    // Stub: C integration point.
}

impl CacheAllocator {
    pub fn new() -> Self {
        Self {}
    }
}
