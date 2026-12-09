// host_cache_module helpers - ported from host_tracker/host_cache_module.h
use std::os::raw::c_void;

pub struct HostCacheModule {
    // Stub: C integration point.
}

impl HostCacheModule {
    pub fn new() -> Self {
        Self {}
    }
}
