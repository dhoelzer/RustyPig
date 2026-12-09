// http_cache_data helpers - ported from service_inspectors/http_inspect/http_cache_data.h
use std::os::raw::c_void;

pub struct HttpCacheData {
    // Stub: C integration point.
}

impl HttpCacheData {
    pub fn new() -> Self {
        Self {}
    }
}
