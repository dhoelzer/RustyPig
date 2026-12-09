// user_module helpers - ported from stream/user/user_module.h
use std::os::raw::c_void;

pub struct UserModule {
    // Stub: C integration point.
}

impl UserModule {
    pub fn new() -> Self {
        Self {}
    }
}
