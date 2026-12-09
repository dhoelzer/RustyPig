// ssh_module helpers - ported from service_inspectors/ssh/ssh_module.h
use std::os::raw::c_void;

pub struct SshModule {
    // Stub: C integration point.
}

impl SshModule {
    pub fn new() -> Self {
        Self {}
    }
}
