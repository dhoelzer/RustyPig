// smtp_module helpers - ported from service_inspectors/smtp/smtp_module.h
use std::os::raw::c_void;

pub struct SmtpModule {
    // Stub: C integration point.
}

impl SmtpModule {
    pub fn new() -> Self {
        Self {}
    }
}
