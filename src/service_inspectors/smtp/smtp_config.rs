// smtp_config helpers - ported from service_inspectors/smtp/smtp_config.h
use std::os::raw::c_void;

pub struct SmtpConfig {
    // Stub: C integration point.
}

impl SmtpConfig {
    pub fn new() -> Self {
        Self {}
    }
}
