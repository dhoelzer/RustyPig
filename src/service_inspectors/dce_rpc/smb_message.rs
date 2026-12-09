// smb_message helpers - ported from service_inspectors/dce_rpc/smb_message.h
use std::os::raw::c_void;

pub struct SmbMessage {
    // Stub: C integration point.
}

impl SmbMessage {
    pub fn new() -> Self {
        Self {}
    }
}
