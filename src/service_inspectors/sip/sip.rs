// sip.rs — Phase 1, Step 28 (row 1054).
// Ground: service_inspectors/sip/sip.h 71 L / 2121 B / md5 1b08d73a80bee33db99d173c78e31308.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::ffi::c_void;

/// SIP flag for missed packets (ground: SIP_FLG_MISSED_PACKETS).
pub const SIP_FLG_MISSED_PACKETS: u32 = 0x10000;

/// SIP data (ground: SIPData).
pub struct SIPData {
    pub state_flags: u32,
    pub dialogs: *mut c_void,  // SIP_DialogList
    pub ropts: *mut c_void,    // SIP_Roptions
    pub sip_config: *mut c_void,  // SIP_PROTO_CONF*
    pub sip_aborted: bool,
    pub pub_id: u32,
}

impl SIPData {
    pub fn new() -> Self {
        Self {
            state_flags: 0,
            dialogs: std::ptr::null_mut(),
            ropts: std::ptr::null_mut(),
            sip_config: std::ptr::null_mut(),
            sip_aborted: false,
            pub_id: 0,
        }
    }
}

/// SIP flow data (ground: SipFlowData).
pub struct SipFlowData {
    pub inspector_id: u32,
    pub session: SIPData,
}

impl SipFlowData {
    pub fn new() -> Self {
        Self {
            inspector_id: 0,
            session: SIPData::new(),
        }
    }

    /// Init (ground: init).
    pub fn init() {
        // Stub for now
    }
}

/// Get SIP session data (ground: get_sip_session_data).
pub fn get_sip_session_data(_flow: *mut c_void) -> *mut SIPData {
    std::ptr::null_mut()
}

/// Add SIP method (ground: add_sip_method).
pub fn add_sip_method(_method: *const i8) -> *mut c_void {
    std::ptr::null_mut()
}

/// SIP buffer ID enum (ground: SipBufId).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SipBufId {
    SipHeaderId = 1,
    SipBodyId = 2,
}

/// Get buffer SIP (ground: get_buf_sip).
pub fn get_buf_sip(_id: u32, _p: *mut c_void, _b: *mut c_void) -> bool {
    false
}
