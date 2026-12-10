// cip.rs — Phase 1, Step 32 (row 1058).
// Ground: service_inspectors/cip/cip.h 137 L / 3773 B / md5 83a49548ad05641a0714d0e2a02a1054.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::ffi::c_void;

/// CIP data type enum (ground: CipDataType).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CipDataType {
    PathClass = 0,
    PathExtSymbol,
    SetAttribute,
    Connection,
    Implicit,
    Other,
    EnipCommand,
    Malformed,
    ConnectionSafety,
}

/// CIP event data (ground: CipEventData).
pub struct CipEventData {
    pub dtype: CipDataType,
    pub enip_command_id: u16,
    pub service_id: u8,
    pub class_id: u32,
    pub instance_id: u32,
    pub attribute_id: u32,
    pub snort_packet: *const c_void,
    pub pub_id: u32,
}

/// CIP inspector (ground: Cip).
pub struct Cip {
    pub config: *mut c_void,
}

impl Cip {
    pub fn new(_config: *mut c_void) -> Self {
        Self { config: _config }
    }

    pub fn configure(&mut self, _config: *mut c_void) -> bool {
        true
    }

    pub fn show(&self, _config: *const c_void) {
        // Stub for now
    }

    pub fn eval(&mut self, _p: *mut c_void) {
        // Stub for now
    }

    pub fn get_splitter(&mut self, _c2s: bool) -> *mut c_void {
        std::ptr::null_mut()
    }

    pub fn is_control_channel(&self) -> bool {
        true
    }

    pub fn get_config(&self) -> *mut c_void {
        self.config
    }
}

/// CIP flow data (ground: CipFlowData).
pub struct CipFlowData {
    pub inspector_id: u32,
    // session: CipSessionData — not implemented in stub
}

impl CipFlowData {
    pub fn new() -> Self {
        Self {
            inspector_id: 0,
        }
    }

    pub fn init() {
        // inspector_id = snort::FlowData::create_flow_data_id();
        // Stub for now
    }
}

/// Get CIP session data (ground: get_cip_session_data).
pub fn get_cip_session_data(_f: *const c_void) -> *mut c_void {
    std::ptr::null_mut()
}

/// CIP stats (ground: CipStats).
pub struct CipStats {
    pub packets: u64,
    pub sessions: u64,
    pub concurrent_sessions: u64,
    pub max_concurrent_sessions: u64,
    pub small_pdu_aborts: u64,
}

impl CipStats {
    pub fn new() -> Self {
        Self {
            packets: 0,
            sessions: 0,
            concurrent_sessions: 0,
            max_concurrent_sessions: 0,
            small_pdu_aborts: 0,
        }
    }
}
