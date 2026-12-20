//! mpse.h — Multi-Pattern Search Engine (row 988).
//!
//! Ground: mpse.h :20-:152 (153 L),
//! mpse.cc :1-:113 (113 L).
//!
//! MPSE = Multi-Pattern Search Engine — fast pattern matching. The key methods
//! are the ability to add patterns, compile a state machine, and search buffers.

/// SEAPI_VERSION (mpse.h :41).
pub const SEAPI_VERSION: u32 = (0 << 16) | 3; // BASE_API_VERSION << 16 | 3

/// MpseType (mpse.h :50-:54).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MpseType {
    Normal = 0,
    Offload = 1,
}

/// MpseRespType (mpse.h :56-:61).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MpseRespType {
    CompleteFail = -1,
    NotComplete = 0,
    CompleteSuccess = 1,
}

/// PatternDescriptor (mpse.h :65-:77).
#[derive(Debug, Clone, Copy)]
pub struct PatternDescriptor {
    pub no_case: bool,
    pub negated: bool,
    pub literal: bool,
    pub multi_match: bool,
    pub flags: u32,
}

impl PatternDescriptor {
    pub fn new(no_case: bool, negated: bool, literal: bool, multi_match: bool, flags: u32) -> Self {
        Self {
            no_case,
            negated,
            literal,
            multi_match,
            flags,
        }
    }
}

/// MPSE flags (mpse.h :131-:134).
pub const MPSE_BASE: u32 = 0x00;
pub const MPSE_REGEX: u32 = 0x02;
pub const MPSE_ASYNC: u32 = 0x04;
pub const MPSE_MTBLD: u32 = 0x08;

/// MpseApi (mpse.h :136-:150).
/// The C fn-pointer seats ride PRESENCE bools per the landed 17w/17z/18c
/// posture (the `ConnectorApiRecord` precedent — nothing calls through a
/// null slot). Only the seats THIS unit reads are landed (`init` for the
/// `get_search_api` ground read mpse_manager.cc:50-51, `poll` for the
/// `is_poll_capable` ground read mpse_manager.cc:121-125); the remaining
/// seats (activate/setup/start/stop/ctor/dtor/print) ride as the un-landed
/// `_funcs` pointer seat until their call-through faces land.
#[derive(Debug)]
pub struct MpseApi {
    // base is un-landed (depends on BaseApi)
    pub _placeholder: *mut std::os::raw::c_void,
    pub name: &'static str, // base.name (base_api.h:82 — fp_config get_search_method reads it)
    pub flags: u32,
    pub init: bool, // MpseExeFunc (mpse.h :147 — get_search_api reads it)
    pub poll: bool, // MpsePollFunc (mpse.h :149 — is_poll_capable reads it)
    // function pointers are un-landed
    pub _funcs: *mut std::os::raw::c_void,
}

/// Mpse (mpse.h :47-:121).
#[derive(Debug)]
pub struct Mpse {
    method: String,
    verbose: i32,
    api: *const MpseApi,
}

impl Mpse {
    /// Create a new Mpse (mpse.h :115).
    pub fn new(method: &str) -> Self {
        Self {
            method: method.to_string(),
            verbose: 0,
            api: std::ptr::null(),
        }
    }

    /// Get the method name (mpse.h :107).
    pub fn get_method(&self) -> &str {
        &self.method
    }

    /// Set verbose (mpse.h :109).
    pub fn set_verbose(&mut self, b: bool) {
        self.verbose = if b { 1 } else { 0 };
    }

    /// Set API (mpse.h :111).
    pub fn set_api(&mut self, p: *const MpseApi) {
        self.api = p;
    }

    /// Get API (mpse.h :112).
    pub fn get_api(&self) -> *const MpseApi {
        self.api
    }
}
