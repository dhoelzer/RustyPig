#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! `pub_sub/sip_events.h` (137 L, md5 `0e423556e79af3c43dbaf66f67fd104c`).
//!
//! SIP events.
//! Ground: `/opt/data/snort3-src/src/pub_sub/sip_events.h`.
//!
//! Deviations:
//! - `snort::DataEvent` base class (ground :73) — NOT landed (framework/data_bus.h not ported); folded as raw pointer.
//! - `snort::Packet` (ground :119) — folded as raw pointer.
//! - `SIPMsg`, `SIP_DialogData`, `SIP_MediaSession`, `SIP_MediaData` forward decls (ground :31-:34) — folded as raw pointers.
//! - `snort::PubKey sip_pub_key` (ground :27) — NOT landed (needs data_bus).
//! - `std::list` — use Rust Vec.

use std::os::raw::c_void;

/// `SipEventIds` (sip_events.h:25).
/// SIP event IDs (anonymous enum `: unsigned`).
pub struct SipEventIds;

impl SipEventIds {
    pub const DIALOG: u32 = 0;
    pub const NUM_IDS: u32 = 1;
}

/// `SipEventMediaData` (sip_events.h:36-45).
/// Wraps `SIP_MediaData*` (forward decl ground :34) — folded as raw pointer.
pub struct SipEventMediaData {
    data: *mut c_void, // SIP_MediaData* (ground :44)
}

impl SipEventMediaData {
    /// Constructor (ground :37-39).
    pub fn new(data: *mut c_void) -> Self {
        Self { data }
    }

    /// `get_address` (sip_events.h:41).
    pub fn get_address(&self) -> *const c_void {
        // Stub: C integration point.
        std::ptr::null()
    }

    /// `get_port` (sip_events.h:42).
    pub fn get_port(&self) -> u16 {
        // Stub: C integration point.
        0
    }
}

/// `SipEventMediaSession` (sip_events.h:47-61).
/// Wraps `SIP_MediaSession*` (forward decl ground :33) — folded as raw pointer.
pub struct SipEventMediaSession {
    session: *mut c_void,                    // SIP_MediaSession* (ground :60)
    data: Vec<*mut SipEventMediaData>,       // std::list<SipEventMediaData*> (ground :61)
    current_media_data: *mut SipEventMediaData, // (ground :62)
}

impl SipEventMediaSession {
    /// Constructor (ground :48-50).
    pub fn new(session: *mut c_void) -> Self {
        Self { session, data: Vec::new(), current_media_data: std::ptr::null_mut() }
    }

    /// `get_id` (sip_events.h:54).
    pub fn get_id(&self) -> u32 {
        // Stub: C integration point.
        0
    }

    /// `begin_media_data` (sip_events.h:56).
    pub fn begin_media_data(&mut self) {
        // Stub: C integration point.
    }

    /// `next_media_data` (sip_events.h:57).
    pub fn next_media_data(&mut self) -> *mut SipEventMediaData {
        // Stub: C integration point.
        std::ptr::null_mut()
    }
}

/// `SipEvent` (sip_events.h:73-135).
/// Inherits from `snort::DataEvent` — base NOT landed; packet folded as raw pointer.
pub struct SipEvent {
    p: *const c_void, // const snort::Packet* (ground :119)
    msg: *const c_void, // const SIPMsg& (ground :121)
    dialog: *const c_void, // const SIP_DialogData* (ground :122)
    from: *const c_void, // const char* (ground :124)
    from_len: usize, // (ground :125)
    user_name: *const c_void, // const char* (ground :126)
    user_name_len: usize, // (ground :127)
    user_agent: *const c_void, // const char* (ground :128)
    user_agent_len: usize, // (ground :129)
    server: *const c_void, // const char* (ground :130)
    server_len: usize, // (ground :131)
    sessions: Vec<*mut SipEventMediaSession>, // std::list (ground :133)
    current_media_session: *mut SipEventMediaSession, // (ground :134)
}

impl SipEvent {
    /// Constructor (ground :75).
    pub fn new(p: *const c_void, msg: *const c_void, dialog: *const c_void) -> Self {
        Self {
            p, msg, dialog,
            from: std::ptr::null(), from_len: 0,
            user_name: std::ptr::null(), user_name_len: 0,
            user_agent: std::ptr::null(), user_agent_len: 0,
            server: std::ptr::null(), server_len: 0,
            sessions: Vec::new(),
            current_media_session: std::ptr::null_mut(),
        }
    }

    /// `get_packet` (sip_events.h:78-79, override).
    pub fn get_packet(&self) -> *const c_void {
        self.p
    }

    /// `get_from` (sip_events.h:81).
    pub fn get_from(&self) -> *const c_void {
        self.from
    }

    /// `get_from_len` (sip_events.h:84).
    pub fn get_from_len(&self) -> usize {
        self.from_len
    }

    /// `get_user_name` (sip_events.h:87).
    pub fn get_user_name(&self) -> *const c_void {
        self.user_name
    }

    /// `get_user_name_len` (sip_events.h:90).
    pub fn get_user_name_len(&self) -> usize {
        self.user_name_len
    }

    /// `get_user_agent` (sip_events.h:93).
    pub fn get_user_agent(&self) -> *const c_void {
        self.user_agent
    }

    /// `get_user_agent_len` (sip_events.h:101).
    pub fn get_user_agent_len(&self) -> usize {
        self.user_agent_len
    }

    /// `get_server` (sip_events.h:104).
    pub fn get_server(&self) -> *const c_void {
        self.server
    }

    /// `get_server_len` (sip_events.h:107).
    pub fn get_server_len(&self) -> usize {
        self.server_len
    }

    /// `is_invite` (sip_events.h:110).
    pub fn is_invite(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `is_media_updated` (sip_events.h:111).
    pub fn is_media_updated(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `has_dialog` (sip_events.h:112).
    pub fn has_dialog(&self) -> bool {
        self.dialog != std::ptr::null()
    }

    /// `is_dialog_established` (sip_events.h:113).
    pub fn is_dialog_established(&self) -> bool {
        // Stub: C integration point.
        false
    }

    /// `begin_media_sessions` (sip_events.h:115).
    pub fn begin_media_sessions(&mut self) {
        // Stub: C integration point.
    }

    /// `next_media_session` (sip_events.h:116).
    pub fn next_media_session(&mut self) -> *mut SipEventMediaSession {
        // Stub: C integration point.
        std::ptr::null_mut()
    }
}