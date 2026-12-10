// imap.rs — Phase 1, Step 33 (row 1059).
// Ground: service_inspectors/imap/imap.h 206 L / 4639 B / md5 6d0b72caeb0a04b8f0fd70f54b3a6934.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::ffi::c_void;

// Constants
pub const IMAP_PKT_FROM_UNKNOWN: u8 = 0;
pub const IMAP_PKT_FROM_CLIENT: u8 = 1;
pub const IMAP_PKT_FROM_SERVER: u8 = 2;

pub const STATE_DATA: i32 = 0;
pub const STATE_TLS_CLIENT_PEND: i32 = 1;
pub const STATE_TLS_SERVER_PEND: i32 = 2;
pub const STATE_TLS_DATA: i32 = 3;
pub const STATE_COMMAND: i32 = 4;
pub const STATE_UNKNOWN: i32 = 5;
pub const STATE_DECRYPTION_REQ: i32 = 6;

pub const IMAP_FLAG_NEXT_STATE_UNKNOWN: u32 = 0x00000004;
pub const IMAP_FLAG_GOT_NON_REBUILT: u32 = 0x00000008;
pub const IMAP_FLAG_CHECK_SSL: u32 = 0x00000010;
pub const IMAP_FLAG_ABANDON_EVT: u32 = 0x00000020;

pub const IMAP_MIN_BASE_FILE_ID: i32 = 1;
pub const IMAP_MAX_BASE_FILE_ID: i32 = 10000000;

/// IMAP command enum (ground: IMAPCmdEnum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ImapCmd {
    Append = 0,
    Authenticate,
    Capability,
    Check,
    Close,
    Comparator,
    Compress,
    Conversions,
    Copy,
    Create,
    Delete,
    Deleteacl,
    Done,
    Examine,
    Expunge,
    Fetch,
    Getacl,
    Getmetadata,
    Getquota,
    Getquotaroot,
    Idle,
    List,
    Listrights,
    Login,
    Logout,
    Lsub,
    Myrights,
    Noop,
    Notify,
    Rename,
    Search,
    Select,
    Setacl,
    Setmetadata,
    Setquota,
    Sort,
    Starttls,
    Status,
    Store,
    Subscribe,
    Thread,
    Uid,
    Unselect,
    Unsubscribe,
    X,
    Last,
}

/// IMAP response enum (ground: IMAPRespEnum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ImapResp {
    Capability = 0,
    List,
    Lsub,
    Status,
    Search,
    Flags,
    Exists,
    Recent,
    Expunge,
    Fetch,
    Login,
    Logout,
    Select,
    Examine,
    Create,
    Delete,
    Rename,
    Subscribe,
    Unsubscribe,
    Append,
    Copy,
    Bad,
    Bye,
    No,
    Ok,
    Preauth,
    Envelope,
    Namespace,
    Uid,
    Last,
}

/// IMAP header enum (ground: IMAPHdrEnum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ImapHdr {
    ContentType = 0,
    ContTransEnc,
    ContDisp,
    Last,
}

/// IMAP search (ground: IMAPSearch).
pub struct ImapSearch {
    pub name: *const i8,
    pub name_len: i32,
}

/// IMAP token (ground: IMAPToken).
pub struct ImapToken {
    pub name: *const i8,
    pub name_len: i32,
    pub search_id: i32,
}

/// IMAP search info (ground: IMAPSearchInfo).
pub struct ImapSearchInfo {
    pub id: i32,
    pub index: i32,
    pub length: i32,
}

/// IMAP data (ground: IMAPData).
pub struct ImapData {
    pub state: i32,
    pub state_flags: i32,
    pub session_flags: i32,
    pub body_len: u32,
    pub body_read: u32,
    pub mime_ssn: *mut c_void,  // ImapMime*
    pub jsn: *mut c_void,       // snort::PDFJSNorm*
}

impl ImapData {
    pub fn new() -> Self {
        Self {
            state: 0,
            state_flags: 0,
            session_flags: 0,
            body_len: 0,
            body_read: 0,
            mime_ssn: std::ptr::null_mut(),
            jsn: std::ptr::null_mut(),
        }
    }
}

/// Imap flow data (ground: ImapFlowData).
pub struct ImapFlowData {
    pub inspector_id: u32,
    pub session: ImapData,
}

impl ImapFlowData {
    pub fn new() -> Self {
        Self {
            inspector_id: 0,
            session: ImapData::new(),
        }
    }

    pub fn init() {
        // inspector_id = snort::FlowData::create_flow_data_id();
        // Stub for now
    }
}
