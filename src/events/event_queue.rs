//! event_queue.h — the event queue wrapper (Snort wrapper to sfeventq library).
//!
//! Ground: event_queue.h :20-:45 (46 L), event_queue.cc :72-:92 (92 L).
//!
//! The C++ face wraps the sfeventq API and provides priority functions for
//! ordering incoming events. This is a thin wrapper around the detection
//! engine's event queue.

/// Event queue priority (event_queue.h :25).
pub const SNORT_EVENTQ_PRIORITY: u32 = 1;

/// Event queue content length (event_queue.h :26).
pub const SNORT_EVENTQ_CONTENT_LEN: u32 = 2;

/// Event queue configuration (event_queue.h :28-:34).
#[derive(Debug, Clone)]
pub struct EventQueueConfig {
    /// Maximum events in the queue (cc :76).
    pub max_events: u32,
    /// Number of events to log (cc :77).
    pub log_events: u32,
    /// Ordering method (cc :79).
    pub order: i32,
    /// Process all events flag (cc :80).
    pub process_all_events: i32,
}

/// Event node (event_queue.h :36-:40).
#[derive(Debug, Clone)]
pub struct EventNode {
    /// Otn pointer (un-landed).
    pub otn: *mut std::os::raw::c_void,
    /// Rtn pointer (un-landed).
    pub rtn: *mut std::os::raw::c_void,
}

impl EventQueueConfig {
    /// Create a new event queue config (event_queue.cc :72-:83).
    pub fn new() -> Self {
        Self {
            max_events: 8,
            log_events: 3,
            order: SNORT_EVENTQ_CONTENT_LEN as i32,
            process_all_events: 0,
        }
    }
}

impl Default for EventQueueConfig {
    fn default() -> Self {
        Self::new()
    }
}