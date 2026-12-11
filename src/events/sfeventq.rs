// sfeventq.rs — Phase 1, Step 14 (row 1040).
// Ground: events/sfeventq.h 75 L / 2302 B / md5 ebfd94532cc581e07bdc80edcd5335e2.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

/// SF_EVENTQ_NODE (ground: SF_EVENTQ_NODE).
pub struct SF_EVENTQ_NODE {
    pub event: *mut c_void,
    pub prev: *mut SF_EVENTQ_NODE,
    pub next: *mut SF_EVENTQ_NODE,
}

/// SF_EVENTQ (ground: SF_EVENTQ).
pub struct SF_EVENTQ {
    pub head: *mut SF_EVENTQ_NODE,
    pub last: *mut SF_EVENTQ_NODE,
    pub node_mem: *mut SF_EVENTQ_NODE,
    pub event_mem: *mut i8,
    pub reserve_event: *mut i8,
    pub max_nodes: i32,
    pub log_nodes: i32,
    pub event_size: i32,
    pub cur_nodes: i32,
    pub cur_events: i32,
    pub fails: u32,
}

impl SF_EVENTQ {
    pub fn new() -> Self {
        Self {
            head: std::ptr::null_mut(),
            last: std::ptr::null_mut(),
            node_mem: std::ptr::null_mut(),
            event_mem: std::ptr::null_mut(),
            reserve_event: std::ptr::null_mut(),
            max_nodes: 0,
            log_nodes: 0,
            event_size: 0,
            cur_nodes: 0,
            cur_events: 0,
            fails: 0,
        }
    }
}

/// Create a new event queue.
pub fn sfeventq_new(max_nodes: i32, log_nodes: i32, event_size: i32) -> *mut SF_EVENTQ {
    let mut q = Box::new(SF_EVENTQ::new());
    q.max_nodes = max_nodes;
    q.log_nodes = log_nodes;
    q.event_size = event_size;
    Box::into_raw(q)
}

/// Allocate an event from the queue.
pub fn sfeventq_event_alloc(q: *mut SF_EVENTQ) -> *mut c_void {
    if q.is_null() {
        return std::ptr::null_mut();
    }
    // Stub for now
    std::ptr::null_mut()
}

/// Reset the event queue.
pub fn sfeventq_reset(q: *mut SF_EVENTQ) -> u32 {
    if q.is_null() {
        return 0;
    }
    unsafe {
        let q = &mut *q;
        let fails = q.fails;
        q.cur_nodes = 0;
        q.cur_events = 0;
        q.head = std::ptr::null_mut();
        q.last = std::ptr::null_mut();
        fails
    }
}

/// Add an event to the queue.
pub fn sfeventq_add(q: *mut SF_EVENTQ, _event: *mut c_void) -> i32 {
    if q.is_null() {
        return -1;
    }
    // Stub for now
    0
}

/// Action function type.
pub type ActionFunc = Option<unsafe extern "C" fn(event: *mut c_void, user: *mut c_void) -> i32>;

/// Perform an action on each event in the queue.
pub fn sfeventq_action(q: *mut SF_EVENTQ, _action_func: ActionFunc, _user: *mut c_void) -> i32 {
    if q.is_null() {
        return -1;
    }
    // Stub for now
    0
}

/// Free the event queue.
pub fn sfeventq_free(q: *mut SF_EVENTQ) {
    if !q.is_null() {
        unsafe {
            let _ = Box::from_raw(q);
        }
    }
}
