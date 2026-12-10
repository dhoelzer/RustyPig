//! Data bus for publish-subscribe event dispatch.
//!
//! Ground: snort3 src/framework/data_bus.h (140 lines)
//! Author: Russ Combs <rucombs@cisco.com>
//!
//! DataEvents are the product of inspection, not detection. They can be
//! used to implement flexible processing w/o hardcoding the logic to call
//! specific functions under specific conditions. By using DataEvents with
//! a publish-subscribe mechanism, it is possible to add custom processing
//! at arbitrary points, eg when service is identified, or when a URI is
//! available, or when a flow clears.
//!
//! MD5: 660e23764fa763498136435f0fb0815c
//! Lines: 140

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};

// Forward declarations for un-landed types
// In C++ these are: class Flow; struct Packet; struct SnortConfig;
// We use opaque pointers for now

/// Publisher key: identifies a publisher and its event count.
/// Ground: data_bus.h:48-51
#[repr(C)]
pub struct PubKey {
    /// Publisher name (const char* in C++)
    pub publisher: *const i8,
    /// Number of events this publisher emits
    pub num_events: u32,
}

/// Base class for all data events.
/// Ground: data_bus.h:53-67
///
/// C++ virtual dispatch is modeled with Rust trait objects.
/// In the full port, DataEvent will be a trait with vtable.
pub struct DataEvent {
    // Placeholder fields — in full port this would be trait-based
    _marker: std::marker::PhantomData<*const c_void>,
}

impl DataEvent {
    /// Get the packet associated with this event.
    /// Ground: data_bus.h:57-59
    /// Returns: const Packet* (nullptr in base class)
    pub fn get_packet(&self) -> *const c_void {
        std::ptr::null()
    }

    /// Get the data pointer.
    /// Ground: data_bus.h:61-63
    /// Returns: const uint8_t* (nullptr in base class)
    pub fn get_data(&self) -> *const u8 {
        std::ptr::null()
    }

    /// Get the data pointer with length.
    /// Ground: data_bus.h:65-67
    /// Returns: const uint8_t* (nullptr in base class), sets len to 0
    pub fn get_data_with_len(&self, len: &mut u32) -> *const u8 {
        *len = 0;
        std::ptr::null()
    }

    /// Get normalized data pointer.
    /// Ground: data_bus.h:69-71
    /// Default implementation delegates to get_data(len)
    pub fn get_normalized_data(&self, len: &mut u32) -> *const u8 {
        self.get_data_with_len(len)
    }
}

impl Default for DataEvent {
    fn default() -> Self {
        Self {
            _marker: std::marker::PhantomData,
        }
    }
}

/// Bare data event — final class, no additional fields.
/// Ground: data_bus.h:73-77
pub struct BareDataEvent {
    // Inherits from DataEvent
    // In full port, this would be a struct wrapping DataEvent
}

impl BareDataEvent {
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for BareDataEvent {
    fn default() -> Self {
        Self::new()
    }
}

/// Data handler — subscriber to events.
/// Ground: data_bus.h:79-95
///
/// Handlers have:
/// - module_name: identifier for the handler's module
/// - order: position in call sequence (1 = first, 0 = last)
/// - live: atomic flag, cleared by retired handlers
pub struct DataHandler {
    /// Module name (const char* in C++)
    pub module_name: *const i8,
    /// Order in call sequence: 1 = first, 0 = last
    /// The sequence among subscribers with the same order is not specified
    pub order: u32,
    /// Live flag — retired handlers clear this
    /// Every handler pays the acquire-load, an RSS tradeoff
    pub live: AtomicBool,
}

impl DataHandler {
    /// Create a new handler with the given module name.
    /// Ground: data_bus.h:93-95
    /// Protected constructor in C++, but we expose it for testing.
    pub fn new(module_name: *const i8) -> Self {
        Self {
            module_name,
            order: 0,
            live: AtomicBool::new(true),
        }
    }

    /// Handle an event.
    /// Ground: data_bus.h:84
    /// Virtual in C++, no-op in base class.
    /// In full port, this would be a trait method.
    pub fn handle(&mut self, _event: &mut DataEvent, _flow: *mut c_void) {
        // No-op in base class
    }
}

/// Data bus — static pub/sub registry.
/// Ground: data_bus.h:97-138
///
/// All methods are static in C++. In Rust, we'll use a global registry
/// with interior mutability.
pub struct DataBus {
    /// Subscription list: vector of SubList (vector of DataHandler*)
    /// Ground: data_bus.h:136-137
    /// Using raw pointers for now; in full port this would be Vec<Vec<*mut DataHandler>>
    pub_sub: *mut c_void,
}

impl DataBus {
    /// Create a new DataBus.
    /// Ground: data_bus.h:99
    pub fn new() -> Self {
        Self {
            pub_sub: std::ptr::null_mut(),
        }
    }

    /// Initialize the data bus (configure time, main thread only).
    /// Ground: data_bus.h:104
    /// Returns: unsigned (subscriber count or status)
    pub fn init() -> u32 {
        // Placeholder — full implementation would initialize the registry
        0
    }

    /// Get the ID for a publisher key.
    /// Ground: data_bus.h:107
    /// Publishers must register their key and use the given ID to publish.
    pub fn get_id(_key: &PubKey) -> u32 {
        // Placeholder — full implementation would look up or register the key
        0
    }

    /// Check if a publisher ID is valid.
    /// Ground: data_bus.h:109-111
    /// Returns: true if pub_id != 0
    pub fn valid(pub_id: u32) -> bool {
        pub_id != 0
    }

    /// Subscribe a handler to events.
    /// Ground: data_bus.h:114
    /// FIXIT-L: ideally these would not be static or would take an inspection policy*
    pub fn subscribe(_key: &PubKey, _id: u32, _handler: *mut DataHandler) {
        // Placeholder — full implementation would add to subscription list
    }

    /// Subscribe a handler to network events.
    /// Ground: data_bus.h:115
    pub fn subscribe_network(_key: &PubKey, _id: u32, _handler: *mut DataHandler) {
        // Placeholder — full implementation would add to network subscription list
    }

    /// Subscribe a handler to global events.
    /// Ground: data_bus.h:116
    pub fn subscribe_global(_key: &PubKey, _id: u32, _handler: *mut DataHandler, _config: *mut c_void) {
        // Placeholder — full implementation would add to global subscription list
    }

    /// Publish an event.
    /// Ground: data_bus.h:119
    /// Runtime method.
    pub fn publish(_pub_id: u32, _evt_id: u32, _event: &mut DataEvent, _flow: *mut c_void) {
        // Placeholder — full implementation would dispatch to subscribers
    }

    /// Publish data bytes.
    /// Ground: data_bus.h:122
    /// Convenience method.
    pub fn publish_data(_pub_id: u32, _evt_id: u32, _data: *const u8, _len: u32, _flow: *mut c_void) {
        // Placeholder — full implementation would wrap data in event and publish
    }

    /// Publish a packet.
    /// Ground: data_bus.h:123
    /// Convenience method.
    pub fn publish_packet(_pub_id: u32, _evt_id: u32, _packet: *mut c_void, _flow: *mut c_void) {
        // Placeholder — full implementation would wrap packet in event and publish
    }

    /// Publish to all network policies.
    /// Ground: data_bus.h:124
    pub fn publish_to_all_network_policies(_pub_id: u32, _evt_id: u32) {
        // Placeholder — full implementation would broadcast to all network subscribers
    }
}

impl Default for DataBus {
    fn default() -> Self {
        Self::new()
    }
}
