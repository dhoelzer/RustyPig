//! `flow/expect_flow.h` (95 L, md5 `1a33cce235a58c8a9736ee32a41d63ee`) — the
//! `ExpectFlow` interface. The method BODIES live in `flow/expect_cache.cc`
//! (ground :51-115); only the declaration lives in the header.
//!
//! Ground: `/opt/data/snort3-src/src/flow/expect_flow.h`.
//!
//! The header declares ONLY `ExpectFlow`. The three types the previous
//! conversion-era stub carried here (`ExpectNode`, `ExpectList`,
//! `ExpectFlowKey`) are FABRICATED — ground `expect_flow.h` declares none of
//! them (`ExpectNode` is merely forward-declared, expect_flow.h:50, and its
//! real definition lives in `expect_cache.cc:118`). The reference census found
//! ZERO external consumers, so they are removed here and the real `ExpectFlow`
//! lands instead.

use std::cell::RefCell;
use std::os::raw::c_void;

use crate::flow::flow_data::{FlowData, FLOW_DATA_INCREMENTS};

thread_local! {
    /// `static THREAD_LOCAL std::vector<ExpectFlow*>* packet_expect_flows`
    /// (expect_cache.cc:49). Ground stores a raw pointer allocated by the
    /// ExpectCache ctor (cc:304-305) and cleared in the dtor (cc:314); the
    /// Rust seat owns the vector directly and starts empty (== ground nullptr
    /// for the reset/empty paths).
    static PACKET_EXPECT_FLOWS: RefCell<Vec<*mut ExpectFlow>> = RefCell::new(Vec::new());
}

/// `struct SO_PUBLIC ExpectFlow` (expect_flow.h:52-93).
///
/// A list of `FlowData` pointers keyed by their id, sorted in-place. The next
/// field threads the free list / the node's chain (ground links pool entries
/// via `next`, expect_cache.cc:299-301).
#[derive(Default)]
pub struct ExpectFlow {
    /// `ExpectFlow* next = nullptr` (expect_flow.h:53).
    pub next: *mut ExpectFlow,
    /// `std::vector<FlowData*> data` (expect_flow.h:54).
    pub data: Vec<*mut FlowData>,
}

impl ExpectFlow {
    /// `ExpectFlow()` (expect_flow.h:55, `= default`) + `~ExpectFlow()`
    /// (expect_cache.cc:51-53, empty).
    pub fn new() -> Self {
        Self::default()
    }

    /// `void clear()` (expect_cache.cc:54-62).
    ///
    /// DEVIATION: ground `delete f`s each `FlowData`; the Rust house
    /// convention (FlowDataStore::set, flow_data.rs:174-178) never frees a
    /// `FlowData` — it drops the Box, leaking the value on purpose. Matching
    /// the house convention, we forget the raw pointers rather than drop them.
    pub fn clear(&mut self) {
        for &fd in self.data.iter() {
            if !fd.is_null() {
                // ground `delete f` -> house no-free convention: leak.
                std::mem::forget(unsafe { Box::from_raw(fd) });
            }
        }
        self.data.clear();
    }

    /// `void add_flow_data(FlowData* fd)` (expect_cache.cc:63-85).
    ///
    /// Keeps `data` sorted by `FlowData::get_id()` via binary search; an equal
    /// id replaces the existing entry (ground `delete lower_fd; *lower = fd`).
    pub fn add_flow_data(&mut self, fd: *mut FlowData) {
        if fd.is_null() {
            return;
        }
        let id = unsafe { (*fd).get_id() };

        // data.size() == data.capacity() -> reserve(size + FLOW_DATA_INCREMENTS)
        // (expect_cache.cc:66-67). Rust Vec grows geometrically; mirror the
        // explicit reserve so the capacity accounting matches ground intent.
        if self.data.len() == self.data.capacity() {
            self.data.reserve(self.data.len() + FLOW_DATA_INCREMENTS);
        }

        // std::lower_bound by get_id() (expect_cache.cc:68-70).
        let lower = self.data.partition_point(|&the_fd| unsafe { (*the_fd).get_id() } < id);

        if lower == self.data.len() {
            self.data.push(fd);
        } else {
            let lower_fd = self.data[lower];
            if unsafe { (*lower_fd).get_id() } == id {
                // ground `delete lower_fd; *lower = fd;` -> house no-free.
                std::mem::forget(unsafe { Box::from_raw(lower_fd) });
                self.data[lower] = fd;
            } else {
                self.data.insert(lower, fd);
            }
        }
    }

    /// `FlowData* get_flow_data(unsigned id)` (expect_cache.cc:106-115).
    ///
    /// Returns the entry whose id matches, or null.
    pub fn get_flow_data(&self, id: u32) -> *mut FlowData {
        let lower = self.data.partition_point(|&the_fd| unsafe { (*the_fd).get_id() } < id);
        if lower == self.data.len() {
            return std::ptr::null_mut();
        }
        let fd = self.data[lower];
        if unsafe { (*fd).get_id() } == id {
            fd
        } else {
            std::ptr::null_mut()
        }
    }

    /// `static std::vector<ExpectFlow*>* get_expect_flows()`
    /// (expect_cache.cc:86-89). Returns a pointer to the thread-local seat so
    /// the (future) ExpectCache can push new expect flows.
    pub fn get_expect_flows() -> *mut Vec<*mut ExpectFlow> {
        PACKET_EXPECT_FLOWS.with(|v| {
            let r = v.borrow();
            &*r as *const Vec<*mut ExpectFlow> as *mut Vec<*mut ExpectFlow>
        })
    }

    /// `static void reset_expect_flows()` (expect_cache.cc:91-95).
    ///
    /// Ground clears the vector if it exists; the Rust seat always exists, so
    /// the null guard is always taken as "clear".
    pub fn reset_expect_flows() {
        PACKET_EXPECT_FLOWS.with(|v| v.borrow_mut().clear());
    }

    /// `static void handle_expected_flows(const Packet* p)`
    /// (expect_cache.cc:97-104).
    ///
    /// BLOCKED LEG: ground publishes an `ExpectedFlowsEvent` on
    /// `IntrinsicEventIds::EXPECT_HANDLE_FLOWS` through
    /// `DataBus::publish(intrinsic_pub_id, ...)`. The Rust `MPDataBus::publish`
    /// face (`src/framework/mp_data_bus.rs:126`) is still a no-arg placeholder
    /// returning `false`, so the publish cannot be faithfully emitted yet. The
    /// guard condition (p->flow && seat non-empty) is preserved; the publish is
    /// a documented no-op until the DataBus face lands.
    pub fn handle_expected_flows(p: *const crate::protocols::packet::Packet) {
        if p.is_null() {
            return;
        }
        let pkt = unsafe { &*p };
        if pkt.flow.is_null() {
            return;
        }
        PACKET_EXPECT_FLOWS.with(|v| {
            if !v.borrow().is_empty() {
                // ground: DataBus::publish(intrinsic_pub_id,
                //   EXPECT_HANDLE_FLOWS, event) -- blocked, mp_data_bus.rs:126.
            }
        });
    }
}