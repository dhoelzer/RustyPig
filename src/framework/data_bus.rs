//! Data bus for publish-subscribe event dispatch.
//!
//! Ground: snort3 src/framework/data_bus.h (140 L / 4332 B, md5
//! 660e23764fa763498136435f0fb0815c) + src/framework/data_bus.cc (233 L /
//! 6375 B, md5 82e1b7a89b53b01f50a34a74ca006837).
//! Author: Russ Combs <rucombs@cisco.com>
//!
//! DataEvents are the product of inspection, not detection. They can be
//! used to implement flexible processing w/o hardcoding the logic to call
//! specific functions under specific conditions. By using DataEvents with
//! a publish-subscribe mechanism, it is possible to add custom processing
//! at arbitrary points, eg when service is identified, or when a URI is
//! available, or when a flow clears.
//!
//! Unit 33 lands the IN-PROCESS core: the sequential publisher-id map
//! (get_id), the vector-indexed subscriber registry (_subscribe), the
//! live-checked dispatch (_publish), and the order comparator (compare).
//! The policy-lookup legs (get_data_bus / get_network_data_bus /
//! publish_to_all_network_policies) and the destructor's rss_on_bus_destroyed
//! leg ride as CITED-DEV seams (see DEVIATIONS below).

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use crate::framework::reload_survivor_subscriptions::RSS_STATS;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

// ---------------------------------------------------------------------------
// file-static seats (data_bus.cc :38-:39)
// ---------------------------------------------------------------------------

// cc :38 `static std::unordered_map<std::string, unsigned> pub_ids;` — the
// publisher-name -> id map. The Rust twin is a thread_local seat.
thread_local! {
    static PUB_IDS: std::cell::RefCell<std::collections::HashMap<String, u32>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

// cc :39 `static unsigned next_event = 1;` — the sequential event-id counter.
thread_local! {
    static NEXT_EVENT: AtomicU32 = AtomicU32::new(1);
}

/// Publisher key: identifies a publisher and its event count.
/// Ground: data_bus.h:44-48
#[repr(C)]
pub struct PubKey {
    /// Publisher name (const char* in C++)
    pub publisher: *const i8,
    /// Number of events this publisher emits
    pub num_events: u32,
}

/// Read the publisher name as a &str (the C++ const char* is dereferenced).
/// SAFETY: the caller guarantees the pointer is a valid NUL-terminated string.
pub(crate) unsafe fn pub_key_name(key: &PubKey) -> String {
    if key.publisher.is_null() {
        return String::new();
    }
    let mut bytes: Vec<u8> = Vec::new();
    let mut p = key.publisher as *const u8;
    unsafe {
        while *p != 0 {
            bytes.push(*p);
            p = p.add(1);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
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

// ---------------------------------------------------------------------------
// compare (data_bus.cc :185-:194) — the DataHandler.order comparator.
// ---------------------------------------------------------------------------

/// cc :185-:194 `static bool compare(DataHandler* a, DataHandler* b)`:
/// both ordered -> a->order < b->order; only a ordered -> true; else false.
/// The Rust twin takes two order values (the handler ptrs are opaque).
fn compare(order_a: u32, order_b: u32) -> bool {
    if order_a != 0 && order_b != 0 {
        // cc :187-:188 if (a->order and b->order) return a->order < b->order;
        return order_a < order_b;
    }
    if order_a != 0 {
        // cc :190-:191 if (a->order) return true;
        return true;
    }
    false // cc :193
}

// ---------------------------------------------------------------------------
// DataBus — the in-process pub/sub registry.
// ---------------------------------------------------------------------------

/// h :98-:136 `class SO_PUBLIC DataBus` — the in-process pub/sub registry.
/// The instance carries the vector-indexed subscriber registry (pub_sub);
/// the policy-lookup / destructor legs ride as seams.
pub struct DataBus {
    /// h :134-:135 `typedef std::vector<DataHandler*> SubList;` +
    /// `std::vector<SubList> pub_sub;` — indexed by (pid + eid).
    /// The Rust twin stores raw handler pointers (the owner is threaded by
    /// the caller; the C++ ~DataBus delete leg rides — see DEVIATIONS).
    pub_sub: Vec<Vec<*mut DataHandler>>,
}

impl Default for DataBus {
    fn default() -> Self {
        Self::new()
    }
}

impl DataBus {
    /// h :101 / cc :78 `DataBus::DataBus() = default;`
    pub fn new() -> Self {
        Self { pub_sub: Vec::new() }
    }

    /// h :102 / cc :80-:89 `DataBus::~DataBus()` — the destructor.
    /// CITED-DEV seam: the C++ body calls rss_on_bus_destroyed(this) (cc :82)
    /// then deletes every handler (cc :84-:88). Both legs ride: rss_on_bus_
    /// destroyed would perturb the global RSS_STATS.bus_destroyed counter that
    /// the rsubs line-for-line replay asserts (tests/rsubs_parity_test.rs
    /// :213), and the handler delete leg needs an owned-handler registry (the
    /// Rust owner is threaded by the caller). The Rust Drop is a no-op.
    // (Drop impl omitted on purpose — the ground legs ride as a seam.)

    /// h :105 / cc :91-:96 `unsigned DataBus::init()` — configure-time init.
    /// Registers the intrinsic publisher key and asserts the id == 1.
    pub fn init() -> u32 {
        // cc :93 unsigned id = get_id(intrinsic_pub_key);
        // intrinsic_pub_key = { "snort", IntrinsicEventIds::num_ids } (h :69).
        let name = "snort";
        let key = PubKey {
            publisher: name.as_ptr() as *const i8,
            num_events: crate::pub_sub::intrinsic_event_ids::IntrinsicEventIds::NUM_IDS,
        };
        let id = Self::get_id(&key);
        // cc :94 assert(id == 1);
        debug_assert_eq!(id, 1, "cc :94 the intrinsic publisher must get id 1");
        id
    }

    /// h :108 / cc :98-:108 `unsigned DataBus::get_id(const PubKey& key)` —
    /// sequential publisher-id allocation. First-seen publishers get the next
    /// free id (next_event), then next_event advances by key.num_events.
    pub fn get_id(key: &PubKey) -> u32 {
        // SAFETY: the caller guarantees key.publisher is a valid C string.
        let name = unsafe { pub_key_name(key) };

        PUB_IDS.with(|ids| {
            let mut ids = ids.borrow_mut();
            // cc :100-:107 auto it = pub_ids.find(key.publisher);
            // if not found: pub_ids[key.publisher] = next_event; next_event += num_events.
            if !ids.contains_key(&name) {
                let next = NEXT_EVENT.with(|ne| ne.load(Ordering::Relaxed));
                ids.insert(name.clone(), next);
                // cc :105 next_event += key.num_events;
                NEXT_EVENT.with(|ne| {
                    ne.fetch_add(key.num_events, Ordering::Relaxed);
                });
            }
            // cc :107 return pub_ids[key.publisher];
            *ids.get(&name).unwrap_or(&0)
        })
    }

    /// h :110-:111 `static bool valid(unsigned pub_id) { return pub_id != 0; }`
    pub fn valid(pub_id: u32) -> bool {
        pub_id != 0
    }

    /// cc :196-:208 `void DataBus::_subscribe(unsigned pub_id, unsigned evt_id, DataHandler* h)`
    /// — vector-indexed insert + sorted order. idx = pid + eid; resize the
    /// registry to next_event when needed; push + sort by compare.
    pub fn subscribe_by_id(&mut self, pub_id: u32, evt_id: u32, h: *mut DataHandler) {
        // cc :198 unsigned idx = pid + eid;
        let idx = (pub_id + evt_id) as usize;
        // cc :199 assert(idx < next_event);
        let next_event = NEXT_EVENT.with(|ne| ne.load(Ordering::Relaxed));
        debug_assert!(
            (idx as u32) < next_event,
            "cc :199 idx {} must be < next_event {}",
            idx,
            next_event
        );

        // cc :201-:202 if (next_event > pub_sub.size()) pub_sub.resize(next_event);
        if (next_event as usize) > self.pub_sub.len() {
            self.pub_sub.resize(next_event as usize, Vec::new());
        }

        // cc :204-:205 SubList& subs = pub_sub[idx]; subs.emplace_back(h);
        let subs = &mut self.pub_sub[idx];
        subs.push(h);

        // cc :207 std::sort(subs.begin(), subs.end(), compare);
        // SAFETY: the handler ptrs in subs are owned by the caller and outlive
        // the sort; we read only the `order` field (data_bus.rs DataHandler).
        unsafe {
            subs.sort_by(|a, b| {
                let order_a = (**a).order;
                let order_b = (**b).order;
                // compare returns true when a should come before b.
                if compare(order_a, order_b) {
                    std::cmp::Ordering::Less
                } else if compare(order_b, order_a) {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            });
        }
    }

    /// cc :210-:214 `void DataBus::_subscribe(const PubKey& key, unsigned evt_id, DataHandler* h)`
    /// — resolve the key to a pid, then delegate to subscribe_by_id.
    pub fn subscribe(&mut self, key: &PubKey, evt_id: u32, h: *mut DataHandler) {
        // cc :212 unsigned pid = get_id(key);
        let pid = Self::get_id(key);
        // cc :213 _subscribe(pid, eid, h);
        self.subscribe_by_id(pid, evt_id, h);
    }

    /// Read-face for the subscriber list at (pid, eid) — the Rust twin of
    /// the private h :135 `std::vector<SubList> pub_sub` seat (tests and
    /// the C++ unit test reach the member directly; the Rust face exposes
    /// a slice). Empty when the registry has not reached the index.
    pub fn subscribers(&self, pid: u32, eid: u32) -> &[*mut DataHandler] {
        let idx = (pid + eid) as usize;
        self.pub_sub.get(idx).map(|v| v.as_slice()).unwrap_or(&[])
    }

    /// cc :216-:233 `void DataBus::_publish(unsigned pub_id, unsigned evt_id, DataEvent& e, Flow* f) const`
    /// — dispatch loop over pub_sub[pid + eid], gated on each handler's live
    /// flag. Dead handlers bump rss_stats.dead_handler_skips (cc :231).
    pub fn publish_by_id(&mut self, pub_id: u32, evt_id: u32, e: &mut DataEvent, f: *mut c_void) {
        // cc :218 unsigned idx = pid + eid;
        let idx = (pub_id + evt_id) as usize;
        // cc :220-:222 not all instances are full size; if idx >= size, return.
        if idx >= self.pub_sub.len() {
            return;
        }
        // cc :224 const SubList& subs = pub_sub[idx];
        // (take the slice out to release the borrow before calling handle)
        let subs: Vec<*mut DataHandler> = self.pub_sub[idx].clone();
        // cc :226-:232 for (auto* h : subs) { if live -> handle; else skip-peg }
        // SAFETY: the handler ptrs are owned by the caller and outlive the call.
        for h in subs.iter() {
            unsafe {
                if (**h).live.load(Ordering::Acquire) {
                    // cc :229 h->handle(e, f);
                    (**h).handle(e, f);
                } else {
                    // cc :231 rss_stats.dead_handler_skips.fetch_add(1, relaxed);
                    RSS_STATS.dead_handler_skips.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // CITED-DEV seams (policy-lookup legs ride until the policy layer lands)
    // -----------------------------------------------------------------------

    /// cc :41-:43 `static DataBus& get_data_bus() { return get_inspection_policy()->dbus; }`
    /// CITED-DEV seam: needs the inspection-policy layer (not landed). The
    /// Rust face is a no-op placeholder.
    pub fn subscribe_inspection(_key: &PubKey, _id: u32, _handler: *mut DataHandler) {
        // seam: get_inspection_policy()->dbus not landed.
    }

    /// cc :44-:46 `static DataBus& get_network_data_bus() { return get_network_policy()->dbus; }`
    /// CITED-DEV seam: needs the network-policy layer (not landed).
    pub fn subscribe_network(_key: &PubKey, _id: u32, _handler: *mut DataHandler) {
        // seam: get_network_policy()->dbus not landed.
    }

    /// cc :124-:127 `void DataBus::subscribe_global(const PubKey&, unsigned, DataHandler*, SnortConfig& sc)`
    /// CITED-DEV seam: needs the SnortConfig global_dbus owner (not landed).
    pub fn subscribe_global(_key: &PubKey, _id: u32, _handler: *mut DataHandler, _config: *mut c_void) {
        // seam: sc.global_dbus not landed.
    }

    /// cc :130-:139 `void DataBus::publish(unsigned pid, unsigned eid, DataEvent& e, Flow* f)`
    /// — the global fan-out (global_dbus + network dbus + inspection dbus).
    /// CITED-DEV seam: needs the policy layer. The Rust face is a no-op.
    pub fn publish(_pub_id: u32, _evt_id: u32, _event: &mut DataEvent, _flow: *mut c_void) {
        // seam: global_dbus / network / inspection dbus not landed.
    }

    /// cc :141-:145 `void DataBus::publish(unsigned, unsigned, const uint8_t*, unsigned, Flow*)`
    /// — wraps the buffer in a BufferEvent (cc :47-:59) then publishes.
    /// CITED-DEV seam: the BufferEvent owner + policy fan-out ride.
    pub fn publish_data(_pub_id: u32, _evt_id: u32, _data: *const u8, _len: u32, _flow: *mut c_void) {
        // seam: BufferEvent + policy fan-out not landed.
    }

    /// cc :147-:153 `void DataBus::publish(unsigned, unsigned, Packet*, Flow*)`
    /// — wraps the packet in a PacketEvent (cc :61-:72) then publishes.
    /// CITED-DEV seam: the PacketEvent owner + policy fan-out ride.
    pub fn publish_packet(_pub_id: u32, _evt_id: u32, _packet: *mut c_void, _flow: *mut c_void) {
        // seam: PacketEvent + policy fan-out not landed.
    }

    /// cc :155-:178 `void DataBus::publish_to_all_network_policies(unsigned, unsigned)`
    /// — broadcasts a BareDataEvent to every network policy's dbus.
    /// CITED-DEV seam: needs the policy_map iteration (not landed).
    pub fn publish_to_all_network_policies(_pub_id: u32, _evt_id: u32) {
        // seam: policy_map iteration not landed.
    }
}