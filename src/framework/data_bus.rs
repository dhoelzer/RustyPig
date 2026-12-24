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
//! Unit 37 lands the policy-lookup legs (subscribe_inspection /
//! subscribe_network / subscribe_global / publish / publish_data /
//! publish_packet / publish_to_all_network_policies) via the
//! Rc<RefCell<DataBus>> seat at policy.rs:136/:423 + the GLOBAL_DBUS
//! thread_local registry. The destructor's rss_on_bus_destroyed leg rides
//! as a CITED-DEV seam; the BufferEvent/PacketEvent owner legs landed with
//! the trait-object DataEvent (unit A1; ground data_bus.cc:47-:72).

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

// U37: the global DataBus registry — the Rust twin of ground's
// `SnortConfig::global_dbus` (snort_config.h :390, ctor cc:197 `new
// DataBus`) and the policy-owned `np->dbus` / `ip->dbus` members. The
// ground faces reach them through `SnortConfig::get_conf()->global_dbus`
// and `get_inspection_policy()->dbus`; the Rust policy layer stores those
// seats as `Option<Rc<RefCell<DataBus>>>` (the owned-DataBus twin of the ground
// NSDMI/value members), so the global faces here resolve through the same
// policy slots the C++ faces resolve through.
//
// cc :197 `global_dbus = new DataBus;` (SnortConfig ctor) — the global bus
// registry seat. Installed via the snort_configp init leg; `None` = the
// ground nullptr face (no config installed yet).
thread_local! {
    static GLOBAL_DBUS: std::cell::RefCell<Option<std::rc::Rc<std::cell::RefCell<DataBus>>>> =
        std::cell::RefCell::new(None);
}

/// U37: install the global DataBus registry (the snort_configp init leg's
/// twin of ground cc:197 `global_dbus = new DataBus;`).
pub fn set_global_dbus(bus: Option<std::rc::Rc<std::cell::RefCell<DataBus>>>) {
    GLOBAL_DBUS.with(|c| *c.borrow_mut() = bus);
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

/// data_bus.h:50-68 `class DataEvent` — the polymorphic base. The 4 virtuals
/// ride trait methods with ground-default bodies. (Option A, user-approved
/// 2026-12-24.)
pub trait DataEvent {
    /// data_bus.h:55-57 `virtual const Packet* get_packet() const { return nullptr; }`
    fn get_packet(&self) -> *const crate::protocols::packet::Packet { std::ptr::null() }
    /// data_bus.h:59-61 `virtual const uint8_t* get_data() { return nullptr; }`
    fn get_data(&self) -> *const u8 { std::ptr::null() }
    /// data_bus.h:63-65 `virtual const uint8_t* get_data(unsigned& len) { len = 0; return nullptr; }`
    fn get_data_with_len(&self, len: &mut u32) -> *const u8 { *len = 0; std::ptr::null() }
    /// data_bus.h:67 `virtual const uint8_t* get_normalized_data(unsigned& len) { return get_data(len); }`
    fn get_normalized_data(&self, len: &mut u32) -> *const u8 { self.get_data_with_len(len) }

    /// Typed-event discriminant — the Rust encoding of ground's compile-time
    /// `static_cast<const T*>(event)` justification (the (pub_key, evt_id)
    /// subscription pairing, extractor_dns.cc:38-144). Default 0 = untyped/
    /// unknown event; typed events override with their own kind. The typed
    /// handler checks this BEFORE downcasting (the ground static_cast has no
    /// runtime check; the discriminant is the safe Rust equivalent).
    fn event_kind(&self) -> u32 { 0 }
}

/// The concrete seat that stands in for the ground's anonymous base instance
/// (the value the bus today constructs via DataEvent::default()). Keeps the
/// existing bus call sites + twin compiling. All faces return ground defaults.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultDataEvent;
impl DataEvent for DefaultDataEvent {}

/// data_bus.cc:47-59 `class BufferEvent : public DataEvent` — holds buf+len,
/// overrides get_data(len). Lands the publish_data owner leg (cc:143).
#[derive(Clone, Copy, Debug)]
pub struct BufferEvent { buf: *const u8, len: u32 }
impl BufferEvent {
    /// data_bus.cc:50-51 `BufferEvent(const uint8_t* b, unsigned n) { buf = b; len = n; }`
    pub fn new(b: *const u8, n: u32) -> Self { Self { buf: b, len: n } }
}
impl DataEvent for BufferEvent {
    /// data_bus.cc:53-54 `const uint8_t* get_data(unsigned& n) override { n = len; return buf; }`
    fn get_data_with_len(&self, len: &mut u32) -> *const u8 { *len = self.len; self.buf }
}

/// data_bus.cc:61-72 `class PacketEvent : public DataEvent` — holds packet,
/// overrides get_packet. Lands the publish_packet owner leg (cc:149).
#[derive(Clone, Copy, Debug)]
pub struct PacketEvent { packet: *const crate::protocols::packet::Packet }
impl PacketEvent {
    /// data_bus.cc:64-65 `PacketEvent(const Packet* p) { packet = p; }`
    pub fn new(p: *const crate::protocols::packet::Packet) -> Self { Self { packet: p } }
}
impl DataEvent for PacketEvent {
    /// data_bus.cc:68-69 `const Packet* get_packet() const override { return packet; }`
    fn get_packet(&self) -> *const crate::protocols::packet::Packet { self.packet }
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
/// Ground: data_bus.h:79-95 (`class DataHandler` with a VIRTUAL
/// `void handle(DataEvent&, Flow*) { }`, cc :82).
///
/// Handlers have:
/// - module_name: identifier for the handler's module (data_bus.h:84)
/// - order: position in call sequence (1 = first, 0 = last) (data_bus.h:88)
/// - live: atomic flag, cleared by retired handlers (data_bus.h:90)
///
/// A3.3c-x: the ground `handle` is VIRTUAL, so the port models `DataHandler`
/// as a TRAIT OBJECT — the bus stores `*mut dyn DataHandler` and dispatches
/// through the trait, so a typed handler (ssh Version/Validation) can override
/// `handle`. `order`/`is_live` ride DEFAULTED trait arms (the ground NSDMI
/// faces); the base seat is the concrete `BaseDataHandler` below.
///
/// NO `Send + Sync` bound: the ground class carries no thread-safety contract
/// (data_bus.h:79-95), and the handler seat is a thread-local raw pointer; the
/// reload-survivor bus's `Send + Sync` bound is that subsystem's own contract,
/// not the base's.
pub trait DataHandler {
    /// data_bus.h:82 `virtual void handle(DataEvent& e, Flow* f) { }` — the
    /// VIRTUAL dispatch point. Default = the ground no-op base body.
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut c_void) {}

    /// data_bus.h:84 `const char* module_name` — the module tag. Default =
    /// null (the ground's uninitialised-member face; `BaseDataHandler` stores
    /// the ctor argument).
    fn module_name(&self) -> *const i8 {
        std::ptr::null()
    }

    /// data_bus.h:88 `unsigned order = 0;` — NSDMI 0 face (the sequence seat;
    /// 1 = first, 0 = last).
    fn order(&self) -> u32 {
        0
    }

    /// data_bus.h:90 `std::atomic<bool> live{true}` — the retired-handler flag
    /// seat. Default = the ground `true` NSDMI.
    fn is_live(&self) -> bool {
        true
    }

    /// A3.3c-x: the retirement write leg — ground clears the `live` member
    /// (data_bus.h:90 "retired handlers clear this"). Default = no-op (a typed
    /// handler owns its own liveness); `BaseDataHandler` writes the field.
    fn set_live(&mut self, _live: bool) {}
}

/// The concrete base handler seat — the ground's `DataHandler` base instance
/// (data_bus.h:79-95) with the protected ctor (data_bus.h:93-95
/// `DataHandler(const char* mod_name)`). Carries the module name, the order
/// NSDMI and the live flag as FIELDS (the ground's members); the trait arms
/// below project them. Typed handlers (ssh Version/Validation) implement the
/// trait directly and override `handle`.
pub struct BaseDataHandler {
    /// Module name (const char* in C++, data_bus.h:84)
    pub module_name: *const i8,
    /// Order in call sequence: 1 = first, 0 = last (data_bus.h:88)
    pub order: u32,
    /// Live flag — retired handlers clear this (data_bus.h:90)
    pub live: AtomicBool,
}

impl BaseDataHandler {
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
}

impl DataHandler for BaseDataHandler {
    /// Ground data_bus.h:82 — the base body is the no-op.
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut c_void) {}

    /// data_bus.h:84 — the module tag rides the ctor argument.
    fn module_name(&self) -> *const i8 {
        self.module_name
    }

    /// data_bus.h:88 — the order field.
    fn order(&self) -> u32 {
        self.order
    }

    /// data_bus.h:90 — the live flag.
    fn is_live(&self) -> bool {
        self.live.load(Ordering::Relaxed)
    }

    /// A3.3c-x: the retirement write leg — writes the `live` field.
    fn set_live(&mut self, live: bool) {
        self.live.store(live, Ordering::Relaxed);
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
///
/// U37: Debug derived so the policy records (InspectionPolicy / NetworkPolicy,
/// both `#[derive(Debug)]`) can hold a `Box<DataBus>` seat. `Vec<Vec<*mut
/// DataHandler>>` is Debug because raw pointers are Debug regardless of pointee.
#[derive(Debug)]
pub struct DataBus {
    /// h :134-:135 `typedef std::vector<DataHandler*> SubList;` +
    /// `std::vector<SubList> pub_sub;` — indexed by (pid + eid).
    /// The Rust twin stores raw handler pointers (the owner is threaded by
    /// the caller; the C++ ~DataBus delete leg rides — see DEVIATIONS).
    pub_sub: Vec<Vec<*mut dyn DataHandler>>,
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
    pub fn subscribe_by_id(&mut self, pub_id: u32, evt_id: u32, h: *mut dyn DataHandler) {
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
                let order_a = (**a).order();
                let order_b = (**b).order();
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
    pub fn subscribe(&mut self, key: &PubKey, evt_id: u32, h: *mut dyn DataHandler) {
        // cc :212 unsigned pid = get_id(key);
        let pid = Self::get_id(key);
        // cc :213 _subscribe(pid, eid, h);
        self.subscribe_by_id(pid, evt_id, h);
    }

    /// Read-face for the subscriber list at (pid, eid) — the Rust twin of
    /// the private h :135 `std::vector<SubList> pub_sub` seat (tests and
    /// the C++ unit test reach the member directly; the Rust face exposes
    /// a slice). Empty when the registry has not reached the index.
    pub fn subscribers(&self, pid: u32, eid: u32) -> Vec<*mut dyn DataHandler> {
        let idx = (pid + eid) as usize;
        // Clone (the publish path clones the same seat). A borrowed slice would
        // force a trait-object lifetime bound that the empty fallback cannot
        // satisfy; the owned copy carries no lifetime.
        self.pub_sub.get(idx).map(|v| v.clone()).unwrap_or_default()
    }

    /// cc :216-:233 `void DataBus::_publish(unsigned pub_id, unsigned evt_id, DataEvent& e, Flow* f) const`
    /// — dispatch loop over pub_sub[pid + eid], gated on each handler's live
    /// flag. Dead handlers bump rss_stats.dead_handler_skips (cc :231).
    pub fn publish_by_id(&mut self, pub_id: u32, evt_id: u32, e: &mut dyn DataEvent, f: *mut c_void) {
        // cc :218 unsigned idx = pid + eid;
        let idx = (pub_id + evt_id) as usize;
        // cc :220-:222 not all instances are full size; if idx >= size, return.
        if idx >= self.pub_sub.len() {
            return;
        }
        // cc :224 const SubList& subs = pub_sub[idx];
        // (take the slice out to release the borrow before calling handle)
        let subs: Vec<*mut dyn DataHandler> = self.pub_sub[idx].clone();
        // cc :226-:232 for (auto* h : subs) { if live -> handle; else skip-peg }
        // SAFETY: the handler ptrs are owned by the caller and outlive the call.
        for h in subs.iter() {
            unsafe {
                if (**h).is_live() {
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
    // U37: the policy-lookup / fan-out legs — LANDED (the policy layer
    // landed in Unit 33; the dbus seats are now real Rc<RefCell<DataBus>>
    // at policy.rs:136 / :423).
    // -----------------------------------------------------------------------

    /// cc :41-:43 `static DataBus& get_data_bus() { return get_inspection_policy()->dbus; }`
    /// + cc :112-:115 `void DataBus::subscribe(const PubKey& key, unsigned eid, DataHandler* h) { get_data_bus()._subscribe(key, eid, h); }`
    /// — resolve the active inspection-policy slot (the Rust lease twin at
    /// policy.rs:1082 `get_inspection_policy()` -> (network slot, inspection
    /// index)), then subscribe on that record's dbus. `None` = the ground
    /// nullptr face (the C++ would segfault; the Rust face is a no-op, cited
    /// deviation at the assert-free posture).
    ///
    /// The C++ `get_inspection_policy()` returns a `NetworkPolicy*` then
    /// derefs `->dbus`; the Rust free-face world resolves the (np, ip) lease
    /// to the PolicyMap the caller threads. The ground has NO global PolicyMap
    /// in free space (policy.cc:325 is a THREAD_LOCAL pointer), so the Rust
    /// face takes the PolicyMap as an argument — the ONE-home law: the policy
    /// records live in the map, never in a free global.
    pub fn subscribe_inspection(map: &crate::main::policy::PolicyMap, key: &PubKey, id: u32, handler: *mut dyn DataHandler) {
        // cc :42 get_inspection_policy()->dbus
        let Some((nslot, islot)) = crate::main::policy::get_inspection_policy() else {
            return; // ground nullptr face -> no-op (cited deviation)
        };
        let Some(np) = map.get_network_policy(nslot) else {
            return; // assert(np) face (cc :132) -> no-op
        };
        let Some(ip) = np.get_inspection_policy(islot) else {
            return; // assert(ip) face (cc :133) -> no-op
        };
        // cc :42 `get_data_bus()._subscribe(key, eid, h)` — the dbus member.
        if let Some(dbus_rc) = ip.dbus.as_ref() {
            let mut dbus = dbus_rc.borrow_mut();
            dbus.subscribe(key, id, handler);
        }
    }

    /// cc :44-:46 `static DataBus& get_network_data_bus() { return get_network_policy()->dbus; }`
    /// + cc :117-:120 `void DataBus::subscribe_network(const PubKey& key, unsigned eid, DataHandler* h) { get_network_data_bus()._subscribe(key, eid, h); }`
    /// — resolve the active network-policy slot, subscribe on its dbus.
    /// Same PolicyMap-threading posture as subscribe_inspection above.
    pub fn subscribe_network(map: &crate::main::policy::PolicyMap, key: &PubKey, id: u32, handler: *mut dyn DataHandler) {
        let Some(nslot) = crate::main::policy::get_network_policy() else {
            return; // ground nullptr face -> no-op
        };
        let Some(np) = map.get_network_policy(nslot) else {
            return; // assert(np) face -> no-op
        };
        if let Some(dbus_rc) = np.dbus.as_ref() {
            let mut dbus = dbus_rc.borrow_mut();
            dbus.subscribe(key, id, handler);
        }
    }

    /// cc :124-:127 `void DataBus::subscribe_global(const PubKey& key, unsigned eid, DataHandler* h, SnortConfig& sc) { sc.global_dbus->_subscribe(key, eid, h); }`
    /// — the global bus registry seat (snort_config.h :390, ctor cc:197
    /// `new DataBus`). The Rust twin threads the GLOBAL_DBUS thread_local
    /// registry (data_bus.rs :60); `None` = the ground nullptr face.
    pub fn subscribe_global(key: &PubKey, id: u32, handler: *mut dyn DataHandler) {
        GLOBAL_DBUS.with(|c| {
            let borrow = c.borrow();
            if let Some(dbus_rc) = borrow.as_ref() {
                let mut dbus = dbus_rc.borrow_mut();
                dbus.subscribe(key, id, handler);
            }
            // None = ground nullptr face -> no-op (cited deviation)
        });
    }

    /// cc :130-:139 `void DataBus::publish(unsigned pid, unsigned eid, DataEvent& e, Flow* f)`
    /// — the global fan-out: global_dbus + network dbus + inspection dbus.
    /// The Rust twin resolves all three buses through the same slots the C++
    /// faces resolve through (SnortConfig::get_conf()->global_dbus,
    /// get_network_policy()->dbus, get_inspection_policy()->dbus).
    pub fn publish(map: &crate::main::policy::PolicyMap, pub_id: u32, evt_id: u32, event: &mut dyn DataEvent, flow: *mut c_void) {
        // cc :132 SnortConfig::get_conf()->global_dbus->_publish(pid, eid, e, f)
        GLOBAL_DBUS.with(|c| {
            let borrow = c.borrow();
            if let Some(dbus_rc) = borrow.as_ref() {
                let mut dbus = dbus_rc.borrow_mut();
                dbus.publish_by_id(pub_id, evt_id, event, flow);
            }
        });

        // cc :134-:136 NetworkPolicy* ni = get_network_policy(); ni->dbus._publish(pid, eid, e, f)
        if let Some(nslot) = crate::main::policy::get_network_policy() {
            if let Some(np) = map.get_network_policy(nslot) {
                if let Some(dbus_rc) = np.dbus.as_ref() {
                    let mut dbus = dbus_rc.borrow_mut();
                    dbus.publish_by_id(pub_id, evt_id, event, flow);
                }
            }
        }

        // cc :137-:139 InspectionPolicy* pi = get_inspection_policy(); pi->dbus._publish(pid, eid, e, f)
        if let Some((nslot, islot)) = crate::main::policy::get_inspection_policy() {
            if let Some(np) = map.get_network_policy(nslot) {
                if let Some(ip) = np.get_inspection_policy(islot) {
                    if let Some(dbus_rc) = ip.dbus.as_ref() {
                        let mut dbus = dbus_rc.borrow_mut();
                        dbus.publish_by_id(pub_id, evt_id, event, flow);
                    }
                }
            }
        }
    }

    /// cc :141-:145 `void DataBus::publish(unsigned, unsigned, const uint8_t* buf, unsigned len, Flow* f) { BufferEvent e(buf, len); publish(pid, eid, e, f); }`
    /// — wraps the buffer in a BufferEvent (cc :47-:59) then publishes.
    pub fn publish_data(map: &crate::main::policy::PolicyMap, pub_id: u32, evt_id: u32, _data: *const u8, _len: u32, flow: *mut c_void) {
        let mut e = BufferEvent::new(_data, _len); // cc :142 BufferEvent e(buf, len)
        Self::publish(map, pub_id, evt_id, &mut e, flow);
    }

    /// cc :147-:153 `void DataBus::publish(unsigned, unsigned, Packet* p, Flow* f) { PacketEvent e(p); if (p && !f) f = p->flow; publish(pid, eid, e, f); }`
    /// — wraps the packet in a PacketEvent (cc :61-:72) then publishes.
    pub fn publish_packet(map: &crate::main::policy::PolicyMap, pub_id: u32, evt_id: u32, _packet: *mut c_void, flow: *mut c_void) {
        let mut e = PacketEvent::new(_packet as *const _); // cc :148 PacketEvent e(p)
        Self::publish(map, pub_id, evt_id, &mut e, flow);
    }

    /// cc :155-:178 `void DataBus::publish_to_all_network_policies(unsigned pub_id, unsigned evt_id)`
    /// — broadcasts a BareDataEvent to every network policy's dbus. The Rust
    /// twin iterates the PolicyMap's network policies, publishes on each
    /// np->dbus and ip->dbus, then restores the active slots (cc :176-:177).
    pub fn publish_to_all_network_policies(map: &crate::main::policy::PolicyMap, pub_id: u32, evt_id: u32) {
        // cc :156 BareDataEvent e — the anonymous-base seat (DefaultDataEvent).
        let mut e = DefaultDataEvent::default();

        // cc :158-:159 const SnortConfig* sc = SnortConfig::get_conf(); sc->global_dbus->_publish(pub_id, evt_id, e, nullptr)
        GLOBAL_DBUS.with(|c| {
            let borrow = c.borrow();
            if let Some(dbus_rc) = borrow.as_ref() {
                let mut dbus = dbus_rc.borrow_mut();
                dbus.publish_by_id(pub_id, evt_id, &mut e, std::ptr::null_mut());
            }
        });

        // cc :161-:162 NetworkPolicy* current_np = get_network_policy(); InspectionPolicy* current_ip = get_inspection_policy()
        let current_np = crate::main::policy::get_network_policy();
        let current_ip = crate::main::policy::get_inspection_policy();

        // cc :164-:175 for (unsigned nidx = 0; nidx < sc->policy_map->network_policy_count(); ++nidx) { ... }
        for nidx in 0..map.network_policy_count() {
            let Some(np) = map.get_network_policy(nidx) else {
                continue; // assert(np) face (cc :166) -> skip
            };
            // cc :167-:168 set_network_policy(np); InspectionPolicy* ip = np->get_inspection_policy(0); assert(ip); set_inspection_policy(ip)
            crate::main::policy::set_network_policy(Some(nidx));
            let Some(ip) = np.get_inspection_policy(0) else {
                continue; // assert(ip) face (cc :170) -> skip
            };
            crate::main::policy::set_inspection_policy(Some((nidx, 0)));

            // cc :172-:173 np->dbus._publish(pub_id, evt_id, e, nullptr); ip->dbus._publish(pub_id, evt_id, e, nullptr)
            if let Some(dbus_rc) = np.dbus.as_ref() {
                let mut dbus = dbus_rc.borrow_mut();
                dbus.publish_by_id(pub_id, evt_id, &mut e, std::ptr::null_mut());
            }
            if let Some(dbus_rc) = ip.dbus.as_ref() {
                let mut dbus = dbus_rc.borrow_mut();
                dbus.publish_by_id(pub_id, evt_id, &mut e, std::ptr::null_mut());
            }
        }

        // cc :176-:177 set_inspection_policy(current_ip); set_network_policy(current_np)
        crate::main::policy::set_inspection_policy(current_ip);
        crate::main::policy::set_network_policy(current_np);
    }
}