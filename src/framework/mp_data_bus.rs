// mp_data_bus — ported from framework/mp_data_bus.h (224 L / 8351 B, md5 924b57040b11b89cd8d874d3a1ec9dee)
//                                                  + framework/mp_data_bus.cc (596 L / 16865 B, md5 772b96ed01b4d4dc0d4d03ef2866f4c2)
//
// The multiprocess DataBus: a pub/sub event bus that forwards events across
// Snort processes via a transport layer. This unit lands the IN-PROCESS core:
// the publisher-id map, the subscriber map + _subscribe/_unsubscribe/_publish
// dispatch, the handler-order comparator, and the stats maps. The transport /
// worker-thread / IPC legs ride as CITED-DEV seams (see below).
//
// FACES LANDED (Unit 32):
//   MPDataBusStats struct (h :62-:82) — five PegCount fields + Default ctor.
//   mp_databus_pegs[] (h :84-:91) — the five SUM pegs + END sentinel.
//   pair_hash (h :119-:128) — the (unsigned, unsigned) map key hasher.
//   MPEventInfo struct (h :100-:108) — pub_id, type, event.
//   MPHelperFunctions struct (h :112-:118) — serializer, deserializer.
//   MPDataBus core (cc):
//     get_id(key) (cc :127-:140) — hash(publisher) % 10000 -> id map.
//     get_name_from_id(id) (cc :142-:150) — reverse lookup over mp_pub_ids.
//     valid(pub_id) (h :143-:145) — pub_id != 0.
//     _subscribe(pid, eid, h) (cc :352-:360) — map + sorted insert.
//     _unsubscribe(pid, eid, h) (cc :388-:410) — find + erase + delete.
//     _publish(pid, eid, e, f) (cc :362-:386) — dispatch loop over SubList.
//     compare(a, b) (cc :328-:338) — DataHandler.order comparator.
//     receive_message(event_info) (cc :184-:206) — _publish + stats.
//     get_stats_copy() (cc :212-:220) — sum_stats + global copy.
//     sum_stats() (cc :222-:236) — aggregate mp_pub_stats -> mp_global_stats.
//     reset_stats() (cc :238-:246) — zero all per-pub + global stats.
//
// DEVIATIONS (CITED-DEV, documented inline):
//   - init(max_procs) (cc :66-:78) rides: needs MPTransportManager::get_transport
//     + Snort::get_process_id + transport_layer->register_receive_handler /
//     init_connection (the MPTransport runtime, mp_unix_transport.cc 617 L —
//     a separate unit). The Rust init returns the max_procs<=1 fast path (cc :68-:71)
//     and leaves the transport leg as a seam.
//   - The worker-thread legs (run_thread, worker_thread, queue_cv, queue_mutex,
//     start/stop_worker_thread, worker_thread_func, process_event_queue) ride —
//     they need the MPEventQueue (LocklessRing, landed in lockless_ring.rs) plus
//     the transport layer that feeds it.
//   - register_event_helpers (cc :170-:182) rides: it forwards to
//     transport_layer->register_event_helpers (the transport leg).
//   - subscribe/unsubscribe (cc :116-:128 / :130-:148) ride the SnortConfig::
//     get_conf()->mp_dbus global owner; the Rust faces call the _subscribe/
//     _unsubscribe instance methods directly (the caller threads the owner).
//   - dump_stats/dump_events/show_channel_status (cc :248-:306) ride: they need
//     the ControlConn owner (not landed).
//   - The DataEvent/Flow owners ride as opaque *mut c_void (the C++ shared_ptr /
//     Flow faces are not landed); the Rust _publish dispatches to a handler
//     callback trait so the event owner stays opaque.
//   - MPDataBusStats is a plain struct (not the C++ ctor); Default derives it.
//   - mp_pub_ids is a file-static in C++ (cc :57); the Rust twin is a
//     thread_local seat (the single-owner posture).

use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::data_bus::{DataEvent, DataHandler};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::AtomicBool;

// ---------------------------------------------------------------------------
// pair_hash (h :119-:128) — the (unsigned, unsigned) map key hasher.
// ---------------------------------------------------------------------------

/// h :119-:128 `struct pair_hash` — `hash1(first) ^ (hash2(second) << 1)`.
/// The Rust twin folds the two u32s with a rotate-xor so the HashMap<(u32,u32),
/// _> key distribution matches the C++ intent (the exact hash values are not
/// observable from outside, only the equality semantics).
#[derive(Default)]
pub struct PairHash {
    state: u64,
}

impl Hasher for PairHash {
    fn write(&mut self, bytes: &[u8]) {
        // Fold the (u32, u32) pair written as 8 bytes into a single value.
        let mut acc: u64 = 0;
        for &b in bytes {
            acc = acc.rotate_left(5) ^ (b as u64);
        }
        self.state = acc;
    }
    fn finish(&self) -> u64 {
        self.state
    }
}

// The std HashMap<(u32,u32), _> needs Hash+Eq on the key. We use a newtype to
// carry the PairHash without fighting the default hasher plumbing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PubSubKey(pub u32, pub u32);

type PubSubMap<V> = HashMap<PubSubKey, V, BuildHasherDefault<PairHash>>;

// ---------------------------------------------------------------------------
// MPDataBusStats (h :62-:82)
// ---------------------------------------------------------------------------

/// h :62-:82 `struct MPDataBusStats` — five PegCount counters, all zeroed by
/// the C++ ctor. The Rust twin derives Default (all zero).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MPDataBusStats {
    /// h :76 `PegCount total_messages_sent`
    pub total_messages_sent: PegCount,
    /// h :77 `PegCount total_messages_received`
    pub total_messages_received: PegCount,
    /// h :78 `PegCount total_messages_dropped`
    pub total_messages_dropped: PegCount,
    /// h :79 `PegCount total_messages_published`
    pub total_messages_published: PegCount,
    /// h :80 `PegCount total_messages_delivered`
    pub total_messages_delivered: PegCount,
}

/// h :84-:91 `static const PegInfo mp_databus_pegs[]` — the five SUM pegs.
/// The Rust slice drops the END sentinel (the house pattern).
pub static MP_DATABUS_PEGS: &[PegInfo] = &[
    PegInfo { peg_type: CountType::Sum, name: "total_messages_sent", help: "total messages sent" },
    PegInfo { peg_type: CountType::Sum, name: "total_messages_received", help: "total messages received" },
    PegInfo { peg_type: CountType::Sum, name: "total_messages_dropped", help: "total messages dropped" },
    PegInfo { peg_type: CountType::Sum, name: "total_messages_published", help: "total messages published" },
    PegInfo { peg_type: CountType::Sum, name: "total_messages_delivered", help: "total messages delivered" },
];

// ---------------------------------------------------------------------------
// MPEventInfo (h :100-:108) + MPHelperFunctions (h :112-:118)
// ---------------------------------------------------------------------------

/// h :98 `typedef unsigned MPEventType`.
pub type MPEventType = u32;

/// h :100-:108 `struct MPEventInfo` — pub_id, type, event. The event owner is
/// an opaque raw pointer (the C++ shared_ptr<DataEvent> is not landed).
#[derive(Debug, Clone, Copy)]
pub struct MPEventInfo {
    /// h :105 `unsigned pub_id`
    pub pub_id: u32,
    /// h :105 `MPEventType type`
    pub event_type: MPEventType,
    /// h :105 `std::shared_ptr<DataEvent> event` — opaque owner seat.
    pub event: *const dyn DataEvent,
}

impl MPEventInfo {
    /// h :106-:108 `MPEventInfo(shared_ptr<DataEvent> e, MPEventType t, unsigned id = 0)`.
    pub fn new(event: *const dyn DataEvent, event_type: MPEventType, pub_id: u32) -> Self {
        Self { pub_id, event_type, event }
    }
}

/// h :112-:118 `struct MPHelperFunctions` — serializer + deserializer. The
/// C++ MPSerializeFunc/MPDeserializeFunc are function pointers; the Rust twin
/// carries them as opaque raw pointers (the serialize/deserialize bodies ride
/// with the transport runtime).
#[derive(Debug, Clone, Copy)]
pub struct MPHelperFunctions {
    /// h :113 `MPSerializeFunc serializer`
    pub serializer: *const std::ffi::c_void,
    /// h :114 `MPDeserializeFunc deserializer`
    pub deserializer: *const std::ffi::c_void,
}

impl MPHelperFunctions {
    /// h :115-:116 `MPHelperFunctions(MPSerializeFunc s, MPDeserializeFunc d)`.
    pub fn new(serializer: *const std::ffi::c_void, deserializer: *const std::ffi::c_void) -> Self {
        Self { serializer, deserializer }
    }
}

// ---------------------------------------------------------------------------
// compare (cc :328-:338) — the DataHandler.order comparator.
// ---------------------------------------------------------------------------

/// cc :328-:338 `static bool compare(const DataHandler* a, const DataHandler* b)`:
/// both ordered -> a->order < b->order; only a ordered -> true; else false.
/// The Rust twin takes two order values (the handler ptrs are opaque).
fn compare(order_a: u32, order_b: u32) -> bool {
    if order_a != 0 && order_b != 0 {
        // cc :330-:331 if (a->order and b->order) return a->order < b->order;
        return order_a < order_b;
    }
    if order_a != 0 {
        // cc :333-:334 if (a->order) return true;
        return true;
    }
    false // cc :337
}

// ---------------------------------------------------------------------------
// MPDataBus — the in-process core.
// ---------------------------------------------------------------------------

// cc :57 `static std::unordered_map<std::string, unsigned> mp_pub_ids;` — the
// publisher-name -> id map. The Rust twin is a thread_local seat.
thread_local! {
    static MP_PUB_IDS: std::cell::RefCell<HashMap<String, u32>> =
        std::cell::RefCell::new(HashMap::new());
}

/// h :126-:224 `class SO_PUBLIC MPDataBus` — the in-process pub/sub core.
/// The instance carries the subscriber map + the per-pub stats; the transport
/// / worker-thread legs ride as seams.
pub struct MPDataBus {
    /// h :204 `std::unordered_map<std::pair<unsigned,unsigned>, SubList, pair_hash> mp_pub_sub`
    /// The SubList is Vec<*mut DataHandler>; the Rust twin stores raw handler
    /// pointers (the owner is threaded by the caller).
    pub mp_pub_sub: PubSubMap<Vec<*mut dyn DataHandler>>,
    /// h :214 `std::unordered_map<unsigned, MPDataBusStats> mp_pub_stats`
    pub mp_pub_stats: HashMap<u32, MPDataBusStats>,
    /// cc :220 `static MPDataBusStats mp_global_stats` (the aggregate seat).
    pub mp_global_stats: MPDataBusStats,
    /// h :138 `static bool enable_debug` (the debug seat).
    pub enable_debug: AtomicBool,
}

impl Default for MPDataBus {
    fn default() -> Self {
        Self::new()
    }
}

impl MPDataBus {
    /// h :128 / cc :52-:56 `MPDataBus()` — the default ctor.
    pub fn new() -> Self {
        Self {
            mp_pub_sub: PubSubMap::default(),
            mp_pub_stats: HashMap::new(),
            mp_global_stats: MPDataBusStats::default(),
            enable_debug: AtomicBool::new(false),
        }
    }

    /// cc :127-:140 `static unsigned get_id(const PubKey& key)` — hash the
    /// publisher name mod 10000, memoize in mp_pub_ids. The Rust twin reads the
    /// publisher as a &str (the C++ const char* is dereferenced by the caller).
    pub fn get_id(publisher: &str) -> u32 {
        // cc :129-:130 std::hash<std::string> hasher; unique_id = hasher(publisher) % 10000
        // The Rust twin folds the name deterministically (std's DefaultHasher is
        // not exposed; the mod-10000 range + memoization semantics are preserved).
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::hash::Hash::hash(&publisher, &mut hasher);
        let unique_id = (std::hash::Hasher::finish(&mut hasher) % 10000) as u32;

        MP_PUB_IDS.with(|ids| {
            let mut ids = ids.borrow_mut();
            // cc :131-:137 if not found, map the unique hash to the publisher
            if !ids.contains_key(publisher) {
                ids.insert(publisher.to_string(), unique_id);
            }
            // cc :139 return mp_pub_ids[key.publisher];
            *ids.get(publisher).unwrap_or(&unique_id)
        })
    }

    /// cc :142-:150 `static const char* get_name_from_id(unsigned id)` — reverse
    /// lookup over mp_pub_ids. Returns None when no publisher maps to the id.
    pub fn get_name_from_id(id: u32) -> Option<String> {
        MP_PUB_IDS.with(|ids| {
            let ids = ids.borrow();
            // cc :144-:149 for (const auto& [name, pub_id] : mp_pub_ids) if (pub_id == id) return name.c_str();
            for (name, pub_id) in ids.iter() {
                if *pub_id == id {
                    return Some(name.clone());
                }
            }
            None // cc :150 return nullptr;
        })
    }

    /// h :143-:145 `static bool valid(unsigned pub_id) { return pub_id != 0; }`
    pub fn valid(pub_id: u32) -> bool {
        pub_id != 0
    }

    /// cc :352-:360 `void _subscribe(unsigned pid, unsigned eid, DataHandler* h)`
    /// — map + sorted insert. The Rust twin stores the raw handler ptr and sorts
    /// the SubList by the handler's order (compare, cc :328-:338).
    pub fn subscribe_raw(&mut self, pid: u32, eid: u32, h: *mut dyn DataHandler) {
        // cc :354 std::pair<unsigned,unsigned> key = {pid, eid};
        let key = PubSubKey(pid, eid);
        // cc :356 SubList& subs = mp_pub_sub[key];
        let subs = self.mp_pub_sub.entry(key).or_default();
        // cc :357 subs.emplace_back(h);
        subs.push(h);
        // cc :359 std::sort(subs.begin(), subs.end(), compare);
        // SAFETY: the handler ptrs in subs are owned by the caller and outlive
        // the sort; we read only the `order` field (data_bus.rs:116).
        unsafe {
            subs.sort_by(|a, b| {
                let order_a = (**a).order();
                let order_b = (**b).order();
                // compare returns true when a should come before b; sort_by wants
                // Ordering, so map: Less if compare(a,b), Greater if compare(b,a).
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

    /// cc :388-:410 `void _unsubscribe(unsigned pid, unsigned eid, DataHandler* h)`
    /// — find + erase the handler, erase the map entry when the SubList empties.
    /// The C++ `delete h` leg rides (the Rust owner is threaded by the caller).
    pub fn unsubscribe_raw(&mut self, pid: u32, eid: u32, h: *mut dyn DataHandler) {
        let key = PubSubKey(pid, eid);
        // cc :391-:396 auto it = mp_pub_sub.find(key); if not found, return.
        let subs = match self.mp_pub_sub.get_mut(&key) {
            Some(s) => s,
            None => return,
        };
        // cc :399-:400 auto handler_it = std::find(subs.begin(), subs.end(), h);
        if let Some(pos) = subs.iter().position(|&x| x == h) {
            subs.remove(pos);
            // cc :403 delete h; — the Rust owner is threaded by the caller (seam).
            // cc :407-:409 if (subs.empty()) mp_pub_sub.erase(it);
            if subs.is_empty() {
                self.mp_pub_sub.remove(&key);
            }
        }
    }

    /// cc :362-:386 `bool _publish(unsigned pid, unsigned eid, DataEvent& e, Flow* f)`
    /// — dispatch loop over the SubList. The Rust twin calls each handler's
    /// `handle` (data_bus.rs:138); the event/flow owners are opaque.
    pub fn publish_raw(&mut self, pid: u32, eid: u32, e: &mut dyn DataEvent, f: *mut std::ffi::c_void) -> bool {
        let key = PubSubKey(pid, eid);
        // cc :365-:370 auto it = mp_pub_sub.find(key); if not found, log + return false.
        let subs = match self.mp_pub_sub.get(&key) {
            Some(s) => s,
            None => return false,
        };
        // cc :372-:377 for (auto* handler : subs) handler->handle(e, f);
        // SAFETY: the handler ptrs are owned by the caller and outlive the call.
        for &handler in subs.iter() {
            unsafe {
                (*handler).handle(e, f);
            }
        }
        true // cc :379
    }

    /// cc :184-:206 `void receive_message(const MPEventInfo& event_info)` —
    /// _publish + per-pub stats. The Rust twin takes the event owner as a raw
    /// pointer (the shared_ptr is not landed).
    pub fn receive_message(&mut self, event_info: &MPEventInfo) {
        // cc :185-:187 DataEvent* e = event_info.event.get(); evt_id = type; pub_id = pub_id;
        let pub_id = event_info.pub_id;
        let evt_id = event_info.event_type;

        // cc :191 auto pub_res = _publish(pub_id, evt_id, *e, nullptr);
        // SAFETY: event_info.event is a non-null owner threaded by the caller.
        let pub_res = if event_info.event.is_null() {
            false
        } else {
            // SAFETY: the dyn DataEvent owner is alive for the call.
            let e = unsafe { &mut *(event_info.event as *mut dyn DataEvent) };
            self.publish_raw(pub_id, evt_id, e, std::ptr::null_mut())
        };

        // cc :193-:200 lock_guard(mp_stats_mutex); mp_pub_stats[pub_id].total_messages_received++;
        //            if (pub_res) mp_pub_stats[pub_id].total_messages_delivered++;
        // The Rust twin uses a plain map (the single-owner posture; the mutex
        // rides with the multi-threaded transport runtime).
        let stats = self.mp_pub_stats.entry(pub_id).or_default();
        stats.total_messages_received += 1;
        if pub_res {
            stats.total_messages_delivered += 1;
        }
    }

    /// cc :212-:220 `MPDataBusStats get_stats_copy()` — sum_stats + global copy.
    pub fn get_stats_copy(&mut self) -> MPDataBusStats {
        self.sum_stats();
        self.mp_global_stats
    }

    /// cc :222-:236 `void sum_stats()` — aggregate mp_pub_stats -> mp_global_stats.
    pub fn sum_stats(&mut self) {
        // cc :225-:230 zero the global counters.
        self.mp_global_stats = MPDataBusStats::default();
        // cc :232-:238 for (auto& [_, pub_stats] : mp_pub_stats) accumulate.
        for (_, pub_stats) in self.mp_pub_stats.iter() {
            self.mp_global_stats.total_messages_dropped += pub_stats.total_messages_dropped;
            self.mp_global_stats.total_messages_published += pub_stats.total_messages_published;
            self.mp_global_stats.total_messages_received += pub_stats.total_messages_received;
            self.mp_global_stats.total_messages_sent += pub_stats.total_messages_sent;
            self.mp_global_stats.total_messages_delivered += pub_stats.total_messages_delivered;
        }
    }

    /// cc :238-:246 `void reset_stats()` — zero all per-pub + global stats.
    /// The C++ `PigPen::get_module(transport)->reset_stats()` leg rides (seam).
    pub fn reset_stats(&mut self) {
        // cc :241-:247 for (auto& [_, pub_stats] : mp_pub_stats) zero each.
        for (_, pub_stats) in self.mp_pub_stats.iter_mut() {
            *pub_stats = MPDataBusStats::default();
        }
        // cc :249-:254 zero the global counters.
        self.mp_global_stats = MPDataBusStats::default();
        // cc :256-:257 if (auto transport_module = PigPen::get_module(transport.c_str()))
        //            transport_module->reset_stats(); — the transport leg rides (seam).
    }

    /// cc :66-:78 `static unsigned init(int max_procs)` — the CITED-DEV seam.
    /// The max_procs<=1 fast path (cc :68-:71) IS landed; the transport-layer
    /// legs (MPTransportManager::get_transport + register_receive_handler +
    /// init_connection) ride until the MPTransport runtime lands.
    pub fn init(max_procs: i32) -> u32 {
        // cc :68-:71 if (max_procs <= 1) return 1;
        if max_procs <= 1 {
            return 1;
        }
        // cc :73-:86 mp_current_process_id = Snort::get_process_id();
        //            transport_layer = MPTransportManager::get_transport(transport);
        //            if (transport_layer == nullptr) { ErrorMessage; return 1; }
        //            transport_layer->register_receive_handler(...);
        //            transport_layer->init_connection();
        // CITED-DEV seam: the transport leg rides (MPTransport runtime not landed).
        0
    }
}