//! network_inspectors/perf_monitor/flow_ip_tracker.{h,cc} — the
//! per-IP-pair (flow) perf tracker.
//!
//! Ground faces (md5 flow_ip_tracker.cc `e5ff5abf35ce91738ca57da26b33331c`,
//! 296 lines; flow_ip_tracker.h `7cc1c6df5341c9d1dec4812926046f44`, 98
//! lines):
//!
//!   h :24-:27 includes "hash/xhash.h",
//!       "network_inspectors/appid/application_ids.h", "perf_tracker.h".
//!   h :29-:35 `enum FlowState { SFS_STATE_TCP_ESTABLISHED = 0,
//!       SFS_STATE_TCP_CLOSED, SFS_STATE_UDP_CREATED, SFS_STATE_MAX }`.
//!   h :37-:43 `enum FlowType { SFS_TYPE_TCP = 0, SFS_TYPE_UDP,
//!       SFS_TYPE_OTHER, SFS_TYPE_MAX }`.
//!   h :45-:51 `struct TrafficStats { PegCount packets_a_to_b;
//!       PegCount bytes_a_to_b; PegCount packets_b_to_a;
//!       PegCount bytes_b_to_a; }`.
//!   h :53-:65 `struct FlowStateValue { char appid_name[40] =
//!       "APPID_NONE"; uint16_t port_a = 0; uint16_t port_b = 0;
//!       uint8_t protocol = 0; TrafficStats traffic_stats[SFS_TYPE_MAX] =
//!       {}; PegCount total_packets = 0; PegCount total_bytes = 0;
//!       PegCount total_flow_latency = 0; PegCount total_rule_latency = 0;
//!       PegCount state_changes[SFS_STATE_MAX] = {}; }`.
//!   h :67 `class FlowIPTracker : public PerfTracker`.
//!   h :73-:81 the face: `initialize(size_t)`, `reset()`,
//!       `update(Packet*)`, `process(bool)`, `update_state(...)`,
//!       `get_ip_map()`.
//!   h :84-:90 private members: `FlowStateValue stats`, `snort::XHash*
//!       ip_map`, `char ip_a[41], ip_b[41], port_a[8], port_b[8],
//!       protocol[8]`, `char appid_name[40] = "APPID_NONE",
//!       flow_latency[20] = {}, rule_latency[20] = {}`, `int perf_flags`,
//!       `PerfConfig* perf_conf`, `size_t memcap`.
//!   cc :42 `#define DEFAULT_XHASH_NROWS 1021`.
//!   cc :43 `#define TRACKER_NAME PERF_NAME "_flow_ip"`.
//!   cc :45-:49 `struct FlowStateKey { SfIp ipA; SfIp ipB; }`.
//!   cc :51-:100 `find_stats(...)` — orders the pair with
//!       `src_addr->less_than(*dst_addr)` (cc :57-:68) into `key.ipA` /
//!       `key.ipB` and the `*swapped` flag; looks the key up with
//!       `ip_map->get_user_data(&key)` (cc :70); on a hit refreshes
//!       appid_name (strncpy, cc :74-:75) and the ports (cc :76-:85),
//!       protocol and both latencies (cc :86-:88); on a miss inserts
//!       with `ip_map->insert(&key, nullptr)` (cc :92, `!= HASH_OK` ->
//!       `return nullptr`) and zero-fills the fresh value from the
//!       cursor (`get_user_data()`, cc :94) with
//!       `static constexpr FlowStateValue fsv_empty_value` (cc :95-:96).
//!   cc :102-:119 `initialize(size_t new_memcap)` — first call builds
//!       `new XHash(DEFAULT_XHASH_NROWS, sizeof(FlowStateKey),
//!       sizeof(FlowStateValue), new_memcap)` (cc :106-:107); later calls
//!       return `need_pruning = (new_memcap < memcap)` and
//!       `ip_map->set_memcap(new_memcap)` (cc :111-:114).
//!   cc :121-:168 ctor — `PerfTracker(perf, TRACKER_NAME, PERF_FLOWIP)`,
//!       `perf_flags(perf->perf_flags)`, `perf_conf(perf)`; then
//!       `register_section("flow_ip")` + **23** `register_field`s
//!       (`ip_a`, `ip_b`; the twelve `traffic_stats` counters; the three
//!       `state_changes` counters; the eight `char[]` fields) +
//!       `finalize_fields()`; `stats.total_packets = stats.total_bytes =
//!       0`; `memcap = perf->flowip_memcap`; `ip_map = new XHash(...)`.
//!   cc :170-:178 dtor — copies `XHashStats::{nodes_created,
//!       memcap_deletes, memcap_prunes}` into `pmstats` and deletes the
//!       map.
//!   cc :180-:181 `reset()` — `ip_map->clear_hash()`.
//!   cc :183-:249 `update(Packet*)` — gated on `p->has_ip() &&
//!       !p->is_rebuilt()` (cc :185); gathers `get_src()` / `get_dst()`
//!       (cc :189-:190) and the zero-initialised locals (cc :191-:196);
//!       under `t_constraints->flow_ip_all` AND a non-null `p->flow`
//!       reads the ports (`ptrs.sp`/`ptrs.dp`), the appid name (the
//!       appid session API), `flow->ip_proto` and both flow latencies
//!       (cc :198-:219); picks the type from `ptrs.tcph` / `ptrs.udph`
//!       (cc :221-:225); `find_stats` (cc :227-:228, `!value` ->
//!       return, cc :229-:230); then the four-branch accumulate on
//!       `swapped` plus `total_packets++` / `total_bytes += len`
//!       (cc :232-:247).
//!   cc :252-:280 `process(bool)` — walks `find_first_node()` /
//!       `find_next_node()` (cc :254), formats `ip_a`/`ip_b` with
//!       `ntop`, `appid_name` (or `"APPID_NONE"` when empty) and the
//!       four `snprintf` legs (cc :258-:271), `memcpy(&stats, cur_stats,
//!       sizeof(stats))` (cc :273) and `write()` (cc :275); after the
//!       walk, `if (!(perf_flags & PERF_SUMMARY)) reset();` (cc :279-:280).
//!   cc :282-:296 `update_state(...)` — `find_stats` (cc :288-:289),
//!       `!value` -> `return 1` (cc :290-:291), else
//!       `value->state_changes[state]++; return 0;` (cc :293-:295).
//!
//! # Deviations (reported for the orchestrator's KNOWN DEVIATIONS ledger;
//! this unit does NOT append a `##` section)
//!
//! (a) The `PerfConfig*` ctor param drops (U80/U81/U82 deviation (a)
//!     family) — but the ground ctor READS `perf->perf_flags` (cc :122)
//!     and `perf->flowip_memcap` (cc :166) and both are behaviourally
//!     relevant (`perf_flags & PERF_SUMMARY` gates the post-walk reset,
//!     cc :279; `flowip_memcap` sizes the XHash, cc :167). The port
//!     therefore takes them as explicit ctor params
//!     (`perf_flags: u32`, `flowip_memcap: u64`), mirroring U82's
//!     `flow_max_port_to_track` seat. Ground defaults: `perf_flags = 0`
//!     and `flowip_memcap = 0` (perf_module.h :96). `PERF_FLOWIP`
//!     (cc :121) has no seat on the landed `PerfTracker` and is
//!     cite-only (same posture as U81's `PERF_CPU`).
//!
//! (b) THE COUNTER ALIASING DEVIATION — the U82 row-505 law applied to
//!     the fifteen `PegCount` members of the single `FlowStateValue
//!     stats` seat (h :62-:64) and its nested `traffic_stats[3]` /
//!     `state_changes[3]` arrays (h :60, :63). The ground registers each
//!     of them as a bare `PegCount*` into the formatter (cc :124-:157)
//!     and `process()` overwrites them with `memcpy(&stats, cur_stats,
//!     sizeof(stats))` (cc :273) immediately before `write()` (cc :275)
//!     — i.e. it writes THROUGH the registered seat on every walk step.
//!     That write-through-a-registered-pointer pattern is unsound in
//!     Rust (Miri flags the held shared view as invalidated under both
//!     Stacked and Tree Borrows; the stable compiler can miscompile the
//!     read as stale). The port therefore OWNS one `Cell<PegCount>` per
//!     counter in a leaked `[TrafficStatsCells; 3]` + leaked scalar
//!     Cells (the U82 Cell-owner law), registers `&'static PegCount`
//!     views over those same locations (live identity — the formatter's
//!     write face), and reads back through the sound `Cell::get()`
//!     accessors (`traffic_packets()`, `state_change()`, ...). The leak
//!     is bounded: one tracker per packet thread, 19 Cells (~152 B).
//!
//! (c) THE STRING-SEAT DEVIATION — the ground's eight `char[]` members
//!     (h :86-:89: `ip_a[41]`, `ip_b[41]`, `port_a[8]`, `port_b[8]`,
//!     `protocol[8]`, `appid_name[40] = "APPID_NONE"`, `flow_latency[20]
//!     = {}`, `rule_latency[20] = {}`) are registered as NUL-terminated
//!     char pointers (cc :123-:124, :158-:163) and refilled in place by
//!     `process()` (cc :258-:271). The landed `PerfFormatter` only offers
//!     `register_field_str(&str, &'static str)`
//!     (perf_formatter.rs :165) — a snapshot with no in-place update
//!     face — so the port (i) leaks one owned `String` per field as the
//!     LIVE owner behind a `RefCell<String>`, (ii) registers the
//!     construction-time `&'static str` seed (the formatter's identity /
//!     write face, matching the ground's registration order), and
//!     (iii) exposes the current formatted values through the sound
//!     `formatted()` accessor (the twin's read-back face, deviation (b)
//!     law — never dereference a registered `&'static str` after a
//!     write). The `strncpy` truncation legs (cc :74-:75, :215-:216,
//!     :263-:266) ride `strncpy_n`, which truncates at the field's byte
//!     width exactly like the ground's `sizeof(dst) - 1` + explicit
//!     NUL.
//!
//! (d) THE VALUE-ARENA DEVIATION — the ground stores each
//!     `FlowStateValue` INLINE in the XHash node
//!     (`xhash.cc:196-:203`: `hnode->data = (char*)hnode +
//!     sizeof(HashNode) + keysize`, memcpy'd only when `data` is
//!     non-null, so `insert(&key, nullptr)` yields a fresh zeroed blob),
//!     and hands out `FlowStateValue*` directly (cc :70, :94). The
//!     landed `XHash` stores an OPAQUE `usize` payload
//!     (`hash_defs.rs:17`, xhash.rs :17) and its `free_user_data` hook is
//!     a documented no-op, so the inline-blob model has no seat. The port
//!     therefore keeps a tracker-owned `Vec<FlowStateValue>` arena, stores
//!     the arena INDEX as the XHash payload, and reproduces the ground's
//!     zero-init explicitly by seeding `FlowStateValue::default()`
//!     (cc :95-:96 `static constexpr FlowStateValue fsv_empty_value;
//!     *value = fsv_empty_value;`). `find_stats` / `update_state` return
//!     the index rather than a pointer.
//!
//! (e) THE KEY-SERIALISATION DEVIATION — the ground's key is
//!     `struct FlowStateKey { SfIp ipA; SfIp ipB; }` (cc :45-:49) with
//!     `sizeof(FlowStateKey)` passed as the XHash keysize (cc :107,
//!     :167). Ground `SfIp` is `__attribute__((__packed__))` over a
//!     16-byte anonymous union plus `int16_t family` (sf_ip.h :115-:127),
//!     so `sizeof(SfIp)` is 18 and `sizeof(FlowStateKey)` is 36 — raw
//!     struct bytes, padding-free. The port's `SfIp` is
//!     `{ ip8: [u8; 16], family: i16 }` (sf_ip.rs :288-:293), the same
//!     18-byte logical layout. The port serialises the pair explicitly as
//!     `keysize = 36` — `ipA.ip8[16] ++ ipA.family (i16 LE) ++
//!     ipB.ip8[16] ++ ipB.family (i16 LE)` — which is byte-identical in
//!     shape to the ground's packed layout and satisfies the port's
//!     `insert` assert `key.len() == self.keysize` (xhash.rs :203).
//!
//! (f) THE APPID SESSION SEAM (cite-only) — the ground's `update` reads
//!     the application name through the service-detector API:
//!     `appid_api.get_appid_session_api(*p->flow)` then
//!     `appid_session_api->get_app_id(&service_id, nullptr, nullptr,
//!     nullptr, nullptr)` then `appid_api.get_application_name(service_id,
//!     *p->flow)` (cc :206-:218). The port's `appid_api.rs` is a
//!     cite-only stub (no `AppIdSessionApi`, no `get_application_name`
//!     overload over a `Flow`), so this leg is CITE-ONLY: the port keeps
//!     the ground's zero-initialised `curr_appid_name` (cc :191
//!     `char curr_appid_name[40] = {}`) and never fills it, which is
//!     exactly the ground's behaviour when the session API is absent
//!     (cc :207 `if (appid_session_api)` false). The four OTHER legs of
//!     the same `flow_ip_all` block DO port: `ptrs.sp`/`ptrs.dp`
//!     (cc :203-:204), `flow->ip_proto` (cc :220) and
//!     `flowstats.total_flow_latency` / `total_rule_latency`
//!     (cc :221-:222) all have landed seats.
//!
//! (g) `t_constraints` has no landed seat — the ground reads
//!     `t_constraints->flow_ip_all` (cc :198); the port takes it as an
//!     explicit `update` param (`flow_ip_all: bool`), the house
//!     explicit-param posture (deviation (a) family). Ground default
//!     `false` (perf_module.h :82).
//!
//! (h) The `process(bool)` bool drops — the ground ignores it (cc :252,
//!     the U81/U82 dropped-the-same-shape precedent).
//!
//! (i) The `write()` leg rides the landed `PerfTracker::process` seam
//!     (`fmt: &mut dyn PerfFormatterIo`, `out: &mut Option<File>`) rather
//!     than the ground's `PerfFormatter*` member (perf_tracker.h :77) —
//!     the Rust `PerfTracker` holds no formatter field (U80 deviation
//!     (c), U81 deviation (d), U82 deviation (d)). A `FlowIpFormatterIo`
//!     bridge (this file) adapts a `&mut PerfFormatter` to the seam,
//!     mirroring the U82 `FlowFormatterIo` precedent. The ground's
//!     `write()` is `PerfTracker::write()` (perf_tracker.cc :179-:182
//!     `formatter->write(fh, cur_time)`).
//!
//! (j) The dtor's `pmstats` copies (cc :172-:175:
//!     `flow_tracker_creates = nodes_created`,
//!     `flow_tracker_total_deletes = memcap_deletes`,
//!     `flow_tracker_prunes = memcap_prunes`) are CITE-ONLY — the
//!     THREAD_LOCAL `pmstats` seat is deferred in the port
//!     (perf_pegs.rs :61-:68). The landed `XHashStats`
//!     (xhash.rs :34-:40) carries `memcap_prunes` and `memcap_deletes`
//!     but NOT `nodes_created` (ground `xhash.h:40-:46` has it), so even
//!     the source field is partly seatless. Read the live counters
//!     through `ip_map().get_stats()` instead.
//!
//! (k) Port scalar widths. Ground `update` uses `int len = p->pktlen`
//!     (cc :221; packet.h :162 `uint32_t pktlen`); the port seat is
//!     `Packet::len: u32` (packet.rs :10). The accumulate legs
//!     `bytes_a_to_b += len` (cc :240) are evaluated in `PegCount`
//!     (`u64`, counts.rs :20) via a widening cast — equivalent for all
//!     u32 lengths. Ground `find_stats`'s `int* swapped` out-param
//!     (cc :52) rides the return pair `(usize, bool)` (deviation (d)).
//!
//! (l) `get_src()` / `get_dst()` return `Option<&SfIp>` in the port
//!     (ip_api.rs :201, :210 — `None` iff `type_ == IpApiType::None`),
//!     while the ground hands back a bare `const SfIp*` that it
//!     dereferences unconditionally at cc :57 (`src_addr->less_than(...)`).
//!     The gate `p->has_ip()` (cc :185) makes both legs non-null in the
//!     ground's own control flow, so the port substitutes an unset
//!     `SfIp::new()` for a `None` leg rather than unwrapping — the
//!     unreachable-in-practice leg then behaves exactly as the ground's
//!     `less_than` does on an unset address (sf_ip.h :180-:181,
//!     sf_ip.rs :450-:455: false when either side is unset, so the pair
//!     is stored unswapped).

use crate::framework::counts::PegCount;
use crate::network_inspectors::perf_monitor::perf_formatter::PerfFormatter;
use crate::network_inspectors::perf_monitor::perf_tracker::PerfTracker;
use crate::protocols::packet::Packet;
use crate::sfip::sf_ip::SfIp;

/// cc :43 `#define TRACKER_NAME PERF_NAME "_flow_ip"`. The C macro
/// expands `PERF_NAME` ("perf_monitor", perf_module.rs :63) to a literal,
/// so the port spells the expansion directly (`concat!` cannot take a
/// const; the U81 `TRACKER_NAME` precedent, cpu_tracker.rs :54, and the
/// U82 one, flow_tracker.rs :111).
pub const TRACKER_NAME: &str = "perf_monitor_flow_ip";

/// cc :42 `#define DEFAULT_XHASH_NROWS 1021`.
pub const DEFAULT_XHASH_NROWS: i32 = 1021;

/// h :86-:89 the `char[]` field widths the ground's `snprintf` /
/// `strncpy` legs are bounded by (`sizeof(dst) - 1` + explicit NUL).
pub const IP_BUF_SIZE: usize = 41; // h :86 `char ip_a[41], ip_b[41]`
pub const SMALL_BUF_SIZE: usize = 8; // h :87 `port_a[8], port_b[8], protocol[8]`
pub const APPID_BUF_SIZE: usize = 40; // h :88 `char appid_name[40]`
pub const LATENCY_BUF_SIZE: usize = 20; // h :89 `flow_latency[20], rule_latency[20]`

/// h :88 the `appid_name` default (`char appid_name[40] = "APPID_NONE"`),
/// also the `process()` fallback when a node's name is empty
/// (cc :262-:266).
pub const APPID_NONE: &str = "APPID_NONE";

/// The XHash key byte width — deviation (e): the ground's
/// `sizeof(FlowStateKey)` over the packed 18-byte `SfIp` pair.
pub const FLOW_STATE_KEY_SIZE: u32 = 36;

/// h :29-:35 `enum FlowState { SFS_STATE_TCP_ESTABLISHED = 0,
/// SFS_STATE_TCP_CLOSED, SFS_STATE_UDP_CREATED, SFS_STATE_MAX }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum FlowState {
    /// h :30 `SFS_STATE_TCP_ESTABLISHED = 0`
    TcpEstablished = 0,
    /// h :31 `SFS_STATE_TCP_CLOSED`
    TcpClosed = 1,
    /// h :32 `SFS_STATE_UDP_CREATED`
    UdpCreated = 2,
    /// h :33 `SFS_STATE_MAX` — the array bound (3), not a valid index.
    Max = 3,
}

impl FlowState {
    /// The array index into `state_changes[SFS_STATE_MAX]` (h :63).
    pub fn index(self) -> Option<usize> {
        match self {
            FlowState::TcpEstablished => Some(0),
            FlowState::TcpClosed => Some(1),
            FlowState::UdpCreated => Some(2),
            FlowState::Max => None,
        }
    }
}

/// h :37-:43 `enum FlowType { SFS_TYPE_TCP = 0, SFS_TYPE_UDP,
/// SFS_TYPE_OTHER, SFS_TYPE_MAX }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum FlowType {
    /// h :38 `SFS_TYPE_TCP = 0`
    Tcp = 0,
    /// h :39 `SFS_TYPE_UDP`
    Udp = 1,
    /// h :40 `SFS_TYPE_OTHER`
    Other = 2,
    /// h :41 `SFS_TYPE_MAX` — the array bound (3), not a valid index.
    Max = 3,
}

impl FlowType {
    /// The array index into `traffic_stats[SFS_TYPE_MAX]` (h :60).
    pub fn index(self) -> Option<usize> {
        match self {
            FlowType::Tcp => Some(0),
            FlowType::Udp => Some(1),
            FlowType::Other => Some(2),
            FlowType::Max => None,
        }
    }
}

/// h :45-:51 `struct TrafficStats { PegCount packets_a_to_b;
/// PegCount bytes_a_to_b; PegCount packets_b_to_a; PegCount bytes_b_a; }`.
///
/// Plain data (the ground's POD). The FORMATTER's views of the twelve
/// members ride the leaked `TrafficStatsCells` owners below (deviation
/// (b)); this struct is the arena's value seat (deviation (d)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficStats {
    /// h :47 `PegCount packets_a_to_b;`
    pub packets_a_to_b: PegCount,
    /// h :48 `PegCount bytes_a_to_b;`
    pub bytes_a_to_b: PegCount,
    /// h :49 `PegCount packets_b_to_a;`
    pub packets_b_to_a: PegCount,
    /// h :50 `PegCount bytes_b_to_a;`
    pub bytes_b_to_a: PegCount,
}

/// h :53-:65 `struct FlowStateValue`.
///
/// The arena's value seat (deviation (d)). `appid_name` is the ground's
/// `char appid_name[40] = "APPID_NONE"` (h :54) held as a bounded `String`
/// — `strncpy_n` reproduces the `sizeof(dst) - 1` + NUL truncation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowStateValue {
    /// h :54 `char appid_name[40] = "APPID_NONE";`
    pub appid_name: String,
    /// h :55 `uint16_t port_a = 0;`
    pub port_a: u16,
    /// h :56 `uint16_t port_b = 0;`
    pub port_b: u16,
    /// h :57 `uint8_t protocol = 0;`
    pub protocol: u8,
    /// h :60 `TrafficStats traffic_stats[SFS_TYPE_MAX] = {};` — the
    /// twelve counters, indexed by `FlowType` (0..2).
    pub traffic_stats: [TrafficStats; FlowType::Max as usize],
    /// h :62 `PegCount total_packets = 0;`
    pub total_packets: PegCount,
    /// h :63 `PegCount total_bytes = 0;`
    pub total_bytes: PegCount,
    /// h :64 `PegCount total_flow_latency = 0;`
    pub total_flow_latency: PegCount,
    /// h :65 `PegCount total_rule_latency = 0;`
    pub total_rule_latency: PegCount,
    /// h :63 `PegCount state_changes[SFS_STATE_MAX] = {};` — the three
    /// counters, indexed by `FlowState` (0..2).
    pub state_changes: [PegCount; FlowState::Max as usize],
}

impl Default for FlowStateValue {
    /// h :53-:65 — every member's C++ default initialiser, and the
    /// `static constexpr FlowStateValue fsv_empty_value` the ground
    /// assigns into a fresh node (cc :95-:96).
    fn default() -> Self {
        FlowStateValue {
            appid_name: APPID_NONE.to_string(),
            port_a: 0,
            port_b: 0,
            protocol: 0,
            traffic_stats: [TrafficStats::default(); FlowType::Max as usize],
            total_packets: 0,
            total_bytes: 0,
            total_flow_latency: 0,
            total_rule_latency: 0,
            state_changes: [0 as PegCount; FlowState::Max as usize],
        }
    }
}

/// The twelve formatter-facing counters of one `traffic_stats[type]`
/// slot (h :47-:50), as `Cell` owners (deviation (b)) — leaked BEFORE the
/// registrations so the `&'static PegCount` views point at stable
/// locations.
#[derive(Debug)]
pub struct TrafficStatsCells {
    /// h :47 `PegCount packets_a_to_b;`
    pub packets_a_to_b: std::cell::Cell<PegCount>,
    /// h :48 `PegCount bytes_a_to_b;`
    pub bytes_a_to_b: std::cell::Cell<PegCount>,
    /// h :49 `PegCount packets_b_to_a;`
    pub packets_b_to_a: std::cell::Cell<PegCount>,
    /// h :50 `PegCount bytes_b_to_a;`
    pub bytes_b_to_a: std::cell::Cell<PegCount>,
}

impl TrafficStatsCells {
    fn new() -> Self {
        TrafficStatsCells {
            packets_a_to_b: std::cell::Cell::new(0 as PegCount),
            bytes_a_to_b: std::cell::Cell::new(0 as PegCount),
            packets_b_to_a: std::cell::Cell::new(0 as PegCount),
            bytes_b_to_a: std::cell::Cell::new(0 as PegCount),
        }
    }
}

/// The eight `char[]` members of the `stats` seat (h :86-:89), as `String`
/// owners behind `RefCell` (deviation (c)) — the LIVE faces `process()`
/// refills, the registered `&'static str` seeds being construction-time
/// snapshots only.
#[derive(Debug)]
pub struct StringFields {
    /// h :86 `char ip_a[41]`
    pub ip_a: std::cell::RefCell<String>,
    /// h :86 `char ip_b[41]`
    pub ip_b: std::cell::RefCell<String>,
    /// h :87 `char port_a[8]`
    pub port_a: std::cell::RefCell<String>,
    /// h :87 `char port_b[8]`
    pub port_b: std::cell::RefCell<String>,
    /// h :87 `char protocol[8]`
    pub protocol: std::cell::RefCell<String>,
    /// h :88 `char appid_name[40] = "APPID_NONE"`
    pub appid_name: std::cell::RefCell<String>,
    /// h :89 `char flow_latency[20] = {}`
    pub flow_latency: std::cell::RefCell<String>,
    /// h :89 `char rule_latency[20] = {}`
    pub rule_latency: std::cell::RefCell<String>,
}

impl StringFields {
    fn new() -> Self {
        StringFields {
            ip_a: std::cell::RefCell::new(String::new()),
            ip_b: std::cell::RefCell::new(String::new()),
            port_a: std::cell::RefCell::new(String::new()),
            port_b: std::cell::RefCell::new(String::new()),
            protocol: std::cell::RefCell::new(String::new()),
            appid_name: std::cell::RefCell::new(APPID_NONE.to_string()),
            flow_latency: std::cell::RefCell::new(String::new()),
            rule_latency: std::cell::RefCell::new(String::new()),
        }
    }
}

/// A snapshot of the eight `char[]` seats (deviation (c) read-back face —
/// the twin reads here instead of through the registered `&'static str`
/// seeds, the U82 row-505 law).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormattedStrings {
    /// h :86 `ip_a`
    pub ip_a: String,
    /// h :86 `ip_b`
    pub ip_b: String,
    /// h :87 `port_a`
    pub port_a: String,
    /// h :87 `port_b`
    pub port_b: String,
    /// h :87 `protocol`
    pub protocol: String,
    /// h :88 `appid_name`
    pub appid_name: String,
    /// h :89 `flow_latency`
    pub flow_latency: String,
    /// h :89 `rule_latency`
    pub rule_latency: String,
}

/// Derive the formatter's `&'static PegCount` registration view from a
/// leaked `Cell<PegCount>` (deviation (b); the U81 `cell_static_ref`
/// precedent, cpu_tracker.rs :92-:95, and the U82 one,
/// flow_tracker.rs :126).
///
/// SAFETY: the Cell is leaked for the whole program (`Box::leak` in the
/// ctor), so the derived `&'static PegCount` outlives any borrow and
/// points at the same location `process()` writes via `Cell::set`.
/// `Cell` is `#[repr(transparent)]` over its value, so
/// `*const Cell<PegCount>` cast to `*const PegCount` addresses the value
/// itself.
fn cell_static_ref(c: &'static std::cell::Cell<PegCount>) -> &'static PegCount {
    let p = c as *const std::cell::Cell<PegCount> as *const PegCount;
    unsafe { &*p }
}

/// Derive the formatter's `&'static str` registration view from a leaked
/// owned `String` (deviation (c); the `register_field_str` seat,
/// perf_formatter.rs :165).
///
/// SAFETY: the `Box<str>` is leaked for the whole program, so the derived
/// `&'static str` outlives any borrow. The view is a SNAPSHOT of the
/// construction-time content — the live face is the `StringFields` owner
/// (deviation (c)/(b) law: never read a registered view after a write).
fn str_static_ref(s: &'static std::string::String) -> &'static str {
    &s[..] // Deref coercion `&'static String -> &'static str` (same lifetime).
}

/// `strncpy(dst, src, sizeof(dst) - 1)` + `dst[sizeof(dst) - 1] = '\0'`
/// (cc :74-:75, :215-:216, :263-:266), on the `String` seats
/// (deviation (c)). Truncates at the field's byte width, in bytes.
fn strncpy_n(dst: &mut String, src: &str, width: usize) {
    let keep = width.saturating_sub(1);
    let truncated = if src.len() > keep { &src[..keep] } else { src };
    dst.clear();
    dst.push_str(truncated);
}

/// `snprintf(buf, sizeof(buf), "%d", v)` (cc :268-:270), on the `String`
/// seats (deviation (c)). The bound only matters for pathological widths;
/// the ground's values always fit.
fn snprintf_i32(dst: &mut String, v: i64, _width: usize) {
    dst.clear();
    dst.push_str(&v.to_string());
}

/// `snprintf(buf, sizeof(buf), "%" PRIu64, v)` (cc :271), on the `String`
/// seats (deviation (c)).
fn snprintf_u64(dst: &mut String, v: u64, _width: usize) {
    dst.clear();
    dst.push_str(&v.to_string());
}

/// cc :45-:49 `struct FlowStateKey { SfIp ipA; SfIp ipB; }` — the
/// ordered IP pair used as the XHash key.
///
/// Serialised explicitly to `FLOW_STATE_KEY_SIZE` (36) bytes
/// (deviation (e)); the ground passes the packed struct's raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowStateKey {
    /// cc :47 `SfIp ipA;` — the numerically lesser address (cc :58-:60).
    pub ip_a: SfIp,
    /// cc :48 `SfIp ipB;` — the numerically greater address (cc :58-:60).
    pub ip_b: SfIp,
}

impl FlowStateKey {
    /// Build the key from the ordered pair.
    pub fn new(a: &SfIp, b: &SfIp) -> Self {
        FlowStateKey { ip_a: *a, ip_b: *b }
    }

    /// The 36-byte serialisation (deviation (e)): `ip8[16] ++ family
    /// (i16 LE)` per address, matching the ground's packed
    /// `SfIp` (sf_ip.h :120-:127) byte-for-byte in shape.
    pub fn to_key_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FLOW_STATE_KEY_SIZE as usize);
        out.extend_from_slice(&self.ip_a.ip8);
        out.extend_from_slice(&self.ip_a.family.to_le_bytes());
        out.extend_from_slice(&self.ip_b.ip8);
        out.extend_from_slice(&self.ip_b.family.to_le_bytes());
        out
    }

    /// The inverse of `to_key_bytes` (the `process()` walk leg, cc :255).
    pub fn from_key_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != FLOW_STATE_KEY_SIZE as usize {
            return None;
        }
        let mut a = SfIp::new();
        let mut b = SfIp::new();
        a.ip8.copy_from_slice(&bytes[0..16]);
        a.family = i16::from_le_bytes([bytes[16], bytes[17]]);
        b.ip8.copy_from_slice(&bytes[18..34]);
        b.family = i16::from_le_bytes([bytes[34], bytes[35]]);
        Some(FlowStateKey { ip_a: a, ip_b: b })
    }
}

/// `class FlowIPTracker : public PerfTracker` (h :67).
///
/// Composition, not inheritance (house no-inheritance law —
/// `csv_formatter.rs:38 pub base: PerfFormatter`): the C base
/// `PerfTracker(perf, TRACKER_NAME, PERF_FLOWIP)` re-expresses as
/// `PerfTracker::new(TRACKER_NAME)` (deviation (a)).
pub struct FlowIpTracker {
    /// The C base `PerfTracker` (h :67).
    pub base: PerfTracker,

    /// h :84 `FlowStateValue stats` — the arena's last-written value
    /// seat (deviation (d)); the fifteen formatter-facing counters ride
    /// the leaked Cells below (deviation (b)) and the eight `char[]`
    /// fields ride `strings` (deviation (c)).
    stats_value: FlowStateValue,

    /// h :85 `snort::XHash* ip_map` — the flow-state map.
    pub ip_map: crate::hash::XHash,

    /// h :86-:89 the eight `char[]` seats (deviation (c) live owners).
    strings: StringFields,

    /// The leaked `[TrafficStatsCells; 3]` — the twelve counter owners
    /// (deviation (b)).
    traffic_cells: &'static [TrafficStatsCells; FlowType::Max as usize],

    /// h :62-:64 the four scalar counter owners (deviation (b)).
    total_packets: &'static std::cell::Cell<PegCount>,
    total_bytes: &'static std::cell::Cell<PegCount>,
    total_flow_latency: &'static std::cell::Cell<PegCount>,
    total_rule_latency: &'static std::cell::Cell<PegCount>,

    /// h :63 the three `state_changes` counter owners (deviation (b)).
    state_cells: &'static [std::cell::Cell<PegCount>; FlowState::Max as usize],

    /// h :90 `int perf_flags` (deviation (a): explicit ctor param).
    perf_flags: u32,

    /// h :89 `PerfConfig* perf_conf` — cite-only (deviation (a)); the
    /// two fields the ground reads ride `perf_flags` + `memcap`.
    _perf_conf: (),

    /// h :90 `size_t memcap` — the current XHash memory cap.
    pub memcap: u64,

    /// The value arena (deviation (d)) — the ground stores each value
    /// inline in its XHash node.
    values: Vec<FlowStateValue>,
}

impl FlowIpTracker {
    /// cc :121-:168 ctor — `PerfTracker(perf, TRACKER_NAME, PERF_FLOWIP)`,
    /// `perf_flags(perf->perf_flags)`, `perf_conf(perf)`, then the single
    /// `register_section("flow_ip")` + **23** `register_field`s +
    /// `finalize_fields()`; `stats.total_packets = stats.total_bytes = 0`
    /// (cc :164); `memcap = perf->flowip_memcap` (cc :166) and
    /// `ip_map = new XHash(DEFAULT_XHASH_NROWS, sizeof(FlowStateKey),
    /// sizeof(FlowStateValue), memcap)` (cc :167).
    ///
    /// The formatter is passed in (the Rust `PerfTracker` holds no
    /// formatter field — deviation (i)); `register_section` /
    /// `register_field_peg` / `register_field_str` / `finalize_fields`
    /// ride the public inherent faces (the `tests/json_formatter_parity_test.rs:195-204`
    /// precedent).
    ///
    /// `perf_flags` / `flowip_memcap` are the explicit seats for the
    /// ground's `perf->perf_flags` (cc :122) and `perf->flowip_memcap`
    /// (cc :166) reads (deviation (a)).
    pub fn new(formatter: &mut PerfFormatter, perf_flags: u32, flowip_memcap: u64) -> Self {
        // cc :121 PerfTracker(perf, TRACKER_NAME, PERF_FLOWIP) — deviation (a)
        let base = PerfTracker::new(TRACKER_NAME);

        // cc :167 the XHash. `num_lru_caches = 1` is the ground's ctor
        // default (xhash.h :52-:53); the port's `XHash::new` asserts it
        // is non-zero (xhash.rs :91). `datasize` rides the port's value
        // seat width (deviation (d)) — the ground's is
        // `sizeof(FlowStateValue)`.
        let ip_map = crate::hash::XHash::new(
            DEFAULT_XHASH_NROWS,
            FLOW_STATE_KEY_SIZE,
            std::mem::size_of::<FlowStateValue>() as u32,
            flowip_memcap,
            1,
        );

        // The leaked counter owners (deviation (b)) — allocated BEFORE
        // the registrations so the registered views address stable
        // locations.
        let traffic_cells: &'static [TrafficStatsCells; FlowType::Max as usize] =
            Box::leak(Box::new([
                TrafficStatsCells::new(), // h :47-:50 SFS_TYPE_TCP
                TrafficStatsCells::new(), // h :47-:50 SFS_TYPE_UDP
                TrafficStatsCells::new(), // h :47-:50 SFS_TYPE_OTHER
            ]));
        let total_packets: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount))); // h :62
        let total_bytes: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount))); // h :63
        let total_flow_latency: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount))); // h :64
        let total_rule_latency: &'static std::cell::Cell<PegCount> =
            Box::leak(Box::new(std::cell::Cell::new(0 as PegCount))); // h :65
        let state_cells: &'static [std::cell::Cell<PegCount>; FlowState::Max as usize] =
            Box::leak(Box::new([
                std::cell::Cell::new(0 as PegCount), // h :30 TCP_ESTABLISHED
                std::cell::Cell::new(0 as PegCount), // h :31 TCP_CLOSED
                std::cell::Cell::new(0 as PegCount), // h :32 UDP_CREATED
            ]));

        // The leaked `&'static str` registration seeds (deviation (c)) —
        // construction-time snapshots; the live faces are `strings`.
        let s_ip_a: &'static std::string::String = Box::leak(Box::new(String::new()));
        let s_ip_b: &'static std::string::String = Box::leak(Box::new(String::new()));
        let s_appid: &'static std::string::String =
            Box::leak(Box::new(APPID_NONE.to_string())); // h :88 the default
        let s_port_a: &'static std::string::String = Box::leak(Box::new(String::new()));
        let s_port_b: &'static std::string::String = Box::leak(Box::new(String::new()));
        let s_protocol: &'static std::string::String = Box::leak(Box::new(String::new()));
        let s_flow_latency: &'static std::string::String = Box::leak(Box::new(String::new()));
        let s_rule_latency: &'static std::string::String = Box::leak(Box::new(String::new()));

        let t = FlowIpTracker {
            base,
            stats_value: FlowStateValue::default(),
            ip_map,
            strings: StringFields::new(),
            traffic_cells,
            total_packets,
            total_bytes,
            total_flow_latency,
            total_rule_latency,
            state_cells,
            perf_flags,
            _perf_conf: (),
            memcap: flowip_memcap,
            values: Vec::new(),
        };

        // cc :123-:163 the registration face — ONE section, 23 fields,
        // in the ground's exact order.
        formatter.register_section("flow_ip"); // cc :123

        // cc :124-:125 the two IP seats (deviation (c): char[] -> &str).
        formatter.register_field_str("ip_a", str_static_ref(s_ip_a));
        formatter.register_field_str("ip_b", str_static_ref(s_ip_b));

        // cc :126-:150 the twelve traffic_stats counters, in the ground's
        // order: tcp a_b/b_a, udp a_b/b_a, other a_b/b_a.
        let tcp = &traffic_cells[FlowType::Tcp.index().unwrap()];
        let udp = &traffic_cells[FlowType::Udp.index().unwrap()];
        let oth = &traffic_cells[FlowType::Other.index().unwrap()];
        formatter.register_field_peg("tcp_packets_a_b", cell_static_ref(&tcp.packets_a_to_b));
        formatter.register_field_peg("tcp_bytes_a_b", cell_static_ref(&tcp.bytes_a_to_b));
        formatter.register_field_peg("tcp_packets_b_a", cell_static_ref(&tcp.packets_b_to_a));
        formatter.register_field_peg("tcp_bytes_b_a", cell_static_ref(&tcp.bytes_b_to_a));
        formatter.register_field_peg("udp_packets_a_b", cell_static_ref(&udp.packets_a_to_b));
        formatter.register_field_peg("udp_bytes_a_b", cell_static_ref(&udp.bytes_a_to_b));
        formatter.register_field_peg("udp_packets_b_a", cell_static_ref(&udp.packets_b_to_a));
        formatter.register_field_peg("udp_bytes_b_a", cell_static_ref(&udp.bytes_b_to_a));
        formatter.register_field_peg("other_packets_a_b", cell_static_ref(&oth.packets_a_to_b));
        formatter.register_field_peg("other_bytes_a_b", cell_static_ref(&oth.bytes_a_to_b));
        formatter.register_field_peg("other_packets_b_a", cell_static_ref(&oth.packets_b_to_a));
        formatter.register_field_peg("other_bytes_b_a", cell_static_ref(&oth.bytes_b_to_a));

        // cc :151-:157 the three state_changes counters.
        let est = &state_cells[FlowState::TcpEstablished.index().unwrap()];
        let cls = &state_cells[FlowState::TcpClosed.index().unwrap()];
        let cre = &state_cells[FlowState::UdpCreated.index().unwrap()];
        formatter.register_field_peg("tcp_established", cell_static_ref(est));
        formatter.register_field_peg("tcp_closed", cell_static_ref(cls));
        formatter.register_field_peg("udp_created", cell_static_ref(cre));

        // cc :158-:163 the six remaining char[] seats (deviation (c)).
        formatter.register_field_str("app_id", str_static_ref(s_appid));
        formatter.register_field_str("port_a", str_static_ref(s_port_a));
        formatter.register_field_str("port_b", str_static_ref(s_port_b));
        formatter.register_field_str("protocol", str_static_ref(s_protocol));
        formatter.register_field_str("flow_latency", str_static_ref(s_flow_latency));
        formatter.register_field_str("rule_latency", str_static_ref(s_rule_latency));

        formatter.finalize_fields(); // cc :163

        t
    }

    /// h :85 / cc :81 — the ground's `get_ip_map()` accessor.
    pub fn ip_map(&self) -> &crate::hash::XHash {
        &self.ip_map
    }

    /// h :90 `int perf_flags` — the read-back face (the field is
    /// private in the ground).
    pub fn perf_flags(&self) -> u32 {
        self.perf_flags
    }

    /// cc :102-:119 `initialize(size_t new_memcap)` — first call builds
    /// the map (already done in the ctor, cc :167, so the ground's
    /// `!ip_map` leg is unreachable after construction and this port
    /// re-arms the cap instead); later calls return
    /// `need_pruning = (new_memcap < memcap)` and re-cap the map.
    pub fn initialize(&mut self, new_memcap: u64) -> bool {
        let need_pruning; // cc :104 `bool need_pruning = false;`

        // cc :105-:108 — the `!ip_map` leg. The port's map is owned by
        // value and always present, so the ground's "build it now" leg
        // collapses to re-capping the existing map (the ctor already
        // built it at cc :167 with `perf->flowip_memcap`).
        need_pruning = new_memcap < self.memcap; // cc :111
        self.memcap = new_memcap; // cc :112
        self.ip_map.set_memcap(new_memcap); // cc :113

        need_pruning
    }

    /// h :74 / cc :180-:181 `reset()` — `ip_map->clear_hash()`. The
    /// port ALSO empties the value arena (deviation (d)): the ground's
    /// values live inside the released nodes, so clearing the hash frees
    /// them; the port's arena indices must be invalidated with them.
    pub fn reset(&mut self) {
        self.ip_map.clear_hash(); // cc :181
        self.values.clear(); // deviation (d)
    }

    /// cc :51-:100 `find_stats(...)`.
    ///
    /// Returns `Some((arena_index, swapped))` — the ground returns a
    /// `FlowStateValue*` plus the `int* swapped` out-param (deviation
    /// (d)/(k)), or `None` when `insert` fails (cc :92-:93).
    pub fn find_stats(
        &mut self,
        src_addr: &SfIp,
        dst_addr: &SfIp,
        app_name: &str,
        src_port: u16,
        dst_port: u16,
        ip_protocol: u8,
        total_flow_latency: u64,
        total_rule_latency: u64,
    ) -> Option<(usize, bool)> {
        // cc :57-:68 — order the pair and set the swapped flag.
        let key;
        let swapped: bool;
        if src_addr.less_than(dst_addr) {
            key = FlowStateKey::new(src_addr, dst_addr); // cc :59-:60
            swapped = false; // cc :61 `*swapped = 0`
        } else {
            key = FlowStateKey::new(dst_addr, src_addr); // cc :65-:66
            swapped = true; // cc :67 `*swapped = 1`
        }
        let key_bytes = key.to_key_bytes(); // deviation (e)

        // cc :70 `value = (FlowStateValue*)ip_map->get_user_data(&key);`
        // The ground's keyed `get_user_data(key, type = 0, touch = true)`
        // (xhash.h :61) is the port's `find_node` (xhash.rs :219 —
        // rindex 0, typ 0, touch true).
        let found = self.ip_map.find_node(&key_bytes);

        if let Some(hnode) = found {
            // cc :71-:89 the hit leg.
            let idx = self.ip_map.nodes[hnode].data; // cc :70 (deviation (d))
            if idx >= self.values.len() {
                return None;
            }
            strncpy_n(&mut self.values[idx].appid_name, app_name, APPID_BUF_SIZE); // cc :74-:75
            if swapped {
                self.values[idx].port_a = dst_port; // cc :78
                self.values[idx].port_b = src_port; // cc :79
            } else {
                self.values[idx].port_a = src_port; // cc :83
                self.values[idx].port_b = dst_port; // cc :84
            }
            self.values[idx].protocol = ip_protocol; // cc :86
            self.values[idx].total_flow_latency = total_flow_latency as PegCount; // cc :87
            self.values[idx].total_rule_latency = total_rule_latency as PegCount; // cc :88
            Some((idx, swapped))
        } else {
            // cc :92-:96 the miss leg.
            // Deviation (d): the ground relies on the inline blob being
            // fresh (xhash.cc :196-:198 memcpy only when `data` is
            // non-null); the port seeds `FlowStateValue::default()`
            // explicitly, which is the ground's
            // `static constexpr FlowStateValue fsv_empty_value` (cc :95).
            self.values.push(FlowStateValue::default());
            let idx = self.values.len() - 1;
            let r = self.ip_map.insert(&key_bytes, idx);
            if r != crate::hash::HASH_OK {
                self.values.pop();
                return None; // cc :92-:93
            }
            Some((idx, swapped))
        }
    }

    /// cc :183-:249 `update(Packet*)`.
    ///
    /// `flow_ip_all` is the explicit seat for the ground's
    /// `t_constraints->flow_ip_all` read (cc :198, deviation (g)).
    ///
    /// The appid-name leg is CITE-ONLY (deviation (f)): the port keeps the
    /// ground's zero-initialised `curr_appid_name` (cc :191) and never
    /// fills it, matching the ground when the appid session API is
    /// absent (cc :207).
    pub fn update(&mut self, p: &Packet, flow_ip_all: bool) {
        // cc :185 `if (p->has_ip() && !p->is_rebuilt())`
        if !(p.has_ip() && !p.is_rebuilt()) {
            return;
        }

        let mut type_ = FlowType::Other; // cc :186 `FlowType type = SFS_TYPE_OTHER`
        let swapped; // cc :187 `int swapped`

        // cc :189-:190 — deviation (l): `None` legs substitute an unset
        // `SfIp` rather than dereferencing null.
        let unset = SfIp::new();
        let src_addr = p.ptrs.ip_api.get_src().unwrap_or(&unset);
        let dst_addr = p.ptrs.ip_api.get_dst().unwrap_or(&unset);

        // cc :191-:196 the zero-initialised locals.
        let curr_appid_name = String::new(); // cc :191 `char curr_appid_name[40] = {}`
        let mut src_port: u16 = 0; // cc :192
        let mut dst_port: u16 = 0; // cc :193
        let mut ip_protocol: u8 = 0; // cc :194
        let mut curr_flow_latency: u64 = 0; // cc :195
        let mut curr_rule_latency: u64 = 0; // cc :196

        // cc :198-:219 the `flow_ip_all` + `p->flow` block.
        if flow_ip_all {
            // cc :200 `if (p->flow)`
            if !p.flow.is_null() {
                let flow = unsafe { &*p.flow };

                src_port = p.ptrs.sp; // cc :203
                dst_port = p.ptrs.dp; // cc :204

                // cc :206-:218 CITE-ONLY (deviation (f)) — the appid
                // session API has no landed seat; the ground's
                // `if (appid_session_api)` false leg leaves
                // `curr_appid_name` zero-initialised (cc :191).

                ip_protocol = flow.ip_proto; // cc :220
                curr_flow_latency = flow.flowstats.total_flow_latency; // cc :221
                curr_rule_latency = flow.flowstats.total_rule_latency; // cc :222
            }
        }

        let len = p.len as i64; // cc :221 `int len = p->pktlen` (deviation (k))

        // cc :223-:225 the type pick.
        if !p.ptrs.tcph.is_null() {
            type_ = FlowType::Tcp; // cc :224
        } else if !p.ptrs.udph.is_null() {
            type_ = FlowType::Udp; // cc :225
        }

        // cc :227-:228
        let found = self.find_stats(
            src_addr,
            dst_addr,
            &curr_appid_name,
            src_port,
            dst_port,
            ip_protocol,
            curr_flow_latency,
            curr_rule_latency,
        );

        // cc :229-:230 `if (!value) return;`
        let (idx, sw) = match found {
            Some(v) => v,
            None => return,
        };
        swapped = sw;

        let t_idx = match type_.index() {
            Some(i) => i,
            None => return,
        };

        // cc :232-:247 the accumulate legs.
        {
            let v = &mut self.values[idx];
            let ts = &mut v.traffic_stats[t_idx];
            if !swapped {
                ts.packets_a_to_b = ts.packets_a_to_b.wrapping_add(1); // cc :237
                ts.bytes_a_to_b = ts.bytes_a_to_b.wrapping_add(len as PegCount); // cc :238
            } else {
                ts.packets_b_to_a = ts.packets_b_to_a.wrapping_add(1); // cc :243
                ts.bytes_b_to_a = ts.bytes_b_to_a.wrapping_add(len as PegCount); // cc :244
            }
            v.total_packets = v.total_packets.wrapping_add(1); // cc :246
            v.total_bytes = v.total_bytes.wrapping_add(len as PegCount); // cc :247
        }
    }

    /// cc :252-:280 `process(bool)`.
    ///
    /// Walks the map, formats each node into the eight `char[]` seats,
    /// copies the value into the `stats` seat (cc :273) and calls
    /// `write()` (cc :275) — the write leg rides the landed seam
    /// (deviation (i)). After the walk, `if (!(perf_flags & PERF_SUMMARY))
    /// reset();` (cc :279-:280).
    pub fn process(
        &mut self,
        _e: &mut crate::log::messages::LogEngine,
        fmt: &mut dyn crate::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo,
        out: &mut Option<std::fs::File>,
    ) {
        let now: i64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        // cc :254 `for (auto node = ip_map->find_first_node(); node;
        // node = ip_map->find_next_node())`. The port's walk convention
        // consumes the node handle BEFORE advancing the cursor
        // (the `file_cache.rs:2557-:2581` precedent) so the handle read
        // at cc :255-:256 is the one being formatted.
        let mut handle = self.ip_map.find_first_node();
        while let Some(h) = handle {
            // cc :255-:256 — the ground reads `node->key` / `node->data`
            let key = self.ip_map.nodes[h].key.clone(); // deviation (e)/(l)
            let idx = self.ip_map.nodes[h].data; // cc :256
            // The port clones the
            // value out of the arena first so the `&mut self` formatting
            // / `write_stats` legs below do not hold a `self.values`
            // borrow across them. The ground's `memcpy(&stats, cur_stats,
            // sizeof(stats))` (cc :273) already copies, so a clone here is
            // behaviourally identical (deviation (d)).
            let cur: FlowStateValue = match self.values.get(idx) {
                Some(v) => v.clone(),
                None => {
                    handle = self.ip_map.find_next_node();
                    continue;
                }
            };

            // cc :258-:259 `key->ipA.ntop(ip_a, sizeof(ip_a));`
            strncpy_n(
                &mut self.strings.ip_a.borrow_mut(),
                &cur_ip_ntop(&self.key_ip_a(&key)),
                IP_BUF_SIZE,
            );
            strncpy_n(
                &mut self.strings.ip_b.borrow_mut(),
                &cur_ip_ntop(&self.key_ip_b(&key)),
                IP_BUF_SIZE,
            );

            // cc :261-:266 the appid_name leg.
            if !cur.appid_name.is_empty() {
                strncpy_n(
                    &mut self.strings.appid_name.borrow_mut(),
                    &cur.appid_name,
                    APPID_BUF_SIZE,
                );
            } else {
                strncpy_n(
                    &mut self.strings.appid_name.borrow_mut(),
                    APPID_NONE,
                    APPID_BUF_SIZE,
                );
            }

            // cc :268-:271 the four snprintf legs.
            snprintf_i32(
                &mut self.strings.port_a.borrow_mut(),
                cur.port_a as i64,
                SMALL_BUF_SIZE,
            );
            snprintf_i32(
                &mut self.strings.port_b.borrow_mut(),
                cur.port_b as i64,
                SMALL_BUF_SIZE,
            );
            snprintf_i32(
                &mut self.strings.protocol.borrow_mut(),
                cur.protocol as i64,
                SMALL_BUF_SIZE,
            );
            snprintf_u64(
                &mut self.strings.flow_latency.borrow_mut(),
                cur.total_flow_latency,
                LATENCY_BUF_SIZE,
            );
            snprintf_u64(
                &mut self.strings.rule_latency.borrow_mut(),
                cur.total_rule_latency,
                LATENCY_BUF_SIZE,
            );

            // cc :273 `memcpy(&stats, cur_stats, sizeof(stats));`
            self.write_stats(&cur);

            // cc :275 `write();`
            fmt.write(out.as_mut(), now);

            handle = self.ip_map.find_next_node();
        }

        // cc :279-:280
        if (self.perf_flags & crate::network_inspectors::perf_monitor::perf_module::PERF_SUMMARY)
            == 0
        {
            self.reset();
        }
    }

    /// cc :282-:296 `update_state(...)`.
    ///
    /// Returns `0` on success, `1` when `find_stats` fails (cc :290-:291),
    /// matching the ground's `int` return.
    #[allow(clippy::too_many_arguments)]
    pub fn update_state(
        &mut self,
        src_addr: &SfIp,
        dst_addr: &SfIp,
        state: FlowState,
        app_name: &str,
        src_port: u16,
        dst_port: u16,
        ip_protocol: u8,
        total_flow_latency: u64,
        total_rule_latency: u64,
    ) -> i32 {
        let found = self.find_stats(
            src_addr,
            dst_addr,
            app_name,
            src_port,
            dst_port,
            ip_protocol,
            total_flow_latency,
            total_rule_latency,
        );

        // cc :290-:291 `if (!value) return 1;`
        let (idx, _swapped) = match found {
            Some(v) => v,
            None => return 1,
        };

        // cc :293 `value->state_changes[state]++;`
        if let Some(s_idx) = state.index() {
            if s_idx < self.values[idx].state_changes.len() {
                self.values[idx].state_changes[s_idx] =
                    self.values[idx].state_changes[s_idx].wrapping_add(1);
            }
        }

        0 // cc :295
    }

    // -----------------------------------------------------------------
    // The `stats` seat write face (deviation (b)/(c))
    // -----------------------------------------------------------------

    /// cc :273 `memcpy(&stats, cur_stats, sizeof(stats));` — pushes one
    /// node's value into the fifteen `Cell` owners (deviation (b)) and
    /// the `stats_value` seat (deviation (d)). The eight `char[]` seats
    /// are formatted by the caller (`process`, cc :258-:271) before this
    /// runs, exactly as the ground orders them.
    fn write_stats(&mut self, cur: &FlowStateValue) {
        self.stats_value = cur.clone();

        for (t, cells) in cur.traffic_stats.iter().enumerate() {
            let c = &self.traffic_cells[t];
            c.packets_a_to_b.set(cells.packets_a_to_b);
            c.bytes_a_to_b.set(cells.bytes_a_to_b);
            c.packets_b_to_a.set(cells.packets_b_to_a);
            c.bytes_b_to_a.set(cells.bytes_b_to_a);
        }
        self.total_packets.set(cur.total_packets);
        self.total_bytes.set(cur.total_bytes);
        self.total_flow_latency.set(cur.total_flow_latency);
        self.total_rule_latency.set(cur.total_rule_latency);
        for (s, v) in cur.state_changes.iter().enumerate() {
            self.state_cells[s].set(*v);
        }
    }

    /// Decode the ordered pair stored at a node's key bytes (cc :255).
    fn key_ip_a(&self, key: &[u8]) -> SfIp {
        FlowStateKey::from_key_bytes(key).map(|k| k.ip_a).unwrap_or_else(SfIp::new)
    }

    fn key_ip_b(&self, key: &[u8]) -> SfIp {
        FlowStateKey::from_key_bytes(key).map(|k| k.ip_b).unwrap_or_else(SfIp::new)
    }

    // -----------------------------------------------------------------
    // Sound read-back accessors (deviation (b)/(c) law)
    // -----------------------------------------------------------------

    /// The twelve traffic counters of one `FlowType` slot, read back
    /// through the `Cell` owners (deviation (b)).
    pub fn traffic(&self, t: FlowType) -> Option<[PegCount; 4]> {
        let i = t.index()?;
        let c = &self.traffic_cells[i];
        Some([
            c.packets_a_to_b.get(),
            c.bytes_a_to_b.get(),
            c.packets_b_to_a.get(),
            c.bytes_b_to_a.get(),
        ])
    }

    /// `packets_a_to_b` of one slot (cc :127).
    pub fn traffic_packets_a_to_b(&self, t: FlowType) -> Option<PegCount> {
        self.traffic(t).map(|a| a[0])
    }

    /// `bytes_a_to_b` of one slot (cc :129).
    pub fn traffic_bytes_a_to_b(&self, t: FlowType) -> Option<PegCount> {
        self.traffic(t).map(|a| a[1])
    }

    /// `packets_b_to_a` of one slot (cc :131).
    pub fn traffic_packets_b_to_a(&self, t: FlowType) -> Option<PegCount> {
        self.traffic(t).map(|a| a[2])
    }

    /// `bytes_b_to_a` of one slot (cc :133).
    pub fn traffic_bytes_b_to_a(&self, t: FlowType) -> Option<PegCount> {
        self.traffic(t).map(|a| a[3])
    }

    /// One `state_changes` counter (cc :151-:157).
    pub fn state_change(&self, s: FlowState) -> Option<PegCount> {
        let i = s.index()?;
        Some(self.state_cells[i].get())
    }

    /// h :62 `total_packets` (cc :62).
    pub fn total_packets(&self) -> PegCount {
        self.total_packets.get()
    }

    /// h :63 `total_bytes` (cc :63).
    pub fn total_bytes(&self) -> PegCount {
        self.total_bytes.get()
    }

    /// h :64 `total_flow_latency` (cc :64).
    pub fn total_flow_latency(&self) -> PegCount {
        self.total_flow_latency.get()
    }

    /// h :65 `total_rule_latency` (cc :65).
    pub fn total_rule_latency(&self) -> PegCount {
        self.total_rule_latency.get()
    }

    /// The eight `char[]` seats' CURRENT content (deviation (c)
    /// read-back face — the twin reads here, never through a registered
    /// `&'static str` after a write).
    pub fn formatted(&self) -> FormattedStrings {
        FormattedStrings {
            ip_a: self.strings.ip_a.borrow().clone(),
            ip_b: self.strings.ip_b.borrow().clone(),
            port_a: self.strings.port_a.borrow().clone(),
            port_b: self.strings.port_b.borrow().clone(),
            protocol: self.strings.protocol.borrow().clone(),
            appid_name: self.strings.appid_name.borrow().clone(),
            flow_latency: self.strings.flow_latency.borrow().clone(),
            rule_latency: self.strings.rule_latency.borrow().clone(),
        }
    }

    /// The arena size — the number of live flow-state values
    /// (deviation (d); the ground's equivalent is
    /// `ip_map->get_num_nodes()`, cc :85).
    pub fn value_count(&self) -> usize {
        self.values.len()
    }

    /// h :84 the `stats` seat's last-written value — the `memcpy`
    /// target of `process()` (cc :273), as a read-back face
    /// (deviation (b)/(d) law).
    pub fn stats_value(&self) -> &FlowStateValue {
        &self.stats_value
    }

    /// The value at an arena index (deviation (d) read-back face).
    pub fn value(&self, idx: usize) -> Option<&FlowStateValue> {
        self.values.get(idx)
    }
}

/// `SfIp::ntop` on the `char[41]`/`SfIpString` seat (cc :258-:259,
/// sf_ip.h :102-:103). The ground's `ntop(char*, int)` returns the same
/// buffer; the port's seat is `ntop(bool) -> Option<String>`
/// (sf_ip.rs :764). An unset address yields the empty string, matching
/// the ground's `ntop` on a zeroed `SfIp`.
fn cur_ip_ntop(ip: &SfIp) -> String {
    ip.ntop(false).unwrap_or_default()
}

/// The `PerfFormatterIo` bridge (deviation (i)) — adapts a
/// `&mut PerfFormatter` to the landed seam, mirroring the U82
/// `FlowFormatterIo` precedent (flow_tracker.rs :466-:522) and the
/// ground's `PerfTracker::write()` (perf_tracker.cc :179-:182).
pub struct FlowIpFormatterIo<'a> {
    fmt: &'a mut PerfFormatter,
    /// The `section.field` keys the ground's write leg would collect.
    pub keys: Vec<String>,
}

impl<'a> FlowIpFormatterIo<'a> {
    pub fn new(fmt: &'a mut PerfFormatter) -> Self {
        FlowIpFormatterIo { fmt, keys: Vec::new() }
    }

    /// Record the `section.field` keys (the read-back face for the twin).
    pub fn collect_keys(&mut self) {
        self.keys.clear();
        for (i, sec) in self.fmt.section_names.iter().enumerate() {
            if let Some(fields) = self.fmt.field_names.get(i) {
                for fname in fields {
                    self.keys.push(format!("{}.{}", sec, fname));
                }
            }
        }
    }
}

impl<'a> crate::network_inspectors::perf_monitor::perf_tracker::PerfFormatterIo
    for FlowIpFormatterIo<'a>
{
    fn init_output(&mut self, mut out: Option<&mut std::fs::File>) {
        self.fmt.init_output(out.as_deref_mut());
        self.collect_keys();
    }

    fn write(&mut self, _out: Option<&mut std::fs::File>, _timestamp: i64) {
        // Ground `PerfTracker::write()` (perf_tracker.cc :179-:182
        // `formatter->write(fh, cur_time)`) walks the registered fields.
        // The port has no `public_values` seat, so the bridge collects
        // the keys — the twin's read-back face — and writes no bytes.
        self.collect_keys();
    }

    fn allow_append(&self) -> bool {
        self.fmt.allow_append()
    }
    fn get_extension(&self) -> &str {
        self.fmt.get_extension()
    }
    fn get_tracker_name(&self) -> &str {
        self.fmt.get_tracker_name()
    }
}