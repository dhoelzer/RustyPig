//! flow_cache — ported from flow/flow_cache.h (237 L / 7938 B, md5
//! 65116add620bb976cc83e5e7f5cd478a) + flow/flow_cache.cc (984 L / 30318 B,
//! md5 a11ffe22e1e35c7db05306477b9d9202).
//!
//! Ground: `/opt/data/snort3-src/src/flow/flow_cache.{h,cc}` (READ-ONLY).
//!
//! This is the Option-1 FlowCache landing. It replaces the earlier
//! placeholder struct with a working cache backed by the real `ZHash`.
//!
//! Deviations (house rules — each documented at its use site):
//! - RAII guards: ground `ActiveSuspendContext`, `PacketTracerSuspend`,
//!   `PolicySwitcher`, `FlagContext` are no-op stand-ins here. The Active /
//!   PacketTracer / PolicySwitcher Rust faces re-borrow a world/instance
//!   that does not exist in the FlowCache context; the guards carry no
//!   observable state FlowCache reads, so a no-op is behaviour-preserving
//!   for the prune/timeout paths (documented per method).
//! - `log_flow_release` leg of `release()` is OMITTED: it needs the global
//!   PacketTracer accessor (blocker #5b) and `output_flow` (un-landed).
//! - `flow_log` calls are emitted as plain strings (the Rust `flow_log`
//!   takes `&str`, no format args).
//! - `HighAvailabilityManager::in_standby` leg of `timeout()` is OMITTED here
//!   (the face is now landed in flow/ha.rs as a placeholder that short-circuits
//!   `false` because the ground static HA manager seat is unmodeled); wiring the
//!   leg into `timeout()` is a separate lever — only the `is_suspended()` leg is
//!   kept in this path. The NEW allowlist-on-excess cluster DOES call the landed
//!   `in_standby` (see `is_excess_admission_eligible` / `allowlist_on_excess_check`).
//! - `PolicySwitcher` ctor/dtor in `retire()`/`release()` is a no-op (the
//!   Rust PolicySwitcher operates on `PolicySwitcherFlow`, not `Flow`).
//! - `SESSION_CACHE_FLAG_PURGING` flag context in `purge()` is a no-op
//!   (the Rust FlowCache has no `flags` field the C face toggles).

use crate::flow::flow::{Flow, FlowState, PktType};
use crate::flow::flow_config::FlowCacheConfig;
use crate::flow::flow_key::FlowKey;
use crate::flow::flow_uni_list::FlowUniList;
use crate::flow::ha::HighAvailabilityManager;
use crate::flow::prune_stats::{PruneReason, PruneStats, FlowDeleteState, FlowDeleteStats};
use crate::hash::zhash::ZHash;
use crate::time::packet_time::packet_time;
use crate::stream::stream_log_impl::flow_log;
use crate::stream::stream_impl::stream_disable_reassembly;
use crate::packet_io::sfdaq::DAQ_VERDICT_WHITELIST;

// ---- LRU constants (flow_cache.h:45-51) ----

/// ground: `constexpr uint8_t max_protocols = to_utype(PktType::MAX)` (h:45)
/// PktType::MAX == 8 (framework/decode_data.h:48).
pub const MAX_PROTOCOLS: u8 = 8;

/// ground: `constexpr uint8_t allowlist_lru_index = max_protocols` (h:46)
pub const ALLOWLIST_LRU_INDEX: u8 = MAX_PROTOCOLS;

/// ground: `constexpr uint8_t total_lru_count = max_protocols + 1` (h:47)
pub const TOTAL_LRU_COUNT: u8 = MAX_PROTOCOLS + 1;

/// ground: `constexpr uint64_t all_lru_mask = (1ULL << max_protocols) - 1` (h:48)
pub const ALL_LRU_MASK: u64 = (1u64 << MAX_PROTOCOLS) - 1;

/// ground: `constexpr uint8_t first_proto = to_utype(PktType::NONE) + 1` (h:49)
pub const FIRST_PROTO: u8 = 1;

/// ground: `constexpr uint64_t proto_lru_mask = all_lru_mask & ~((1ULL << first_proto) - 1)` (h:50)
pub const PROTO_LRU_MASK: u64 = ALL_LRU_MASK & !((1u64 << FIRST_PROTO) - 1);

/// ground: `constexpr uint8_t rotated_lru_count = total_lru_count - first_proto` (h:51)
pub const ROTATED_LRU_COUNT: u8 = TOTAL_LRU_COUNT - FIRST_PROTO;

// ---- delete-mode constants (flow_cache.cc:61-63) ----

/// ground: `static const unsigned ALLOWED_FLOWS_ONLY = 1` (cc:61)
const ALLOWED_FLOWS_ONLY: u32 = 1;

/// ground: `static const unsigned OFFLOADED_FLOWS_TOO = 2` (cc:62)
const OFFLOADED_FLOWS_TOO: u32 = 2;

/// ground: `static const unsigned ALL_FLOWS = 3` (cc:63)
const ALL_FLOWS: u32 = 3;

// ---- allowlist-on-excess scan cap (flow_cache.h:49-51) ----

/// ground: `constexpr unsigned allowlist_admission_scan_cap = 8`
/// (h:50, under `#ifdef ALLOWLIST_MOVE_ON_EXCESS`). Max LRU entries examined
/// per candidate ring in `FlowCache::allowlist_on_excess_check` (cc:766-769).
const ALLOWLIST_ADMISSION_SCAN_CAP: u32 = 8;

// ---- prune tuning constants (flow_cache.h:210-213) ----

/// ground: `static constexpr unsigned cleanup_flows = 1` (h:210)
pub const CLEANUP_FLOWS: u32 = 1;

/// ground: `static constexpr unsigned max_blocked_unlink_per_prune = 256` (h:211)
pub const MAX_BLOCKED_UNLINK_PER_PRUNE: u32 = 256;

/// ground: `static constexpr unsigned max_excess_examined_per_prune = 256` (h:213)
pub const MAX_EXCESS_EXAMINED_PER_PRUNE: u32 = 256;

// ---- LRU mask helpers (flow_cache.h:181-201) ----

/// ground: `static inline bool is_lru_checked(...)` (h:181)
#[inline]
fn is_lru_checked(checked: u64, lru_mask: u64) -> bool {
    (checked & lru_mask) != 0
}

/// ground: `static inline bool all_lrus_checked(...)` (h:184)
#[inline]
fn all_lrus_checked(checked: u64) -> bool {
    checked == ALL_LRU_MASK
}

/// ground: `static inline bool all_proto_lrus_checked(...)` (h:187)
#[inline]
fn all_proto_lrus_checked(checked: u64) -> bool {
    (checked & PROTO_LRU_MASK) == PROTO_LRU_MASK
}

/// ground: `static inline void mark_lru_checked(uint64_t&, uint64_t)` (h:190)
#[inline]
fn mark_lru_checked(checked: &mut u64, lru_mask: u64) {
    *checked |= lru_mask;
}

/// ground: `static inline uint64_t get_lru_mask(uint8_t lru_idx)` (h:193)
#[inline]
fn get_lru_mask(lru_idx: u8) -> u64 {
    1u64 << lru_idx
}

/// ground: `static inline void mark_lru_checked(uint64_t&, uint64_t&, uint64_t)` (h:196)
#[inline]
fn mark_lru_checked_and_empty(checked: &mut u64, empty: &mut u64, lru_mask: u64) {
    *checked |= lru_mask;
    *empty |= lru_mask;
}

/// ground: `static inline uint8_t lowest_lru_idx(uint64_t lru_set)` (cc:545-548)
#[inline]
fn lowest_lru_idx(lru_set: u64) -> u8 {
    assert!(lru_set != 0);
    lru_set.trailing_zeros() as u8
}

/// ground: `static inline bool is_timed_out(const Flow& flow, time_t thetime)` (cc:535-541)
#[inline]
fn is_timed_out(flow: &Flow, thetime: i64) -> bool {
    if flow.is_hard_expiration() {
        return (flow.expire_time as i64) <= thetime;
    }
    (flow.last_data_seen + flow.idle_timeout as i64) <= thetime
}

// ---- FlowCache ----

/// `class FlowCache` (flow_cache.h:60-237).
///
/// DEVIATION: ground stores `FlowKey* key` inside each Flow pointing at the
/// hash node's inline key storage. Rust owns the Flow by value in a Box and
/// stores the key inside the Flow; the hash table stores the Flow pointer as
/// the payload. This is the single biggest structural deviation from ground.
pub struct FlowCache {
    config: FlowCacheConfig,
    hash_table: ZHash,
    uni_flows: FlowUniList,
    uni_ip_flows: FlowUniList,
    prune_stats: PruneStats,
    delete_stats: FlowDeleteStats,
    /// ground: `uint64_t empty_lru_mask` (h:209) — bits set for empty LRUs.
    empty_lru_mask: u64,
    /// ground: `PegCount released_max_flow_mem` (h:135)
    released_max_flow_mem: u64,
    /// ground: `PegCount released_total_flow_mem` (h:137)
    released_total_flow_mem: u64,
    /// ground: `PegCount excess_to_allowlist_count = 0` (h:225)
    excess_to_allowlist_count: u64,
}

impl FlowCache {
    /// ground: `FlowCache(const FlowCacheConfig& cfg)` (cc:69-80).
    pub fn new(config: FlowCacheConfig) -> Self {
        // ground: hash_table = new ZHash(config.max_flows, sizeof(FlowKey), total_lru_count, false);
        // Rust: ZHash::new(rows, key_len, lru_count, recycle). key_len = 64
        // (FlowKey::to_bytes fixed size). recycle = false.
        let hash_table = ZHash::new(
            config.max_flows as i32,
            64, // key_len: FlowKey::to_bytes() fixed size
            TOTAL_LRU_COUNT,
            false,
        );

        let empty_lru_mask = ALL_LRU_MASK;
        // ground: empty_lru_mask = (1 << max_protocols) - 1 (cc:77)

        FlowCache {
            config,
            hash_table,
            uni_flows: FlowUniList::new(),
            uni_ip_flows: FlowUniList::new(),
            prune_stats: PruneStats::default(),
            delete_stats: FlowDeleteStats::default(),
            empty_lru_mask,
            released_max_flow_mem: 0,
            released_total_flow_mem: 0,
            excess_to_allowlist_count: 0,
        }
    }

    // ---- accessors ----

    /// ground: `const FlowCacheConfig& get_flow_cache_config() const` (h:117)
    pub fn get_flow_cache_config(&self) -> &FlowCacheConfig {
        &self.config
    }

    /// ground: `void set_flow_cache_config(const FlowCacheConfig& cfg) { config = cfg; }` (h:122-124)
    pub fn set_flow_cache_config(&mut self, cfg: FlowCacheConfig) {
        self.config = cfg;
    }

    /// ground: `unsigned get_flows_allocated() const` (cc:87-91)
    pub fn get_flows_allocated(&mut self) -> u32 {
        self.hash_table.get_num_nodes()
    }

    /// ground: `size_t flows_size() const` (cc:938-941) — a const accessor.
    pub fn flows_size(&self) -> usize {
        self.hash_table.get_num_nodes() as usize
    }

    /// ground: `PegCount get_lru_flow_count(uint8_t lru_idx) const` (cc:943-948)
    pub fn get_lru_flow_count(&self, lru_idx: u8) -> u64 {
        self.hash_table.get_node_count(lru_idx)
    }

    /// ground: `PegCount get_total_prunes() const` (h:92)
    pub fn get_total_prunes(&self) -> u64 {
        self.prune_stats.get_total()
    }

    /// ground: `PegCount get_prunes(PruneReason reason) const` (h:95)
    pub fn get_prunes(&self, reason: PruneReason) -> u64 {
        self.prune_stats.get(reason)
    }

    /// ground: `PegCount get_proto_prune_count(PruneReason, PktType) const` (h:98)
    pub fn get_proto_prune_count(&self, reason: PruneReason, typ: u8) -> u64 {
        self.prune_stats.get_proto_prune_count(reason, typ)
    }

    /// ground: `PegCount get_total_deletes() const` (h:101)
    pub fn get_total_deletes(&self) -> u64 {
        self.delete_stats.get_total()
    }

    /// ground: `PegCount get_deletes(FlowDeleteState state) const` (h:104)
    pub fn get_deletes(&self, state: FlowDeleteState) -> u64 {
        self.delete_stats.get(state)
    }

    /// ground: `PegCount get_excess_to_allowlist_count() const` (h:140-141)
    /// `{ return excess_to_allowlist_count; }`
    pub fn get_excess_to_allowlist_count(&self) -> u64 {
        self.excess_to_allowlist_count
    }

    /// ground: `size_t uni_flows_size() const` (h:136; cc:928-931)
    /// `{ return uni_flows ? uni_flows->get_count() : 0; }` — Rust holds the
    /// list by value, so the null leg collapses to get_count().
    pub fn uni_flows_size(&self) -> usize {
        self.uni_flows.get_count() as usize
    }

    /// ground: `size_t uni_ip_flows_size() const` (h:137; cc:933-936)
    /// `{ return uni_ip_flows ? uni_ip_flows->get_count() : 0; }`
    pub fn uni_ip_flows_size(&self) -> usize {
        self.uni_ip_flows.get_count() as usize
    }

    /// ground: `PegCount get_released_max_flow_mem() const` (h:135)
    pub fn get_released_max_flow_mem(&self) -> u64 {
        self.released_max_flow_mem
    }

    /// ground: `PegCount get_released_total_flow_mem() const` (h:137)
    pub fn get_released_total_flow_mem(&self) -> u64 {
        self.released_total_flow_mem
    }

    // ---- core operations ----

    /// ground: `Flow* find(const FlowKey* key)` (cc:112-131).
    /// Returns a raw pointer to the Flow, or null.
    pub fn find(&mut self, key: &FlowKey) -> *mut Flow {
        let key_bytes = key.to_bytes();
        let pkt_type = key.pkt_type;

        // ground: Flow* flow = (Flow*)hash_table->get_user_data(key, to_utype(key->pkt_type), false);
        let data = self.hash_table.get_user_data(&key_bytes, pkt_type, false);
        if let Some(ptr) = data {
            let flow = unsafe { &mut *(ptr as *mut Flow) };

            // ground: if (flow->flags.in_allowlist) hash_table->touch_last_found(allowlist_lru_index);
            //         else hash_table->touch_last_found(to_utype(key->pkt_type));
            if flow.flags.in_allowlist {
                self.hash_table.touch_last_found(ALLOWLIST_LRU_INDEX);
            } else {
                self.hash_table.touch_last_found(pkt_type);
            }

            // ground: time_t t = packet_time(); if (flow->last_data_seen < t) flow->last_data_seen = t;
            let t = packet_time();
            if flow.last_data_seen < t {
                flow.last_data_seen = t;
            }

            return ptr as *mut Flow;
        }
        std::ptr::null_mut()
    }

    /// ground: `void push(Flow* flow)` (cc:101-105).
    /// DEVIATION: ground stores `flow->key = (FlowKey*)key` pointing at the
    /// hash node's inline key. Rust already owns the key inside the Flow, so
    /// this just inserts the Flow pointer into the hash table.
    pub fn push(&mut self, flow: *mut Flow) {
        let key_bytes = unsafe { (*flow).key.to_bytes() };
        let pkt_type = unsafe { (*flow).pkt_type };

        // ground: void* key = hash_table->push(flow); flow->key = (FlowKey*)key;
        // Rust: push_key inserts the Flow pointer as payload, keyed by key_bytes.
        let _ = self.hash_table.push_key(&key_bytes, flow as usize);
        let _ = pkt_type; // pkt_type is used implicitly by the hash table's LRU
    }

    /// ground: `void remove(Flow* flow)` (cc:227-239).
    /// DEVIATION: ground `delete flow` frees the Flow; Rust leaks the Box
    /// here (the caller owns the Flow). The hash node is released.
    pub fn remove(&mut self, flow: *mut Flow) {
        // ground: unlink_uni(flow);
        self.unlink_uni(flow);

        let key_bytes = unsafe { (*flow).key.to_bytes() };
        let in_allowlist = unsafe { (*flow).flags.in_allowlist };
        let pkt_type = unsafe { (*flow).key.pkt_type };

        // ground: delete flow;  // DEVIATION: Rust does not free here.

        // ground: if (in_allowlist) hash_table->release_node(key, allowlist_lru_index);
        //         else hash_table->release_node(key, to_utype(key->pkt_type));
        if in_allowlist {
            let _ = self.hash_table.release_node_key(&key_bytes, ALLOWLIST_LRU_INDEX);
        } else {
            let _ = self.hash_table.release_node_key(&key_bytes, pkt_type);
        }
    }

    /// ground: `Flow* allocate(const FlowKey* key)` (cc:181-226).
    /// Returns a raw pointer to the newly allocated Flow.
    pub fn allocate(&mut self, key: &FlowKey) -> *mut Flow {
        let timestamp = packet_time();

        // ground cc:187-189:
        // ```text
        // #ifdef ALLOWLIST_MOVE_ON_EXCESS
        //     allowlist_on_excess_check(timestamp);
        // #endif
        // ```
        // The ground macro is a CMake option (create_options.cmake:23, OFF by
        // default, forced ON for unit tests); in Rust the function is always
        // present and self-gates on is_allowlist_on_excess() (cc:760-761).
        self.allowlist_on_excess_check(timestamp);

        // ground: if (hash_table->get_num_nodes() >= config.max_flows) { ... prune ... }
        if self.hash_table.get_num_nodes() >= self.config.max_flows {
            flow_log("Flow: at max_flows limit, attempting to prune for new allocation");

            let pruned_idle = self.prune_idle(timestamp, std::ptr::null());
            if pruned_idle == 0 {
                let pruned_uni = self.prune_unis(key.pkt_type);
                if pruned_uni == 0 {
                    let pruned_excess = self.prune_excess(std::ptr::null());
                    if pruned_excess == 0 {
                        flow_log("Flow: CRITICAL - allocation at max capacity, no flows could be pruned");
                    }
                }
            }
        }

        // ground: Flow* flow = new Flow; push(flow);
        let mut flow = Box::new(Flow::new());
        flow.key = key.clone();
        flow.pkt_type = key.pkt_type;
        let flow_ptr = Box::into_raw(flow);
        // ground: the Flow's owner self-pointer is its own address (C++
        // {this} member-init, flow.h:496-497); Rust's Box::into_raw moved the
        // Flow, so re-attach the owner at the final address.
        // SAFETY: flow_ptr was just returned by Box::into_raw and points to
        // the live, initialized Flow at its final address; nothing else
        // aliases it yet (push() below only records the pointer in the hash
        // table). attach_owner writes the store seats through that pointer.
        unsafe { (*flow_ptr).attach_owner(); }
        self.push(flow_ptr);

        // ground: flow = (Flow*)hash_table->get(key, to_utype(key->pkt_type));
        let key_bytes = key.to_bytes();
        let found = self.hash_table.get(&key_bytes, key.pkt_type);
        let flow_ptr = if let Some(ptr) = found {
            ptr as *mut Flow
        } else {
            flow_ptr
        };

        // ground: assert(flow); link_uni(flow);
        self.link_uni(flow_ptr);

        // ground: flow->last_data_seen = timestamp;
        unsafe { (*flow_ptr).last_data_seen = timestamp; }

        // ground: flow->set_idle_timeout(config.proto[to_utype(flow->key->pkt_type)].nominal_timeout);
        let pkt_type = unsafe { (*flow_ptr).key.pkt_type } as usize;
        let nominal_timeout = self
            .config
            .proto
            .get(pkt_type)
            .map(|c| c.nominal_timeout)
            .unwrap_or(0);
        unsafe { (*flow_ptr).set_idle_timeout(nominal_timeout); }

        // ground: empty_lru_mask &= ~(1ULL << to_utype(key->pkt_type));
        self.empty_lru_mask &= !(1u64 << key.pkt_type);

        flow_ptr
    }

    /// ground: `bool release(Flow* flow, PruneReason reason, bool do_cleanup)` (cc:240-273).
    pub fn release(&mut self, flow: *mut Flow, reason: PruneReason, do_cleanup: bool) -> bool {
        // ground: PolicySwitcher psw(flow);  // DEVIATION: no-op in Rust.

        // ground: const size_t mem_usage = flow->get_mem_usage();
        //         const PegCount peak = flow->get_peak_mem_usage();
        let mem_usage = unsafe { (*flow).get_mem_usage() } as u64;
        let peak = unsafe { (*flow).get_peak_mem_usage() } as u64;

        // ground: if (!flow->was_blocked()) { flow->flush(do_cleanup);
        //            if (flow->ssn_state.session_flags & SSNFLAG_KEEP_FLOW) { ... return false; } }
        if !unsafe { (*flow).was_blocked() } {
            unsafe { (*flow).flush(do_cleanup); }
            // DEVIATION: SSNFLAG_KEEP_FLOW check omitted (flag un-landed in
            // the Rust FlowFlags subset). Ground would return false here.
        }

        // ground: if (PacketTracer::is_active() or is_daq_activated()) log_flow_release(flow, reason);
        // DEVIATION: OMITTED (blocker #5b — no global PacketTracer accessor).

        // ground: if (peak > released_max_flow_mem) released_max_flow_mem = peak;
        //         released_total_flow_mem += mem_usage;
        if peak > self.released_max_flow_mem {
            self.released_max_flow_mem = peak;
        }
        self.released_total_flow_mem += mem_usage;

        // ground: uint8_t in_allowlist = flow->flags.in_allowlist;
        //         flow->reset(do_cleanup);
        //         prune_stats.update(reason, (in_allowlist ? allowlist_lru_index : flow->key->pkt_type));
        //         remove(flow);
        let in_allowlist = unsafe { (*flow).flags.in_allowlist };
        unsafe { (*flow).reset(do_cleanup); }
        let prune_type = if in_allowlist { ALLOWLIST_LRU_INDEX } else { unsafe { (*flow).key.pkt_type } };
        self.prune_stats.update(reason, prune_type);
        self.remove(flow);
        true
    }

    /// ground: `void retire(Flow* flow)` (cc:274-292).
    pub fn retire(&mut self, flow: *mut Flow) {
        // ground: PolicySwitcher psw(flow);  // DEVIATION: no-op.

        // ground: const PegCount peak = flow->get_peak_mem_usage();
        //         const size_t mem_usage = flow->get_mem_usage();
        let peak = unsafe { (*flow).get_peak_mem_usage() } as u64;
        let mem_usage = unsafe { (*flow).get_mem_usage() } as u64;

        // ground: if (peak > released_max_flow_mem) released_max_flow_mem = peak;
        //         released_total_flow_mem += mem_usage;
        if peak > self.released_max_flow_mem {
            self.released_max_flow_mem = peak;
        }
        self.released_total_flow_mem += mem_usage;

        // ground: trace_logf(...);  // DEVIATION: trace un-landed.

        // ground: flow->reset(true);
        //         prune_stats.update(PruneReason::NONE, flow->key->pkt_type);
        //         remove(flow);
        unsafe { (*flow).reset(true); }
        let pkt_type = unsafe { (*flow).key.pkt_type };
        self.prune_stats.update(PruneReason::None, pkt_type);
        self.remove(flow);
    }

    /// ground: `unsigned purge()` (cc:700-717).
    pub fn purge(&mut self) -> u32 {
        // ground: ActiveSuspendContext act_susp(Active::ASP_EXIT);  // DEVIATION: no-op.
        // ground: FlagContext<decltype(flags)>(flags, SESSION_CACHE_FLAG_PURGING);  // DEVIATION: no-op.

        let mut retired = 0u32;

        // ground: for (uint8_t proto_idx = first_proto; proto_idx < total_lru_count; ++proto_idx)
        //            while (auto flow = hash_table->lru_first(proto_idx)) { retire(flow); ++retired; }
        let mut proto_idx = FIRST_PROTO;
        while proto_idx < TOTAL_LRU_COUNT {
            while let Some(ptr) = self.hash_table.lru_first(proto_idx) {
                let flow = ptr as *mut Flow;
                self.retire(flow);
                retired += 1;
            }
            proto_idx += 1;
        }

        // ground: delete_uni();
        self.delete_uni();

        retired
    }

    /// ground: `void delete_uni()` (cc:92-100).
    fn delete_uni(&mut self) {
        self.uni_flows = FlowUniList::new();
        self.uni_ip_flows = FlowUniList::new();
    }

    /// ground: `void link_uni(Flow* flow)` (cc:132-149).
    fn link_uni(&mut self, flow: *mut Flow) {
        let pkt_type = unsafe { (*flow).key.pkt_type };
        // ground: if (flow->key->pkt_type == PktType::IP) uni_ip_flows->link_uni(flow);
        //         else uni_flows->link_uni(flow);
        if pkt_type == PktType::Ip as u8 {
            self.uni_ip_flows.link_uni(flow);
        } else {
            self.uni_flows.link_uni(flow);
        }
    }

    /// ground: `void relink_uni(Flow* flow)` (cc:150-157).
    pub fn relink_uni(&mut self, flow: *mut Flow) {
        // ground: if (flow->next or flow->prev) return; link_uni(flow);
        let next = unsafe { (*flow).next };
        let prev = unsafe { (*flow).prev };
        if !next.is_null() || !prev.is_null() {
            return;
        }
        self.link_uni(flow);
    }

    /// ground: `void unlink_uni(Flow* flow)` (cc:159-179).
    pub fn unlink_uni(&mut self, flow: *mut Flow) {
        let pkt_type = unsafe { (*flow).key.pkt_type };
        // ground: if (flow->key->pkt_type == PktType::IP) { if (uni_ip_flows->unlink_uni(flow)) log; }
        //         else { if (uni_flows->unlink_uni(flow)) log; }
        if pkt_type == PktType::Ip as u8 {
            let _ = self.uni_ip_flows.unlink_uni(flow);
        } else {
            let _ = self.uni_flows.unlink_uni(flow);
        }
    }

    /// ground: `bool move_to_allowlist(Flow* f)` (cc:948-958).
    pub fn move_to_allowlist(&mut self, f: *mut Flow) -> bool {
        let key_bytes = unsafe { (*f).key.to_bytes() };
        let pkt_type = unsafe { (*f).key.pkt_type };

        // ground: if (hash_table->switch_lru_cache(f->key, to_utype(f->key->pkt_type), allowlist_lru_index))
        //            { f->flags.in_allowlist = 1; return true; }
        if self.hash_table.switch_lru_cache(&key_bytes, pkt_type, ALLOWLIST_LRU_INDEX) {
            unsafe { (*f).flags.in_allowlist = true; }
            return true;
        }
        false
    }

    /// ground: `inline bool is_allowlist_on_excess() const`
    /// (flow_cache.h:170-178):
    /// ```text
    /// #ifdef ALLOWLIST_MOVE_ON_EXCESS
    ///     return config.allowlist_cache and config.move_to_allowlist_on_excess
    ///         and config.allowlist_max_excess_flows > 0
    ///         and config.allowlist_max_excess_flows < config.max_flows;
    /// #else
    ///     return false;
    /// #endif
    /// ```
    /// Rust strategy: the ground macro is a CMake option (create_options.cmake:23,
    /// OFF by default for perf; forced ON for unit tests via
    /// configure_options.cmake:27-28). There is no conditional-compilation seam
    /// here, so the gate is data-driven through the two `FlowCacheConfig`
    /// fields — behaviourally identical to the macro-OFF build (both gates false
    /// => false) and to the macro-ON build (config decides).
    pub fn is_allowlist_on_excess(&self) -> bool {
        self.config.allowlist_cache
            && self.config.move_to_allowlist_on_excess
            && self.config.allowlist_max_excess_flows > 0
            && self.config.allowlist_max_excess_flows < self.config.max_flows
    }

    /// ground: `static inline bool is_excess_admission_eligible(snort::Flow* f)`
    /// (flow_cache.cc:721-728):
    /// ```text
    /// return !f->was_blocked() and !f->cannot_trust()
    ///     and f->flow_state != snort::Flow::FlowState::BLOCK
    ///     and f->flow_state != snort::Flow::FlowState::RESET
    ///     and !f->is_suspended()
    ///     and !HighAvailabilityManager::in_standby(f);
    /// ```
    /// Free function (ground is file-static inline), taking the raw pointer the
    /// ground callers pass. SAFETY: caller must supply a live Flow pointer.
    pub fn is_excess_admission_eligible(f: *mut Flow) -> bool {
        // SAFETY: caller guarantees a live Flow.
        let flow = unsafe { &*f };
        !flow.was_blocked()
            && !flow.cannot_trust()
            && flow.flow_state != FlowState::Block
            && flow.flow_state != FlowState::Reset
            && !flow.is_suspended()
            && !HighAvailabilityManager::in_standby(f)
    }

    /// ground: `bool FlowCache::allowlist_on_excess(snort::Flow* f)`
    /// (flow_cache.cc:733-753):
    /// ```text
    /// if ( is_allowlist_on_excess() and is_excess_admission_eligible(f) )
    /// {
    ///     Stream::disable_reassembly(f);
    ///     f->free_flow_data();
    ///     f->trust();
    ///     f->last_verdict = DAQ_VERDICT_WHITELIST;
    ///     if ( move_to_allowlist(f) )
    ///     {
    ///         excess_to_allowlist_count++;
    ///         f->flags.allowed_on_excess = true;
    ///         return true;
    ///     }
    /// }
    /// else if ( config.move_to_allowlist_on_excess and !config.allowlist_cache )
    ///     flow_log("Flow: Warning! move_to_allowlist_on_excess is enabled with no allowlist cache\n");
    /// return false;
    /// ```
    /// Note the ground `else if` fires whenever the first condition is false —
    /// including a gate-ON-but-ineligible flow — so the warning leg is kept
    /// outside the eligibility check, exactly as written.
    pub fn allowlist_on_excess(&mut self, f: *mut Flow) -> bool {
        if self.is_allowlist_on_excess() && Self::is_excess_admission_eligible(f) {
            // ground cc:737: Stream::disable_reassembly(f) — the Rust stream
            // face is a documented no-op DEVIATION (stream_impl.rs:934-940;
            // ground stream.cc:797-801 delegates to flow->session, and the
            // Rust TcpSession face is not yet ported).
            stream_disable_reassembly(f);
            // ground cc:738-739: free_flow_data + trust (flow.cc:276-280, 249-254)
            let flow = unsafe { &mut *f };
            flow.free_flow_data();
            flow.trust();
            // ground cc:740: f->last_verdict = DAQ_VERDICT_WHITELIST (= 3)
            flow.last_verdict = DAQ_VERDICT_WHITELIST;
            // ground cc:741-746
            if self.move_to_allowlist(f) {
                self.excess_to_allowlist_count += 1;
                let flow = unsafe { &mut *f };
                flow.flags.allowed_on_excess = true;
                return true;
            }
        } else if self.config.move_to_allowlist_on_excess && !self.config.allowlist_cache {
            // ground cc:748-749
            flow_log("Flow: Warning! move_to_allowlist_on_excess is enabled with no allowlist cache\n");
        }
        false
    }

    /// ground: `void FlowCache::allowlist_on_excess_check(time_t now)`
    /// (flow_cache.cc:755-806). Called ONLY from `allocate` (cc:188).
    ///
    /// The ground `#ifndef ALLOWLIST_MOVE_ON_EXCESS` stub (`(void)now;`) collapses
    /// into the runtime `is_allowlist_on_excess()` gate: with the macro off the
    /// gate is always false, so the function returns immediately — identical.
    ///
    /// C++ operator-precedence note (do NOT "simplify"): in the `expired`
    /// expression `and` binds tighter than `or`, so the non-hard-expiration
    /// branch parses as
    /// `(idle_timeout > 0 and last+idle <= now) or (pruning_timeout > 0 and last+pt < now)`,
    /// all under `now > 0 and (...)`. Explicit parentheses below.
    pub fn allowlist_on_excess_check(&mut self, now: i64) {
        // ground cc:760-761: if (!is_allowlist_on_excess()) return;
        if !self.is_allowlist_on_excess() {
            return;
        }
        // ground cc:762-764:
        // ```text
        // if ( hash_table->get_num_nodes() < config.max_flows - config.allowlist_max_excess_flows )
        //     return;
        // ```
        if (self.hash_table.get_num_nodes() as u32)
            < self.config.max_flows - self.config.allowlist_max_excess_flows
        {
            return;
        }

        // ground cc:766: candidate_lrus = { to_utype(PktType::TCP), to_utype(PktType::UDP) } = {2, 3}
        let candidate_lrus = [PktType::Tcp as u8, PktType::Udp as u8];
        let mut admitted = false;

        for lru_idx in candidate_lrus {
            let mut scanned: u32 = 0;
            // ground: auto* victim = static_cast<Flow*>(hash_table->lru_first(lru_idx));
            let mut victim: *mut Flow = match self.hash_table.lru_first(lru_idx) {
                Some(p) => p as *mut Flow,
                None => std::ptr::null_mut(),
            };

            // ground cc:769: while ( victim and scanned < allowlist_admission_scan_cap )
            while !victim.is_null() && scanned < ALLOWLIST_ADMISSION_SCAN_CAP {
                // SAFETY: victim is a live node data value from the hash table.
                let v = unsafe { &*victim };

                // ground cc:770-776 (expired), precedence preserved:
                // now > 0 and ( hard ? expire<=now : (idle leg) or (pruning leg) )
                let expired = now > 0
                    && (if v.is_hard_expiration() {
                            v.expire_time <= now as u64
                        } else {
                            ((v.idle_timeout > 0)
                                && (v.last_data_seen as i64 + v.idle_timeout as i64 <= now))
                                || ((self.config.pruning_timeout > 0)
                                    && ((v.last_data_seen as i64
                                        + self.config.pruning_timeout as i64)
                                        < now))
                        });
                let suspended = v.is_suspended();
                let standby = HighAvailabilityManager::in_standby(victim);

                // ground cc:781-782: a live expired flow blocks admission — bail.
                if expired && !suspended && !standby {
                    return;
                }

                // ground cc:784-789: admit the first eligible non-expired flow.
                if !expired
                    && Self::is_excess_admission_eligible(victim)
                    && self.allowlist_on_excess(victim)
                {
                    admitted = true;
                    break;
                }

                // ground cc:790-791: advance to the next LRU victim.
                victim = match self.hash_table.lru_next(lru_idx) {
                    Some(p) => p as *mut Flow,
                    None => std::ptr::null_mut(),
                };
                scanned += 1;
            }

            if admitted {
                break;
            }

            // ground cc:795-800: ring fully scanned — refresh the LRU cursor head.
            if scanned == ALLOWLIST_ADMISSION_SCAN_CAP {
                let head = self.hash_table.lru_first(lru_idx);
                if head.is_some() {
                    self.hash_table.lru_touch(lru_idx);
                }
            }
        }
    }

    // ---- pruning ----

    /// ground: `unsigned prune_idle(time_t thetime, const Flow* save_me)` (cc:293-345).
    fn prune_idle(&mut self, thetime: i64, _save_me: *const Flow) -> u32 {
        // ground: ActiveSuspendContext act_susp(Active::ASP_PRUNE);  // DEVIATION: no-op.
        let mut pruned = 0u32;
        let mut checked_lrus_mask = self.empty_lru_mask;

        // ground: PacketTracerSuspend pt_susp;  // DEVIATION: no-op.
        while pruned <= CLEANUP_FLOWS && !all_proto_lrus_checked(checked_lrus_mask) {
            // ground: for (uint8_t lru_idx = first_proto; lru_idx < max_protocols; ++lru_idx)
            let mut lru_idx = FIRST_PROTO;
            while lru_idx < MAX_PROTOCOLS {
                if pruned > CLEANUP_FLOWS {
                    break;
                }

                let lru_mask = get_lru_mask(lru_idx);
                if is_lru_checked(checked_lrus_mask, lru_mask) {
                    lru_idx += 1;
                    continue;
                }

                let flow_ptr = self.hash_table.lru_first(lru_idx);
                let Some(ptr) = flow_ptr else {
                    mark_lru_checked_and_empty(&mut checked_lrus_mask, &mut self.empty_lru_mask, lru_mask);
                    lru_idx += 1;
                    continue;
                };
                let flow = ptr as *mut Flow;

                // ground: if (flow == save_me or flow->is_suspended()
                //            or flow->last_data_seen + config.pruning_timeout >= thetime)
                //            { mark_lru_checked(...); continue; }
                let is_suspended = unsafe { (*flow).is_suspended() };
                let last_data_seen = unsafe { (*flow).last_data_seen };
                let pruning_timeout = self.config.pruning_timeout as i64;
                if is_suspended || (last_data_seen + pruning_timeout) >= thetime {
                    mark_lru_checked(&mut checked_lrus_mask, lru_mask);
                    lru_idx += 1;
                    continue;
                }

                // ground: flow->ssn_state.session_flags |= SSNFLAG_TIMEDOUT;
                //         if (release(flow, PruneReason::IDLE_MAX_FLOWS)) ++pruned;
                unsafe {
                    (*flow).ssn_state.session_flags |= crate::flow::flow::SSNFLAG_TIMEDOUT;
                }
                if self.release(flow, PruneReason::IdleMaxFlows, false) {
                    pruned += 1;
                }

                lru_idx += 1;
            }
        }

        if pruned > 0 {
            flow_log("Flow: Pruned idle flows");
        }

        pruned
    }

    /// ground: `unsigned prune_unis(PktType pkt_type)` (cc:346-389).
    fn prune_unis(&mut self, pkt_type: u8) -> u32 {
        // ground: ActiveSuspendContext act_susp(Active::ASP_PRUNE);  // DEVIATION: no-op.

        // ground: const unsigned max_uni = (config.max_flows >> 2) + 1;
        let max_uni = (self.config.max_flows >> 2) + 1;
        let mut pruned = 0u32;

        // ground: PacketTracerSuspend pt_susp;  // DEVIATION: no-op.
        let mut unlinked = 0u32;

        // ground: if (pkt_type == PktType::IP) uni_list = uni_ip_flows; else uni_list = uni_flows;
        // DEVIATION: Rust cannot borrow two fields of self through a single
        // `uni_list` reference while also calling &mut self methods, so the
        // two branches are inlined below.
        if pkt_type == PktType::Ip as u8 {
            let mut flow = self.uni_ip_flows.get_oldest_uni();
            while self.uni_ip_flows.get_count() > max_uni
                && !flow.is_null()
                && pruned < CLEANUP_FLOWS
                && unlinked < MAX_BLOCKED_UNLINK_PER_PRUNE
            {
                let prune_me = flow;
                // ground: uni_list->move_to_prev(flow);
                // DEVIATION: move_to_prev takes &mut *mut Flow in Rust.
                self.uni_ip_flows.move_to_prev(&mut flow);

                // ground: if (prune_me->was_blocked()) { uni_list->unlink_uni(prune_me); ++unlinked; continue; }
                if unsafe { (*prune_me).was_blocked() } {
                    let _ = self.uni_ip_flows.unlink_uni(prune_me);
                    unlinked += 1;
                    continue;
                }

                // ground: if (release(prune_me, PruneReason::UNI)) ++pruned;
                if self.release(prune_me, PruneReason::Uni, false) {
                    pruned += 1;
                }

                flow = self.uni_ip_flows.get_oldest_uni();
            }
        } else {
            let mut flow = self.uni_flows.get_oldest_uni();
            while self.uni_flows.get_count() > max_uni
                && !flow.is_null()
                && pruned < CLEANUP_FLOWS
                && unlinked < MAX_BLOCKED_UNLINK_PER_PRUNE
            {
                let prune_me = flow;
                self.uni_flows.move_to_prev(&mut flow);

                if unsafe { (*prune_me).was_blocked() } {
                    let _ = self.uni_flows.unlink_uni(prune_me);
                    unlinked += 1;
                    continue;
                }

                if self.release(prune_me, PruneReason::Uni, false) {
                    pruned += 1;
                }

                flow = self.uni_flows.get_oldest_uni();
            }
        }

        if pruned > 0 {
            flow_log("Flow: Pruned uni flows");
        }

        pruned
    }

    /// ground: `unsigned prune_excess(const Flow* save_me)` (cc:390-450).
    fn prune_excess(&mut self, _save_me: *const Flow) -> u32 {
        // ground: ActiveSuspendContext act_susp(Active::ASP_PRUNE);  // DEVIATION: no-op.

        // ground: auto max_cap = config.max_flows - cleanup_flows;
        let max_cap = self.config.max_flows - CLEANUP_FLOWS;

        let mut pruned = 0u32;

        // ground: PacketTracerSuspend pt_susp;  // DEVIATION: no-op.
        let mut examined = 0u32;
        let mut empty_run = 0u32;
        let mut lru_idx = ALLOWLIST_LRU_INDEX;

        // ground: while (hash_table->get_num_nodes() > max_cap
        //            and examined < max_excess_examined_per_prune)
        while self.hash_table.get_num_nodes() > max_cap
            && examined < MAX_EXCESS_EXAMINED_PER_PRUNE
        {
            let flow_ptr = self.hash_table.lru_first(lru_idx);

            if let Some(ptr) = flow_ptr {
                let flow = ptr as *mut Flow;
                empty_run = 0;
                examined += 1;

                // ground: if (flow != save_me and !flow->was_blocked() and !flow->is_suspended())
                //            { flow->ssn_state.session_flags |= SSNFLAG_PRUNED;
                //              if (release(flow, PruneReason::EXCESS)) ++pruned; }
                //            else hash_table->lru_touch(lru_idx);
                let was_blocked = unsafe { (*flow).was_blocked() };
                let is_suspended = unsafe { (*flow).is_suspended() };
                if !was_blocked && !is_suspended {
                    unsafe {
                        (*flow).ssn_state.session_flags |= crate::flow::flow::SSNFLAG_PRUNED;
                    }
                    if self.release(flow, PruneReason::Excess, false) {
                        pruned += 1;
                    }
                } else {
                    self.hash_table.lru_touch(lru_idx);
                }
            } else {
                // ground: if (++empty_run >= rotated_lru_count) break;
                empty_run += 1;
                if empty_run >= ROTATED_LRU_COUNT as u32 {
                    break;
                }
            }

            // ground: if (++lru_idx >= total_lru_count) lru_idx = first_proto;
            lru_idx += 1;
            if lru_idx >= TOTAL_LRU_COUNT {
                lru_idx = FIRST_PROTO;
            }
        }

        // ground: if (!pruned and hash_table->get_num_nodes() > max_cap)
        //            pruned += prune_multiple(PruneReason::EXCESS, true);
        if pruned == 0 && self.hash_table.get_num_nodes() > max_cap {
            pruned += self.prune_multiple(PruneReason::Excess, true);
        }

        if pruned > 0 {
            flow_log("Flow: Pruned excess flows");
        }

        pruned
    }

    /// ground: `bool prune_one(PruneReason reason, bool do_cleanup, uint8_t type)` (cc:451-469).
    pub fn prune_one(&mut self, reason: PruneReason, do_cleanup: bool, typ: u8) -> bool {
        // ground: if (hash_table->get_num_nodes() <= 1) return false;
        if self.hash_table.get_num_nodes() <= 1 {
            return false;
        }

        // ground: auto flow = static_cast<Flow*>(hash_table->lru_first(type));
        //         if (!flow) return false;
        let Some(ptr) = self.hash_table.lru_first(typ) else {
            return false;
        };
        let flow = ptr as *mut Flow;

        // ground: flow->ssn_state.session_flags |= SSNFLAG_PRUNED;
        unsafe {
            (*flow).ssn_state.session_flags |= crate::flow::flow::SSNFLAG_PRUNED;
        }

        // ground cc:461-466:
        // ```text
        // bool flow_handled;
        // if (handle_allowlist_pruning(flow, reason, type, flow_handled))
        //     return flow_handled;
        // return release(flow, reason, do_cleanup);
        // ```
        let (handled, flow_handled) = self.handle_allowlist_pruning(flow, reason, typ);
        if handled {
            return flow_handled;
        }

        self.release(flow, reason, do_cleanup)
    }

    /// ground: `bool FlowCache::handle_allowlist_pruning(snort::Flow*,
    /// PruneReason, uint8_t, bool& flow_handled)` (cc:808-823, decl h:166).
    /// Called ONLY from `prune_one` (cc:464) — never from `prune_excess`.
    /// Always compiled in ground (it sits outside every `#ifdef`).
    ///
    /// Port of the C++ `bool&` out-parameter: the Rust face returns
    /// `(handled: bool, flow_handled: bool)`. Ground semantics:
    /// - allowlist LRU + EXCESS/MEMCAP reason -> `(false, true)` — the caller
    ///   falls through to `release()` (hard-prune), because EXCESS admission is
    ///   proactive at allocate-time (cc:821).
    /// - allowlist LRU + any other reason -> `(true, false)` — the caller
    ///   returns `flow_handled` (false) WITHOUT releasing: a non-excess prune
    ///   must not hard-prune an allowlisted flow.
    /// - any other LRU -> `(false, true)` — the caller falls through to
    ///   `release()`.
    pub fn handle_allowlist_pruning(
        &self,
        _flow: *mut Flow,
        reason: PruneReason,
        typ: u8,
    ) -> (bool, bool) {
        if typ == ALLOWLIST_LRU_INDEX {
            // ground cc:813-818:
            // ```text
            // if ( reason == PruneReason::EXCESS or reason == PruneReason::MEMCAP )
            //     return false;
            // flow_handled = false;
            // return true;
            // ```
            if reason == PruneReason::Excess || reason == PruneReason::Memcap {
                return (false, true);
            }
            return (true, false);
        }

        // ground cc:821-822: EXCESS admission is proactive (allocate); at
        // prune time EXCESS hard-prunes.
        (false, true)
    }

    /// ground: `unsigned prune_multiple(PruneReason reason, bool do_cleanup)` (cc:470-512).
    pub fn prune_multiple(&mut self, reason: PruneReason, do_cleanup: bool) -> u32 {
        let mut pruned = 0u32;

        // ground: if (hash_table->get_num_nodes() <= 1) return 0;
        if self.hash_table.get_num_nodes() <= 1 {
            return 0;
        }

        let mut lru_idx = 0u8;
        let mut checked_lrus_mask = 0u64;

        // ground: if (reason == MEMCAP or reason == EXCESS)
        //            while (pruned < config.prune_flows) { if (!prune_one(reason, do_cleanup, allowlist_lru_index)) break; pruned++; }
        if reason == PruneReason::Memcap || reason == PruneReason::Excess {
            while pruned < self.config.prune_flows {
                if !self.prune_one(reason, do_cleanup, ALLOWLIST_LRU_INDEX) {
                    break;
                }
                pruned += 1;
            }
        }

        // ground: while (pruned < config.prune_flows) { ... round-robin over LRUs ... }
        while pruned < self.config.prune_flows {
            let lru_mask = get_lru_mask(lru_idx);
            if is_lru_checked(checked_lrus_mask, lru_mask) || !self.prune_one(reason, do_cleanup, lru_idx) {
                mark_lru_checked(&mut checked_lrus_mask, lru_mask);

                // ground: if (all_lrus_checked(checked_lrus_mask)) break;
                if all_lrus_checked(checked_lrus_mask) {
                    break;
                }
            } else {
                pruned += 1;
            }

            // ground: if (++lru_idx >= max_protocols) lru_idx = 0;
            lru_idx += 1;
            if lru_idx >= MAX_PROTOCOLS {
                lru_idx = 0;
            }
        }

        if pruned > 0 {
            flow_log("Flow: Pruned memcap flows");
        }

        pruned
    }

    /// ground: `unsigned timeout(unsigned num_flows, time_t thetime)` (cc:550-606).
    pub fn timeout(&mut self, num_flows: u32, thetime: i64) -> u32 {
        // ground: #ifdef REG_TEST log_allowlist_timeouts(thetime); #endif  // DEVIATION: omitted.

        // ground: uint64_t pending = proto_lru_mask & ~empty_lru_mask;
        let mut pending = PROTO_LRU_MASK & !self.empty_lru_mask;
        let mut retired = 0u32;

        // ground: while (retired < num_flows and pending) { ... }
        while retired < num_flows && pending != 0 {
            // ground: uint64_t pass = pending;
            let mut pass = pending;

            while retired < num_flows && pass != 0 {
                // ground: const uint8_t lru_idx = lowest_lru_idx(pass);
                //         const uint64_t lru_mask = get_lru_mask(lru_idx);
                //         pass &= ~lru_mask;
                let lru_idx = lowest_lru_idx(pass);
                let lru_mask = get_lru_mask(lru_idx);
                pass &= !lru_mask;

                // ground: auto flow = hash_table->lru_current(lru_idx);
                //         if (!flow) flow = hash_table->lru_first(lru_idx);
                let mut flow_ptr = self.hash_table.lru_current(lru_idx);
                if flow_ptr.is_none() {
                    flow_ptr = self.hash_table.lru_first(lru_idx);
                }

                let Some(ptr) = flow_ptr else {
                    // ground: empty_lru_mask |= lru_mask; pending &= ~lru_mask;
                    self.empty_lru_mask |= lru_mask;
                    pending &= !lru_mask;
                    continue;
                };
                let flow = ptr as *mut Flow;

                // ground: else if (!is_timed_out(*flow, thetime)) pending &= ~lru_mask;
                if !is_timed_out(unsafe { &*flow }, thetime) {
                    pending &= !lru_mask;
                    continue;
                }

                // ground: else if (HighAvailabilityManager::in_standby(flow) or flow->is_suspended())
                //            { if (!hash_table->lru_next(lru_idx)) pending &= ~lru_mask; }
                // DEVIATION: in_standby leg OMITTED from this path — the face
                // is landed in flow/ha.rs as a placeholder (short-circuits
                // false; ground static HA seat unmodeled). Wiring it into
                // timeout() is a separate lever; the allowlist-on-excess
                // cluster does use the landed face.
                if unsafe { (*flow).is_suspended() } {
                    if self.hash_table.lru_next(lru_idx).is_none() {
                        pending &= !lru_mask;
                    }
                    continue;
                }

                // ground: ActiveSuspendContext act_susp(Active::ASP_TIMEOUT);  // DEVIATION: no-op.
                //         PacketTracerSuspend pt_susp;  // DEVIATION: no-op.

                // ground: flow->ssn_state.session_flags |= SSNFLAG_TIMEDOUT;
                unsafe {
                    (*flow).ssn_state.session_flags |= crate::flow::flow::SSNFLAG_TIMEDOUT;
                }
                // ground: if (release(flow, PruneReason::IDLE_PROTOCOL_TIMEOUT)) ++retired;
                if self.release(flow, PruneReason::IdleProtocolTimeout, false) {
                    retired += 1;
                }
            }
        }

        if retired > 0 {
            flow_log("Flow: Timed out flows");
        }

        retired
    }

    /// ground: `unsigned delete_active_flows(unsigned mode, unsigned num_to_delete, unsigned &deleted)` (cc:609-679).
    /// Walks the per-proto LRU rings and deletes flows until `num_to_delete`
    /// are gone or no more deletable flows remain. `deleted` is an out-param
    /// (ground: `unsigned &deleted`); the Rust caller reads it back after.
    /// DEVIATION (documented at the call site): the ground body also raises
    /// `ActiveSuspendContext(ASP_RELOAD)` and `PacketTracerSuspend`, and calls
    /// `ThreadConfig::preemptive_kick()` — none of the three are reachable
    /// from FlowCache (no ActiveWorld / PacketTrace field; the RAII guards
    /// need a `&mut` seat the cache does not hold). See the module header.
    fn delete_active_flows(&mut self, mode: u32, mut num_to_delete: u32, deleted: &mut u32) -> u32 {
        // ground: uint64_t checked_lrus_mask = empty_lru_mask;
        let mut checked_lrus_mask = self.empty_lru_mask;
        // ground: uint64_t undeletable = 0;
        let mut undeletable = 0u64;

        // ground: assert(max_protocols < 8 * sizeof(checked_lrus_mask));
        debug_assert!((MAX_PROTOCOLS as u32) < 8 * (std::mem::size_of::<u64>() as u32));

        // ground: while (num_to_delete and !all_proto_lrus_checked(checked_lrus_mask)
        //            and undeletable < hash_table->get_num_nodes())
        while num_to_delete != 0
            && !all_proto_lrus_checked(checked_lrus_mask)
            && undeletable < self.hash_table.get_num_nodes() as u64
        {
            // ground: for (uint8_t lru_idx = first_proto; lru_idx < max_protocols; ++lru_idx)
            let mut lru_idx = FIRST_PROTO;
            while lru_idx < MAX_PROTOCOLS {
                // ground: if (num_to_delete == 0) break;
                if num_to_delete == 0 {
                    break;
                }

                let lru_mask = get_lru_mask(lru_idx);
                if is_lru_checked(checked_lrus_mask, lru_mask) {
                    lru_idx += 1;
                    continue;
                }

                // ground: auto flow = static_cast<Flow*>(hash_table->lru_first(lru_idx));
                let flow_ptr = self.hash_table.lru_first(lru_idx);
                let Some(ptr) = flow_ptr else {
                    // ground: mark_lru_checked(checked_lrus_mask, empty_lru_mask, lru_mask); continue;
                    mark_lru_checked_and_empty(&mut checked_lrus_mask, &mut self.empty_lru_mask, lru_mask);
                    lru_idx += 1;
                    continue;
                };
                let flow = ptr as *mut Flow;

                // ground: if ((mode == ALLOWED_FLOWS_ONLY and (flow->was_blocked() or flow->is_suspended()))
                //            or (mode == OFFLOADED_FLOWS_TOO and flow->was_blocked()))
                //            { undeletable++; hash_table->lru_touch(lru_idx); continue; }
                let was_blocked = unsafe { (*flow).was_blocked() };
                let is_suspended = unsafe { (*flow).is_suspended() };
                if (mode == ALLOWED_FLOWS_ONLY && (was_blocked || is_suspended))
                    || (mode == OFFLOADED_FLOWS_TOO && was_blocked)
                {
                    undeletable += 1;
                    self.hash_table.lru_touch(lru_idx);
                    lru_idx += 1;
                    continue;
                }

                // ground: if ((deleted & WDT_MASK) == 0) ThreadConfig::preemptive_kick();
                // DEVIATION: omitted — no reachable watchdog seat from FlowCache
                // (preemptive_kick needs an instance_id; ground reads a
                // thread-local). Kick frequency is unobservable here.

                // ground: if (flow->was_blocked()) delete_stats.update(BLOCKED);
                //         else if (flow->is_suspended()) delete_stats.update(OFFLOADED);
                //         else delete_stats.update(ALLOWED);
                let state = if was_blocked {
                    FlowDeleteState::Blocked
                } else if is_suspended {
                    FlowDeleteState::Offloaded
                } else {
                    FlowDeleteState::Allowed
                };
                self.delete_stats.update(state);

                // ground: const PegCount peak = flow->get_peak_mem_usage();
                //         const size_t mem_usage = flow->get_mem_usage();
                //         if (peak > released_max_flow_mem) released_max_flow_mem = peak;
                //         released_total_flow_mem += mem_usage;
                let peak = unsafe { (*flow).get_peak_mem_usage() } as u64;
                let mem_usage = unsafe { (*flow).get_mem_usage() } as u64;
                if peak > self.released_max_flow_mem {
                    self.released_max_flow_mem = peak;
                }
                self.released_total_flow_mem += mem_usage;

                // ground: trace_logf(TRACE_DEBUG_LEVEL, stream_trace, TRACE_FLOW_MEM, nullptr,
                //            "flow_mem %zu bytes, peak %zu bytes\n", mem_usage, peak);
                // DEVIATION: trace_logf un-landed (no stream_trace / TRACE_FLOW_MEM face).

                // ground: flow->reset(true);
                //         unlink_uni(flow);   // reset() can relink a blocked flow
                //         delete flow;
                //         hash_table->remove(lru_idx);
                unsafe {
                    (*flow).reset(true);
                }
                self.unlink_uni(flow);
                // ground: delete flow;
                // DEVIATION: Rust does not free here (house convention —
                // see remove(): "delete flow; // DEVIATION: Rust does not free here").
                let _ = self.hash_table.remove(lru_idx);
                *deleted += 1;
                num_to_delete -= 1;

                lru_idx += 1;
            }
        }
        num_to_delete
    }

    /// ground: `unsigned delete_flows(unsigned num_to_delete)` (cc:680-698).
    /// DEVIATION: the ground body raises `ActiveSuspendContext(ASP_RELOAD)` and
    /// `PacketTracerSuspend` around the walk; neither is reachable from
    /// FlowCache (no ActiveWorld / PacketTrace field — see the module header).
    /// The deletion walk itself is ported in full.
    pub fn delete_flows(&mut self, num_to_delete: u32) -> u32 {
        // ground: ActiveSuspendContext act_susp(Active::ASP_RELOAD);  // DEVIATION: no-op.
        // ground: unsigned deleted = 0;
        let mut deleted = 0u32;

        // ground: { PacketTracerSuspend pt_susp;  // DEVIATION: no-op.
        // ground:   for (unsigned mode = ALLOWED_FLOWS_ONLY; num_to_delete && mode <= ALL_FLOWS; ++mode)
        // ground:       num_to_delete = delete_active_flows(mode, num_to_delete, deleted); }
        let mut remaining = num_to_delete;
        let mut mode = ALLOWED_FLOWS_ONLY;
        while remaining != 0 && mode <= ALL_FLOWS {
            remaining = self.delete_active_flows(mode, remaining, &mut deleted);
            mode += 1;
        }
        // }

        // ground: if (deleted) flow_log("Flow: Deleted %u flows\n", deleted);
        if deleted != 0 {
            flow_log("Flow: Deleted flows");
        }

        deleted
    }

    /// ground: `void reset_stats()` (h:107).
    pub fn reset_stats(&mut self) {
        self.prune_stats = PruneStats::default();
        self.delete_stats = FlowDeleteStats::default();
        self.released_max_flow_mem = 0;
        self.released_total_flow_mem = 0;
    }
}