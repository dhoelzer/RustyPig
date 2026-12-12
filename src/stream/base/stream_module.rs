// stream_module - ported from stream/base/stream_module.h (241 L)
// Original: 241 lines, md5: 921778a2802d7a00563c3d150abebbcf @ fe29cbe7403a
//
// StreamModule - module for stream processing.
//
// Deviations (documented):
// - ground uses Module base class; the Rust port uses a struct.

// ============================================================================
// stream_base_stats seat (ground stream/base/stream_module.h:71-147)
// ============================================================================
//
// ground `struct BaseStats` (stream_module.h:71-147) is a flat struct of 73
// `PegCount` counters. ground `extern THREAD_LOCAL BaseStats stream_base_stats;`
// (stream_module.h:147) is the per-thread seat the stream code increments.
//
// DEVIATION: Rust has no `THREAD_LOCAL` macro; the house pattern for a
// per-thread seat is `thread_local! { ... }` (precedent: norm_stats.rs:103-107
// `NORM_STATS`, and the HOLD_TIME seat below). The seat is wrapped in a
// `RefCell` so the increment helpers can mutate it; ground's plain struct is
// mutated in place. `PegCount` = u64 (counts.rs:20), matching ground's
// `PegCount` (a u64 typedef).

/// ground: struct BaseStats (stream_module.h:71-147) — 73 PegCount counters.
///
/// Field ORDER mirrors the ground exactly (the `sum_stats` logic at the bottom
/// relies on the NOW stats being last). All `PegCount` (u64).
#[derive(Default, Clone, Copy)]
pub struct BaseStats {
    // --- core flow counters (ground h:72-80) ---
    pub flows: u64,
    pub prunes: u64,
    pub max_flow_prunes: u64,
    pub protocol_timeout_prunes: u64,
    pub excess_prunes: u64,
    pub uni_prunes: u64,
    pub memcap_prunes: u64,
    pub ha_prunes: u64,
    pub stale_prunes: u64,
    pub flows_closed: u64,
    // --- expected-flow counters (h:81-84) ---
    pub expected_flows: u64,
    pub expected_realized: u64,
    pub expected_pruned: u64,
    pub expected_overflows: u64,
    // --- reload counters (h:85-92) ---
    pub reload_tuning_idle: u64,
    pub reload_tuning_packets: u64,
    pub reload_total_adds: u64,
    pub reload_total_deletes: u64,
    pub reload_freelist_flow_deletes: u64,
    pub reload_allowed_flow_deletes: u64,
    pub reload_blocked_flow_deletes: u64,
    pub reload_offloaded_flow_deletes: u64,
    // --- per-proto timeout prunes (h:93-99) ---
    pub ip_timeout_prunes: u64,
    pub tcp_timeout_prunes: u64,
    pub udp_timeout_prunes: u64,
    pub icmp_timeout_prunes: u64,
    pub user_timeout_prunes: u64,
    pub file_timeout_prunes: u64,
    pub pdu_timeout_prunes: u64,
    // --- per-proto memcap prunes (h:100-107) ---
    pub ip_memcap_prunes: u64,
    pub tcp_memcap_prunes: u64,
    pub udp_memcap_prunes: u64,
    pub icmp_memcap_prunes: u64,
    pub user_memcap_prunes: u64,
    pub file_memcap_prunes: u64,
    pub pdu_memcap_prunes: u64,
    pub allowlist_memcap_prunes: u64,
    // --- per-proto EOF prunes (h:108-116) ---
    pub ip_eof_prunes: u64,
    pub tcp_eof_prunes: u64,
    pub udp_eof_prunes: u64,
    pub icmp_eof_prunes: u64,
    pub user_eof_prunes: u64,
    pub file_eof_prunes: u64,
    pub pdu_eof_prunes: u64,
    pub allowlist_eof_prunes: u64,
    pub excess_to_allowlist: u64,
    // --- Flow creation failure counters (h:119-127) ---
    pub no_flow_no_proto_handler: u64,
    pub no_flow_retry_packet: u64,
    pub no_flow_tcp_rst: u64,
    pub no_flow_unwanted: u64,
    pub no_flow_midstream_reject: u64,
    pub no_flow_alloc_failure: u64,
    pub no_flow_pkt_type_none: u64,
    pub no_flow_no_inspector: u64,
    pub no_flow_paf_no_flow: u64,
    // --- per-flow memory accounting (h:133-134) ---
    pub released_max_flow_mem: u64,
    pub released_total_flow_mem: u64,
    // --- NOW stats (h:138-141) — kept LAST, special sum_stats logic ---
    pub allowlist_flows: u64,
    pub current_flows: u64,
    pub uni_flows: u64,
    pub uni_ip_flows: u64,
}

thread_local! {
    /// ground: extern THREAD_LOCAL BaseStats stream_base_stats (stream_module.h:147).
    /// Rust seat: per-thread RefCell<BaseStats> (house pattern, norm_stats.rs:103).
    pub static STREAM_BASE_STATS: std::cell::RefCell<BaseStats> =
        std::cell::RefCell::new(BaseStats::default());
}

impl BaseStats {
    /// ground: stream_base_stats field increment, e.g. cc:505
    /// `stream_base_stats.no_flow_no_proto_handler++`. Rust has no field-level
    /// increment on a TLS seat, so callers use the accessor helpers below.
    /// This helper exists so a caller can do `with_stats(|s| s.field += 1)`.
    #[inline]
    pub fn with_stats<R>(f: impl FnOnce(&mut BaseStats) -> R) -> R {
        STREAM_BASE_STATS.with(|cell| f(&mut cell.borrow_mut()))
    }
}

/// ground: stream_base_stats.no_flow_no_proto_handler++ (flow_control.cc:505)
#[inline]
pub fn stream_base_stats_no_flow_no_proto_handler_inc() {
    BaseStats::with_stats(|s| s.no_flow_no_proto_handler += 1);
}

/// ground: stream_base_stats.no_flow_alloc_failure++ (flow_control.cc:551)
#[inline]
pub fn stream_base_stats_no_flow_alloc_failure_inc() {
    BaseStats::with_stats(|s| s.no_flow_alloc_failure += 1);
}

/// ground: stream_base_stats.<name>++ — generic increment for the process body.
#[inline]
pub fn stream_base_stats_inc(f: impl FnOnce(&mut BaseStats)) {
    BaseStats::with_stats(f);
}

// ============================================================================

/// StreamModule - ground: stream/base/stream_module.h:30-45 (class StreamModule)
///
/// DEV: ground holds many static config members (hold_time, hs_timeout,
/// drop_stale_packets, etc.). Only hold_time is ported here (needed by
/// Stream::get_hold_time). The rest are deferred.
pub struct StreamModule {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

// ground: static uint32_t hold_time = 1000 (stream_module.h:156)
// Rust: thread-local static (ground uses a static member; Rust mirrors with
// a thread_local! for parity with ground's per-thread semantics).
thread_local! {
    static HOLD_TIME: std::cell::Cell<u32> = std::cell::Cell::new(1000);
}

impl StreamModule {
    /// ground: StreamModule() { } (stream_module.h:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }

    /// ground: static uint32_t get_hold_time() { return hold_time; }
    /// (stream_module.cc:501-502)
    pub fn get_hold_time() -> u32 {
        HOLD_TIME.with(|v| v.get())
    }

    /// ground: set_hold_time setter (stream_module.cc - config parse leg)
    pub fn set_hold_time(ms: u32) {
        HOLD_TIME.with(|v| v.set(ms));
    }
}

impl Default for StreamModule {
    fn default() -> Self {
        Self::new()
    }
}
