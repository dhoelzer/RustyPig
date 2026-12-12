// stream_base - ported from stream/base/stream_base.cc (456 L)
// Original: 456 lines, md5: 8afe76f37861a3cabef936b44dacf728 @ fe29cbe7403a
//
// StreamBase - base stream implementation.
//
// Deviations (documented):
// - ground uses Stream base class; the Rust port uses a struct.

// ============================================================================
// base_pegs (ground stream/base/stream_base.cc:64-140)
// ============================================================================
//
// ground `const PegInfo base_pegs[]` is the 73-entry name table for the
// stream_base_stats counters, terminated by `{ CountType::END, nullptr, nullptr }`.
// The Rust seat lives in stream_module.rs (BaseStats + STREAM_BASE_STATS); the
// peg-name table rides here so the stats seat and its labels stay together.
//
// DEVIATION: ground uses a CountType::END sentinel row; Rust's CountType enum
// (counts.rs:24-35) has End=0 but the norm_stats precedent (NORM_NAMES,
// norm_stats.rs:69-101) keeps the END row in the array. The Rust table mirrors
// that: a trailing CountType::End row so the length matches ground's terminator.

use crate::framework::counts::{CountType, PegInfo};

/// ground: const PegInfo base_pegs[] (stream_base.cc:64-140) — 61 SUM/MAX/NOW
/// entries + the CountType::End terminator row.
pub static BASE_PEGS: [PegInfo; 62] = [
    PegInfo { peg_type: CountType::Sum, name: "flows", help: "total sessions" },
    PegInfo { peg_type: CountType::Sum, name: "total_prunes", help: "total sessions pruned" },
    PegInfo { peg_type: CountType::Sum, name: "idle_prunes_max_flows", help: " sessions pruned due to pruning timeout since max flows is reached" },
    PegInfo { peg_type: CountType::Sum, name: "idle_prunes_proto_timeout", help: " sessions pruned due to protocol timeout" },
    PegInfo { peg_type: CountType::Sum, name: "excess_prunes", help: "sessions pruned due to excess" },
    PegInfo { peg_type: CountType::Sum, name: "uni_prunes", help: "uni sessions pruned" },
    PegInfo { peg_type: CountType::Sum, name: "memcap_prunes", help: "sessions pruned due to memcap" },
    PegInfo { peg_type: CountType::Sum, name: "ha_prunes", help: "sessions pruned by high availability sync" },
    PegInfo { peg_type: CountType::Sum, name: "stale_prunes", help: "sessions pruned due to stale connection" },
    PegInfo { peg_type: CountType::Sum, name: "flows_closed", help: "number of flows closed and removed from the flow cache" },
    PegInfo { peg_type: CountType::Sum, name: "expected_flows", help: "total expected flows created within snort" },
    PegInfo { peg_type: CountType::Sum, name: "expected_realized", help: "number of expected flows realized" },
    PegInfo { peg_type: CountType::Sum, name: "expected_pruned", help: "number of expected flows pruned" },
    PegInfo { peg_type: CountType::Sum, name: "expected_overflows", help: "number of expected cache overflows" },
    PegInfo { peg_type: CountType::Sum, name: "reload_tuning_idle", help: "number of times stream resource tuner called while idle" },
    PegInfo { peg_type: CountType::Sum, name: "reload_tuning_packets", help: "number of times stream resource tuner called while processing packets" },
    PegInfo { peg_type: CountType::Sum, name: "reload_total_adds", help: "number of flows added by config reloads" },
    PegInfo { peg_type: CountType::Sum, name: "reload_total_deletes", help: "number of flows deleted by config reloads" },
    PegInfo { peg_type: CountType::Sum, name: "reload_freelist_deletes", help: "number of flows deleted from the free list by config reloads" },
    PegInfo { peg_type: CountType::Sum, name: "reload_allowed_deletes", help: "number of allowed flows deleted by config reloads" },
    PegInfo { peg_type: CountType::Sum, name: "reload_blocked_deletes", help: "number of blocked flows deleted by config reloads" },
    PegInfo { peg_type: CountType::Sum, name: "reload_offloaded_deletes", help: "number of offloaded flows deleted by config reloads" },
    PegInfo { peg_type: CountType::Sum, name: "ip_timeout_prunes", help: "number of IP flows pruned due to timeout" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_timeout_prunes", help: "number of TCP flows pruned due to timeout" },
    PegInfo { peg_type: CountType::Sum, name: "udp_timeout_prunes", help: "number of UDP flows pruned due to timeout" },
    PegInfo { peg_type: CountType::Sum, name: "icmp_timeout_prunes", help: "number of ICMP flows pruned due to timeout" },
    PegInfo { peg_type: CountType::Sum, name: "user_timeout_prunes", help: "number of USER flows pruned due to timeout" },
    PegInfo { peg_type: CountType::Sum, name: "file_timeout_prunes", help: "number of FILE flows pruned due to timeout" },
    PegInfo { peg_type: CountType::Sum, name: "pdu_timeout_prunes", help: "number of PDU flows pruned due to timeout" },
    PegInfo { peg_type: CountType::Sum, name: "ip_memcap_prunes", help: "number of IP flows pruned due to memcap" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_memcap_prunes", help: "number of TCP flows pruned due to memcap" },
    PegInfo { peg_type: CountType::Sum, name: "udp_memcap_prunes", help: "number of UDP flows pruned due to memcap" },
    PegInfo { peg_type: CountType::Sum, name: "icmp_memcap_prunes", help: "number of ICMP flows pruned due to memcap" },
    PegInfo { peg_type: CountType::Sum, name: "user_memcap_prunes", help: "number of USER flows pruned due to memcap" },
    PegInfo { peg_type: CountType::Sum, name: "file_memcap_prunes", help: "number of FILE flows pruned due to memcap" },
    PegInfo { peg_type: CountType::Sum, name: "pdu_memcap_prunes", help: "number of PDU flows pruned due to memcap" },
    PegInfo { peg_type: CountType::Sum, name: "allowlist_memcap_prunes", help: "number of allowlist flows pruned due to memcap" },
    PegInfo { peg_type: CountType::Sum, name: "ip_eof_prunes", help: "number of IP flows pruned due to EOF" },
    PegInfo { peg_type: CountType::Sum, name: "tcp_eof_prunes", help: "number of TCP flows pruned due to EOF" },
    PegInfo { peg_type: CountType::Sum, name: "udp_eof_prunes", help: "number of UDP flows pruned due to EOF" },
    PegInfo { peg_type: CountType::Sum, name: "icmp_eof_prunes", help: "number of ICMP flows pruned due to EOF" },
    PegInfo { peg_type: CountType::Sum, name: "user_eof_prunes", help: "number of USER flows pruned due to EOF" },
    PegInfo { peg_type: CountType::Sum, name: "file_eof_prunes", help: "number of FILE flows pruned due to EOF" },
    PegInfo { peg_type: CountType::Sum, name: "pdu_eof_prunes", help: "number of PDU flows pruned due to EOF" },
    PegInfo { peg_type: CountType::Sum, name: "allowlist_eof_prunes", help: "number of allowlist flows pruned due to EOF" },
    PegInfo { peg_type: CountType::Sum, name: "excess_to_allowlist", help: "number of flows moved to the allowlist due to excess" },
    PegInfo { peg_type: CountType::Sum, name: "no_flow_no_proto_handler", help: "packets without flow: no protocol handler registered" },
    PegInfo { peg_type: CountType::Sum, name: "no_flow_retry_packet", help: "packets without flow: retry packet dropped" },
    PegInfo { peg_type: CountType::Sum, name: "no_flow_tcp_rst", help: "packets without flow: TCP RST packet" },
    PegInfo { peg_type: CountType::Sum, name: "no_flow_unwanted", help: "packets without flow: flow not wanted" },
    PegInfo { peg_type: CountType::Sum, name: "no_flow_midstream_reject", help: "packets without flow: midstream rejected" },
    PegInfo { peg_type: CountType::Sum, name: "no_flow_alloc_failure", help: "packets without flow: flow allocation failed" },
    PegInfo { peg_type: CountType::Sum, name: "no_flow_pkt_type_none", help: "packets without flow: packet type is NONE" },
    PegInfo { peg_type: CountType::Sum, name: "no_flow_no_inspector", help: "packets without flow: no flow tracking inspector configured" },
    PegInfo { peg_type: CountType::Sum, name: "no_flow_paf_no_flow", help: "packets without flow: PAF payload but no flow exists" },
    PegInfo { peg_type: CountType::Max, name: "released_max_flow_mem", help: "peak memory used by a single logical flow in bytes (sampled at release)" },
    PegInfo { peg_type: CountType::Sum, name: "released_total_flow_mem", help: "cumulative memory of all flows sampled at release/retire (excludes still-active flows)" },
    PegInfo { peg_type: CountType::Now, name: "allowlist_flows", help: "number of flows moved to the allowlist" },
    PegInfo { peg_type: CountType::Now, name: "current_flows", help: "current number of flows in cache" },
    PegInfo { peg_type: CountType::Now, name: "uni_flows", help: "number of uni flows in the uni prune candidate list" },
    PegInfo { peg_type: CountType::Now, name: "uni_ip_flows", help: "number of uni ip flows in the uni prune candidate list" },
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

// ============================================================================

/// StreamBase - ground: stream/base/stream_base.cc:30-45 (class StreamBase)
pub struct StreamBase {
    // Stub fields - full implementation deferred
    _placeholder: u32,
}

impl StreamBase {
    /// ground: StreamBase() { } (stream_base.cc:35)
    pub fn new() -> Self {
        Self {
            _placeholder: 0,
        }
    }
}

impl Default for StreamBase {
    fn default() -> Self {
        Self::new()
    }
}
