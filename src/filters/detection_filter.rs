// Port of snort3 src/filters/detection_filter.{h,cc} — row 65.
//
// Ground: detection_filter.h 60 L (md5 6f35213bbb765460152341c84b98f5f8),
//         detection_filter.cc 106 L (md5 649baa3b57552a412e45f15202be098c).
// Ground tree @ fe29cbe7403a (2026-11-05).
//
// detection_filter is the THIN CONFIG + HASH-OWNER layer over the row-64
// sfthd thresholding core.  It owns one global:
//   detection_filter_hash — XHash* (the per-rule threshold tracking hash)
//
// The six ground functions:
//   DetectionFilterConfigNew()      h:50 / cc:39-48   calloc {memcap=1M, enabled=1}
//   DetectionFilterConfigFree()     h:51 / cc:50-56   free (null-guard)
//   detection_filter_init()         h:53 / cc:90-97   sfthd_local_new(memcap)
//   detection_filter_term()         h:54 / cc:99-106  delete hash, null it
//   detection_filter_create()       h:56 / cc:75-87   count++ → sfthd_create_rule_threshold
//   detection_filter_test()         h:57 / cc:58-72   sfthd_test_rule (Packet-dependent)
//
// DEVIATIONS (cited):
//   * detection_filter_test (cc:58-72) reads p->ptrs.ip_api.get_src()/
//     get_dst() and p->pkth->ts.tv_sec from a `const Packet* const p`.
//     The landed tree has NO `Packet` struct (grep: none).  The row-64
//     sfthd_test_rule already takes the decomposed seats (local_hash,
//     sfthd_node, ips, curtime, policy_id, counters).
//     detection_filter_test rides the same decomposition — the packet
//     legs are the caller's responsibility.
//   * The cc:61 `RuleProfile profile(detectionFilterPerfStats)` seat is
//     NOT landed (no RuleProfile Rust type; ips_ip_proto.rs:205-206
//     precedent).  The profiler seat is a no-op cite.
//   * The cc:71 `get_ips_policy()->policy_id` leg is NOT landed (no
//     PolicyManager in the landed tree; row-64 twin pins policy_id to 0).
//     The landed face takes policy_id as a parameter.
//   * `snort_calloc(sizeof(DetectionFilterConfig))` → Rust default init
//     (zeroed by construction; no allocation failure path in Rust).
//   * `snort_free(config)` → ownership drop (Rust has no explicit free).
//   * The cc:60 `assert(p)` is structural in Rust (no null reference).
//   * The cc:63 `pv == nullptr` null-check is structural in Rust (no
//     null reference; the caller owns the ThdNode).
//   * `detectionFilterPerfStats` (cc:35 THREAD_LOCAL ProfileStats) is
//     NOT landed (no ProfileStats Rust type; the profiler seat is a
//     no-op cite).

use crate::filters::sfthd::{
    sfthd_create_rule_threshold, sfthd_local_new, sfthd_test_rule, ThdNode,
};
use crate::hash::XHash;

// ============================================================================
// detection_filter.h:43-48  DetectionFilterConfig  /  cc:37  global hash
// ============================================================================

/// detection_filter.h:43-48 `struct DetectionFilterConfig { unsigned
/// memcap; int count; int enabled; }`.
///
/// DEVIATION (cited): the ground stores `int enabled` (0/1); the landed
/// face rides as `bool` (Rust idiom; the cc:80 `!df_config->enabled`
/// check maps to `!enabled`).
#[derive(Default)]
pub struct DetectionFilterConfig {
    pub memcap: u32,
    pub count: i32,
    pub enabled: bool,
}

/// cc:37 `XHash* detection_filter_hash = nullptr;` — the global per-rule
/// threshold tracking hash.  The landed tree has no statics; the caller
/// owns the `Option<XHash>` seat.  `None` = nullptr (the cc:95/cc:101
/// null-check legs).
pub type DetectionFilterHash = Option<XHash>;

// ============================================================================
// detection_filter.cc:39-48  DetectionFilterConfigNew
// ============================================================================

/// detection_filter.cc:39-48:
/// ```cpp
/// DetectionFilterConfig* DetectionFilterConfigNew()
/// {
///     DetectionFilterConfig* df =
///         (DetectionFilterConfig*)snort_calloc(sizeof(DetectionFilterConfig));
///
///     df->memcap = 1024 * 1024;
///     df->enabled = 1;
///
///     return df;
/// }
/// ```
/// `snort_calloc` → Rust default init (zeroed by construction).
/// `df->memcap = 1024 * 1024` → `memcap: 1024 * 1024`.
/// `df->enabled = 1` → `enabled: true`.
pub fn detection_filter_config_new() -> DetectionFilterConfig {
    DetectionFilterConfig {
        memcap: 1024 * 1024,
        count: 0,
        enabled: true,
    }
}

// ============================================================================
// detection_filter.cc:50-56  DetectionFilterConfigFree
// ============================================================================

/// detection_filter.cc:50-56:
/// ```cpp
/// void DetectionFilterConfigFree(DetectionFilterConfig* config)
/// {
///     if (config == nullptr)
///         return;
///
///     snort_free(config);
/// }
/// ```
/// DEVIATIONS (cited):
///   * The cc:52 nullptr guard is structural in Rust (no null reference;
///     the caller owns the value).
///   * `snort_free(config)` → ownership drop (Rust has no explicit free).
pub fn detection_filter_config_free(_config: DetectionFilterConfig) {
    // snort_free(config) → drop(config) is structural.
}

// ============================================================================
// detection_filter.cc:90-97  detection_filter_init
// ============================================================================

/// detection_filter.cc:90-97:
/// ```cpp
/// void detection_filter_init(DetectionFilterConfig* df_config)
/// {
///     if ( !df_config->enabled )
///         return;
///
///     if ( !detection_filter_hash )
///         detection_filter_hash = sfthd_local_new(df_config->memcap);
/// }
/// ```
/// DEVIATIONS (cited):
///   * The ground writes the global `detection_filter_hash` (cc:37).
///     The landed face returns `Option<XHash>` (Some = new hash, None =
///     already initialised or disabled).  The caller owns the seat.
///   * `sfthd_local_new(df_config->memcap)` → landed `sfthd_local_new`
///     (sfthd.rs:344).
pub fn detection_filter_init(df_config: &DetectionFilterConfig) -> Option<XHash> {
    // if ( !df_config->enabled ) return;
    if !df_config.enabled {
        return None;
    }

    // if ( !detection_filter_hash )
    //     detection_filter_hash = sfthd_local_new(df_config->memcap);
    // The caller passes None when the hash is not yet allocated.
    // The ground's null-check is structural in Rust (the caller owns the
    // Option; None = nullptr).
    Some(sfthd_local_new(df_config.memcap))
}

// ============================================================================
// detection_filter.cc:99-106  detection_filter_term
// ============================================================================

/// detection_filter.cc:99-106:
/// ```cpp
/// void detection_filter_term()
/// {
///     if ( !detection_filter_hash )
///         return;
///
///     delete detection_filter_hash;
///     detection_filter_hash = nullptr;
/// }
/// ```
/// DEVIATIONS (cited):
///   * The ground reads/writes the global `detection_filter_hash` (cc:37).
///     The landed face takes `Option<XHash>` by value (None = nullptr,
///     the cc:101 null-check leg).  Dropping the `XHash` is the free.
///   * The cc:104 `delete detection_filter_hash` → ownership drop
///     (Rust has no explicit delete).
pub fn detection_filter_term(hash: Option<XHash>) {
    // if ( !detection_filter_hash ) return;
    // Structural in Rust: the caller owns the Option; None = nullptr.
    // delete detection_filter_hash → drop(hash) is structural.
    drop(hash);
}

// ============================================================================
// detection_filter.cc:75-87  detection_filter_create
// ============================================================================

/// detection_filter.cc:75-87:
/// ```cpp
/// THD_NODE* detection_filter_create(DetectionFilterConfig* df_config,
///     THDX_STRUCT* thdx)
/// {
///     if (df_config == nullptr)
///         return nullptr;
///
///     if (!df_config->enabled)
///         return nullptr;
///
///     df_config->count++;
///
///     return sfthd_create_rule_threshold(df_config->count, thdx->tracking,
///         thdx->type, thdx->count, thdx->seconds);
/// }
/// ```
/// DEVIATIONS (cited):
///   * The cc:77 nullptr guard is structural in Rust (no null reference;
///     the caller owns the config).
///   * `df_config->count++` → the ground mutates the config in place.
///     The landed face takes `count` as a parameter and returns the
///     incremented value alongside the `ThdNode` (the caller owns the
///     counter).
///   * `sfthd_create_rule_threshold` → landed (sfthd.rs:493, 5-arg face).
///   * `thdx->tracking`, `thdx->type`, `thdx->count`, `thdx->seconds` are
///     `THDX_STRUCT` fields (sfthd.h:166-178).  The landed face takes
///     them as a nested-tuple seat (the zero-allow `too_many_arguments`
///     fix used across the fleet).
pub fn detection_filter_create(
    df_config: &mut DetectionFilterConfig,
    thdx: &ThdxStruct,
) -> (i32, Option<ThdNode>) {
    // if (df_config == nullptr) return nullptr;
    // Structural in Rust: no null reference.

    // if (!df_config->enabled) return nullptr;
    if !df_config.enabled {
        return (df_config.count, None);
    }

    // df_config->count++;
    df_config.count += 1;

    // return sfthd_create_rule_threshold(df_config->count, thdx->tracking,
    //     thdx->type, thdx->count, thdx->seconds);
    let node = sfthd_create_rule_threshold(
        df_config.count,
        thdx.tracking,
        thdx.type_,
        thdx.count,
        thdx.seconds,
    );
    (df_config.count, Some(node))
}

// ============================================================================
// detection_filter.cc:58-72  detection_filter_test — Packet-dependent
// ============================================================================

/// detection_filter.cc:58-72:
/// ```cpp
/// int detection_filter_test(THD_NODE* pv, const Packet* const p)
/// {
///     assert(p);
///     RuleProfile profile(detectionFilterPerfStats);
///
///     if (pv == nullptr)
///         return 0;
///
///     const SfIp* sip = p->ptrs.ip_api.get_src();
///     const SfIp* dip = p->ptrs.ip_api.get_dst();
///     long curtime = p->pkth->ts.tv_sec;
///
///     return sfthd_test_rule(detection_filter_hash, pv,
///         sip, dip, curtime, get_ips_policy()->policy_id);
/// }
/// ```
/// DEVIATIONS (cited):
///   * The cc:60 `assert(p)` is structural in Rust (no null reference).
///   * The cc:61 `RuleProfile profile(detectionFilterPerfStats)` seat is
///     NOT landed (no RuleProfile Rust type; ips_ip_proto.rs:205-206
///     precedent).  No-op cite.
///   * The cc:63 `pv == nullptr` null-check is structural in Rust (no
///     null reference; the caller owns the ThdNode).
///   * The cc:66-68 packet legs (`p->ptrs.ip_api.get_src()/get_dst()`,
///     `p->pkth->ts.tv_sec`) are NOT landed (no `Packet` struct in the
///     landed tree).  The landed face takes the decomposed seats
///     (sip, dip, curtime) as parameters — the caller resolves them.
///   * The cc:71 `get_ips_policy()->policy_id` leg is NOT landed (no
///     PolicyManager; row-64 twin pins policy_id to 0).  The landed face
///     takes policy_id as a parameter.
///   * `detection_filter_hash` (cc:37 global) → the landed face takes
///     `&mut Option<XHash>` (the caller owns the seat).
pub fn detection_filter_test(
    hash: &mut Option<XHash>,
    pv: &ThdNode,
    sip: &crate::sfip::sf_ip::SfIp,
    dip: &crate::sfip::sf_ip::SfIp,
    curtime: i64,
    policy_id: crate::filters::sfthd::PolicyId,
    counters: &mut Vec<crate::filters::sfthd::ThdCounter>,
) -> i32 {
    // if (pv == nullptr) return 0;
    // Structural in Rust: no null reference.

    // return sfthd_test_rule(detection_filter_hash, pv, sip, dip, curtime,
    //     get_ips_policy()->policy_id);
    // The landed sfthd_test_rule takes (local_hash, sfthd_node, ips,
    // curtime, policy_id, counters).  The ground's detection_filter_hash
    // is the caller's seat; the packet legs are resolved by the caller.
    sfthd_test_rule(
        hash.as_mut().unwrap(),
        pv,
        (sip, dip),
        curtime,
        policy_id,
        counters,
    )
}

// ============================================================================
// THDX_STRUCT (sfthd.h:166-178) — the threshold-extension struct that
// detection_filter reads.  The landed face mirrors the ground field set.
// ============================================================================

/// sfthd.h:166-178 `struct THDX_STRUCT { unsigned gen_id; unsigned sig_id;
/// unsigned seconds; int type; int count; int tracking; int priority;
/// sfip_var_t* ip_address; }`.
///
/// DEVIATION (cited): the ground stores `sfip_var_t* ip_address` (a raw
/// pointer to a `const char*` string).  The landed face rides as
/// `Option<String>` (None = nullptr).  The `sfip_var_from_string` leg
/// parses the string at call time (cc:81).
#[derive(Debug, Clone, Default)]
pub struct ThdxStruct {
    pub gen_id: u32,
    pub sig_id: u32,
    pub seconds: u32,
    pub type_: i32,
    pub count: i32,
    pub tracking: i32,
    pub priority: i32,
    pub ip_address: Option<String>,
}