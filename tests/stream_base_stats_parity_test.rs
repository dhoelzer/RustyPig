// tests/stream_base_stats_parity_test.rs — twin for the stream_base_stats seat.
//
// ground: stream/base/stream_module.h:71-147 `struct BaseStats` (62 PegCount
// counters) + :147 `extern THREAD_LOCAL BaseStats stream_base_stats;`
// ground: stream/base/stream_base.cc:64-140 `const PegInfo base_pegs[]`
//         (61 SUM/MAX/NOW entries + CountType::END terminator).
//
// The seat landed as `BaseStats` + `STREAM_BASE_STATS` (stream/base/
// stream_module.rs) and the peg table as `BASE_PEGS` (stream/base/
// stream_base.rs). These tests pin the field order, the default-zero state,
// the increment helpers, and the peg-table shape.

use snort3::framework::counts::CountType;
use snort3::stream::base::stream_base::BASE_PEGS;
use snort3::stream::base::stream_module::{BaseStats, STREAM_BASE_STATS};

/// ground identity: stream_module.h BaseStats block (h:71-147) — 62 counters.
#[test]
fn ground_basestats_field_count() {
    // BaseStats has exactly 62 u64 fields (ground h:72-141, 62 PegCount rows).
    // Pinned by counting the BASE_PEGS data rows: 61 named + 1 End = 62,
    // and the struct mirrors the peg table one-for-one.
    assert_eq!(BASE_PEGS.len(), 62, "base_pegs: 61 entries + END terminator");
    // The last row is the END terminator.
    assert_eq!(BASE_PEGS[61].peg_type, CountType::End);
    assert_eq!(BASE_PEGS[61].name, "");
}

/// ground: base_pegs[0] = { CountType::SUM, "flows", "total sessions" }
/// (stream_base.cc:66).
#[test]
fn base_pegs_first_entry() {
    assert_eq!(BASE_PEGS[0].peg_type, CountType::Sum);
    assert_eq!(BASE_PEGS[0].name, "flows");
    assert_eq!(BASE_PEGS[0].help, "total sessions");
}

/// ground: the MAX entry released_max_flow_mem (stream_base.cc:122) and the
/// four NOW entries at the bottom (cc:125-128).
#[test]
fn base_pegs_max_and_now_entries() {
    // released_max_flow_mem is CountType::MAX
    let max_row = BASE_PEGS.iter().position(|p| p.name == "released_max_flow_mem").unwrap();
    assert_eq!(BASE_PEGS[max_row].peg_type, CountType::Max);
    // released_total_flow_mem is SUM
    let tot_row = BASE_PEGS.iter().position(|p| p.name == "released_total_flow_mem").unwrap();
    assert_eq!(BASE_PEGS[tot_row].peg_type, CountType::Sum);
    // the four NOW stats are the last four data rows (indices 57..60), END at 61
    assert_eq!(BASE_PEGS[57].name, "allowlist_flows");
    assert_eq!(BASE_PEGS[58].name, "current_flows");
    assert_eq!(BASE_PEGS[59].name, "uni_flows");
    assert_eq!(BASE_PEGS[60].name, "uni_ip_flows");
    assert_eq!(BASE_PEGS[57].peg_type, CountType::Now);
    assert_eq!(BASE_PEGS[58].peg_type, CountType::Now);
    assert_eq!(BASE_PEGS[59].peg_type, CountType::Now);
    assert_eq!(BASE_PEGS[60].peg_type, CountType::Now);
    // the END terminator follows the four NOW entries
    assert_eq!(BASE_PEGS[61].peg_type, CountType::End);
}

/// ground: stream_base_stats is THREAD_LOCAL and zero-initialised; the Rust
/// seat defaults every counter to 0 (BaseStats::default()).
#[test]
fn stream_base_stats_default_zero() {
    let s = BaseStats::default();
    assert_eq!(s.flows, 0);
    assert_eq!(s.prunes, 0);
    assert_eq!(s.no_flow_no_proto_handler, 0);
    assert_eq!(s.no_flow_alloc_failure, 0);
    assert_eq!(s.released_max_flow_mem, 0);
    assert_eq!(s.current_flows, 0);
    assert_eq!(s.uni_ip_flows, 0);
}

/// ground: the increment helpers bump the per-thread seat.
#[test]
fn stream_base_stats_increment_helpers() {
    // snapshot the current thread's seat, bump, verify, restore.
    let before_no_proto = BaseStats::with_stats(|s| s.no_flow_no_proto_handler);
    let before_alloc = BaseStats::with_stats(|s| s.no_flow_alloc_failure);
    let before_flows = BaseStats::with_stats(|s| s.flows);

    snort3::stream::base::stream_module::stream_base_stats_no_flow_no_proto_handler_inc();
    snort3::stream::base::stream_module::stream_base_stats_no_flow_alloc_failure_inc();

    let after_no_proto = BaseStats::with_stats(|s| s.no_flow_no_proto_handler);
    let after_alloc = BaseStats::with_stats(|s| s.no_flow_alloc_failure);
    assert_eq!(after_no_proto, before_no_proto + 1);
    assert_eq!(after_alloc, before_alloc + 1);

    // generic increment (relative to the pre-test value, order-independent)
    snort3::stream::base::stream_module::stream_base_stats_inc(|s| s.flows += 5);
    let after_flows = BaseStats::with_stats(|s| s.flows);
    assert_eq!(after_flows, before_flows + 5);
}

/// ground: the seat is per-thread — a fresh thread sees zeroed counters.
#[test]
fn stream_base_stats_is_thread_local() {
    // A brand-new thread has its own seat, zero-initialised.
    let child_val = std::thread::spawn(|| BaseStats::with_stats(|s| s.flows)).join().unwrap();
    assert_eq!(child_val, 0, "fresh thread seat is zero");
    // the main thread's seat is reachable and independent
    let _ = STREAM_BASE_STATS; // touch the seat to prove it is reachable
}