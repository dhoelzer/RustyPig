// stats_time.rs — the run-time seat for the stats dump (Tier 1 item 1).
//
// GROUND CITES (read-only at /opt/data/snort3-src):
//   - main/snort.cc Snort::setup :458 `time_start()` (the run-start leg) and
//     Snort::cleanup :463 `time_stop()` (the run-stop leg); the elapsed pair
//     feeds utils/stats.cc timing_stats (:99-136).
//   - utils/stats.cc timing_stats renders:
//       runtime  %02lu:%02lu:%02lu  (elapsed whole seconds)
//       seconds  %lu.%06lu          (elapsed sec . usec)
//       pkts/sec and Mbits/sec ride the analyzed counter + rx_bytes.
//
// DEV-018: ground's time seat is a Timeval pair captured at setup/cleanup.
// The Rust twin rides the real wall clock (std::time::SystemTime) because the
// scripted-clock seat (time/packet_time.rs) is a packet-time carrier, not a
// run-time carrier.  The values are wall-clock dependent; the parity bar is
// FORMAT, not value (the oracle's own seconds varied 0.113036/0.116655/
// 0.132811 across runs).
#![allow(dead_code)]

use std::time::SystemTime;

thread_local! {
    /// The run-start wall clock, set by time_start() (snort.cc :458 seat).
    static RUN_START: std::cell::Cell<Option<SystemTime>> = const { std::cell::Cell::new(None) };
}

/// Snort::setup :458 time_start() — stamp the run start.
pub fn time_start() {
    RUN_START.with(|s| s.set(Some(SystemTime::now())));
}

/// Snort::cleanup :463 time_stop() — the elapsed (sec, usec) pair from the
/// stamped start.  Returns (0, 0) when time_start() was never called.
pub fn elapsed() -> (u64, u64) {
    RUN_START.with(|s| match s.get() {
        Some(start) => {
            let d = SystemTime::now().duration_since(start).unwrap_or_default();
            (d.as_secs(), d.subsec_micros() as u64)
        }
        None => (0, 0),
    })
}

/// The (secs, usecs) pair consumed by stats_dump add_summary_section.
pub fn get_timing() -> (u64, u64) {
    elapsed()
}