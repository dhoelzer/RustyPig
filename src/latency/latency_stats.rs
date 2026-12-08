//! Literal port of latency/latency_stats.h (39 L / 1430 B / md5
//! 034d7fec6a964bd9d779c00435a76773, @ fe29cbe7403a) — the row-117
//! stats-data seat of the latency/ chapter (rows 115/116 landed the
//! config triple + the GID/SID seat).
//!
//! Ground identity (@ fe29cbe7403a):
//! - latency_stats.h  39 L / 1430 B / md5 034d7fec6a964bd9d779c00435a76773
//!
//! VERBATIM faces: struct LatencyStats (latency_stats.h :26-:34) — seven
//! PegCount fields (framework/counts.h dependency LANDED at
//! framework/counts.rs :20 `pub type PegCount = u64`).
//!
//! DEVIATIONS:
//! * `extern THREAD_LOCAL LatencyStats latency_stats` (latency_stats.h
//!   :36) is LEFT-OPEN — the per-thread stats SEAT has no confirmed Rust
//!   home until the latency_module row lands (the memory_module.rs
//!   :192-:197 thread-local-token precedent). This seat lands the struct
//!   shape only.

use crate::framework::counts::PegCount;

/// :26-:34 `struct LatencyStats` — the latency stats block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LatencyStats
{
    pub total_packets: PegCount,
    pub total_usecs: PegCount,
    pub max_usecs: PegCount,
    pub packet_timeouts: PegCount,
    pub total_rule_evals: PegCount,
    pub rule_eval_timeouts: PegCount,
    pub rule_tree_enables: PegCount,
}
