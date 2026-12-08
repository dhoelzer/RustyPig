//! perf_monitor/ — the performance monitor subsystem (ground:
//! /opt/data/snort3-src/src/network_inspectors/perf_monitor/). Row 109
//! lands the perf_formatter.{cc,h} face. Row 110 lands the
//! csv_formatter.{cc,h} subclass face. Row 111 lands the
//! json_formatter.{cc,h} subclass face. Row 112 lands the
//! text_formatter.{cc,h} subclass face. Row 113 lands the
//! perf_pegs.h header-only peg-table seat.

pub mod csv_formatter;
pub mod perf_pegs;
pub mod json_formatter;
pub mod perf_formatter;
pub mod text_formatter;
