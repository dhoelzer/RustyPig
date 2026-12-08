//! The `tracer/` chapter — the PT_TRACE trace-logger plugins. This chapter
//! OPENS at row 67 with `stdout_trace_logger` (the first concrete
//! `TraceLoggerPlug` subclass to land); it rides the row-22b
//! `framework/tracer.rs` pair (the `TraceLoggerPlug` base + the
//! `TraceLogApiRecord`/`TraceLogPlugVirt`/`TracePacketReadFace` vocabulary).
//!
//! The remaining ground `tracer/` files (`file_trace_logger.cc`,
//! `syslog_trace_logger.cc`, `trace_loader.cc`) stay unported — they ride
//! faces not yet landed (`PluginManager`, the syslog/file API records, the
//! `trace_api` loader seam). See KNOWN DEVIATIONS.md row 67.

pub mod stdout_trace_logger;