//! The `tracer/` chapter — the PT_TRACE trace-logger plugins. This chapter
//! OPENS at row 67 with `stdout_trace_logger` and gains its SECOND row at
//! 68 with `file_trace_logger`; both ride the row-22b `framework/tracer.rs`
//! pair (the `TraceLoggerPlug` base + the `TraceLogApiRecord` /
//! `TraceLogPlugVirt` / `TracePacketReadFace` vocabulary).
//!
//! The remaining ground `tracer/` files (`syslog_trace_logger.cc`,
//! `trace_loader.cc`) stay unported — `syslog_trace_logger` additionally
//! rides the unlanded `LOG_EMERG`/`LOG_INFO`/`LOG_DEBUG` constants and
//! `trace_loader` rides `PluginManager::load_plugins`. See KNOWN DEVIATIONS.md
//! rows 67 and 68.

pub mod file_trace_logger;
pub mod stdout_trace_logger;
pub mod syslog_trace_logger;
pub mod trace_loader;