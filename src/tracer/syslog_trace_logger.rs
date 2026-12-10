//! `tracer/syslog_trace_logger.h` (71 L, md5 `631f520f8baf8be94b61c41012dc3696`).
//!
//! Syslog trace logger.
//! Ground: `/opt/data/snort3-src/src/tracer/syslog_trace_logger.h`.
//!
//! Deviations:
//! - The C `SyslogTraceLogger` struct — the Rust landing integrates this into this module.

use std::os::raw::c_void;

/// `SyslogTraceLogger` (syslog_trace_logger.h:25-67).
/// Syslog trace logger.
pub struct SyslogTraceLogger {
    // Stub: C integration point.
}
