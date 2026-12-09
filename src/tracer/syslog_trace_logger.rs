// syslog_trace_logger helpers - ported from tracer/syslog_trace_logger.h
use std::os::raw::c_void;

pub struct SyslogTraceLogger {
    // Stub: C integration point.
}

impl SyslogTraceLogger {
    pub fn new() -> Self {
        Self {}
    }
}
