//! `tracer/syslog_trace_logger.h` (71 L, md5 `631f520f8baf8be94b61c41012dc3696`)
//! + `tracer/syslog_trace_logger.cc` (154 L, md5 `a1d27c3215ee572425cce057c11e4d6b`).
//!
//! Syslog trace logger.
//! Ground: `/opt/data/snort3-src/src/tracer/syslog_trace_logger.h`.
//!
//! Ground face (syslog_trace_logger.h:29-66):
//!
//! ```text
//! #define S_NAME "syslog_trace"
//! #define S_HELP "syslog trace logger"
//!
//! struct SyslogTraceConfig
//! {
//!     int priority;
//! };
//!
//! class SyslogTraceModule : public Module
//! {
//!     bool set(const char*, Value&, SnortConfig*) override;
//!     const SyslogTraceConfig& get_config() const;
//!     SyslogTraceConfig config;
//! };
//!
//! class SyslogTrace : public TraceLoggerPlug
//! {
//!     void log(const char*, const char*, uint8_t, const char*, const Packet*) override;
//!     void update_config(const SyslogTraceConfig&);
//!     SyslogTraceConfig config;
//! };
//! ```
//!
//! Deviations:
//! - The earlier `SyslogTraceLogger` struct placeholder is REMOVED — the ground
//!   has no such type; the real faces are `SyslogTraceConfig` (POD),
//!   `SyslogTraceModule`, and `SyslogTrace`.
//! - `SyslogTraceConfig` (POD) and the `get_priority()` level→syslog-priority
//!   mapping (cc:39-53) are landed here. `SyslogTraceModule::set()` needs
//!   `Value`/`SnortConfig` and `SyslogTrace::log()` needs `Packet` — both
//!   WALLED, left as the module/logger's own faces.
//! - The ground's syslog priority constants (`LOG_EMERG`..`LOG_DEBUG`) are the
//!   standard `<syslog.h>` values 0..7; the Rust twin defines them locally to
//!   keep this module self-contained (the `loggers/alert_syslog.rs` set is a
//!   DIFFERENT mapping — there 7=DEBUG, here the trace logger's get_priority
//!   puts DEBUG at 7 and INFO at 6 via the `lvl == 6` fallthrough).

/// `S_NAME` (syslog_trace_logger.h:29).
pub const S_NAME: &str = "syslog_trace";

/// `S_HELP` (syslog_trace_logger.h:30).
pub const S_HELP: &str = "syslog trace logger";

/// Syslog priority constants (standard `<syslog.h>` values 0..7).
pub const LOG_EMERG: i32 = 0;
pub const LOG_ALERT: i32 = 1;
pub const LOG_CRIT: i32 = 2;
pub const LOG_ERR: i32 = 3;
pub const LOG_WARNING: i32 = 4;
pub const LOG_NOTICE: i32 = 5;
pub const LOG_INFO: i32 = 6;
pub const LOG_DEBUG: i32 = 7;

/// `SyslogTraceConfig` (syslog_trace_logger.h:32-35).
/// The syslog trace logger's configuration — a single priority field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyslogTraceConfig {
    /// `priority` (syslog_trace_logger.h:34) — the syslog priority (0..7).
    pub priority: i32,
}

impl Default for SyslogTraceConfig {
    /// Ground ctor `config.priority = LOG_INFO;` (syslog_trace_logger.cc:67).
    fn default() -> Self {
        Self { priority: LOG_INFO }
    }
}

/// `get_priority(lvl)` (syslog_trace_logger.cc:39-53).
///
/// Maps a trace level (0..7) to a syslog priority constant. NOTE the trace
/// logger's mapping differs from `alert_syslog`'s `get_level`: here DEBUG is
/// case 7 and INFO is the `lvl == 6` fallthrough (the ground asserts
/// `lvl == 6` before returning INFO).
///
/// ```text
/// static int get_priority(unsigned lvl)
/// {
///     switch ( lvl )
///     {
///     case 0: return LOG_EMERG;
///     case 1: return LOG_ALERT;
///     case 2: return LOG_CRIT;
///     case 3: return LOG_ERR;
///     case 4: return LOG_WARNING;
///     case 5: return LOG_NOTICE;
///     case 7: return LOG_DEBUG;
///     }
///     assert(lvl == 6);
///     return LOG_INFO;
/// }
/// ```
pub fn get_priority(lvl: u8) -> i32 {
    match lvl {
        0 => LOG_EMERG,
        1 => LOG_ALERT,
        2 => LOG_CRIT,
        3 => LOG_ERR,
        4 => LOG_WARNING,
        5 => LOG_NOTICE,
        7 => LOG_DEBUG,
        // ground: assert(lvl == 6); return LOG_INFO;
        // The Rust twin mirrors the fallthrough (no assert in release); a
        // value > 7 is out of the ground's domain and maps to INFO here.
        _ => LOG_INFO,
    }
}