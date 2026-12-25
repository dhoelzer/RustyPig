// appid_debug helpers - ported from network_inspectors/appid/appid_debug.h

// Ground appid_debug.h:60+ `struct AppIdDebugSessionConstraints`.
/// Ground h:61 `snort::SfIp sip;`.
/// Ground h:62 `bool sip_flag = false;`.
/// Ground h:63 `snort::SfIp dip;`.
/// Ground h:64 `bool dip_flag = false;`.
/// Ground h:65 `uint16_t sport;`.
/// Ground h:66 `uint16_t dport;`.
/// Ground h:67 `IpProtocol protocol = IpProtocol::PROTO_NOT_SET;`.
/// Ground h:68 `std::vector<uint32_t> tenants;`.
#[derive(Clone, Debug)]
pub struct AppIdDebugSessionConstraints {
    pub sip: crate::sfip::sf_ip::SfIp,
    pub sip_flag: bool,
    pub dip: crate::sfip::sf_ip::SfIp,
    pub dip_flag: bool,
    pub sport: u16,
    pub dport: u16,
    pub protocol: crate::framework::codec::IpProtocol,
    pub tenants: Vec<u32>,
}

impl Default for AppIdDebugSessionConstraints {
    fn default() -> Self {
        Self {
            sip: crate::sfip::sf_ip::SfIp::new(),
            sip_flag: false,
            dip: crate::sfip::sf_ip::SfIp::new(),
            dip_flag: false,
            sport: 0,
            dport: 0,
            protocol: crate::framework::codec::ip_protocol::PROTO_NOT_SET,
            tenants: Vec::new(),
        }
    }
}

impl AppIdDebugSessionConstraints {
    /// Ground h:69-72 `bool proto_match(IpProtocol proto) const`.
    pub fn proto_match(&self, proto: crate::framework::codec::IpProtocol) -> bool {
        self.protocol == crate::framework::codec::ip_protocol::PROTO_NOT_SET || self.protocol == proto
    }

    /// Ground h:73-76 `bool port_match(uint16_t p1, uint16_t p2) const`.
    pub fn port_match(&self, p1: u16, p2: u16) -> bool {
        (self.sport == p1 && self.dport == p2) || (self.sport == p2 && self.dport == p1)
    }

    /// Ground h:77-84 `bool ip_match(const snort::SfIp& ip, bool& flag) const`.
    pub fn ip_match(&self, ip: &crate::sfip::sf_ip::SfIp, flag: &mut bool) -> bool {
        if self.sip_flag && !*flag {
            *flag = true;
            return self.sip == *ip;
        }
        if self.dip_flag && !*flag {
            *flag = true;
            return self.dip == *ip;
        }
        true
    }
}

// ---------------------------------------------------------------------------
// C42 — appid_log / APPID_LOG / appid_trace_enabled seat.
// ---------------------------------------------------------------------------

use crate::log::messages::LogEngine;
use crate::protocols::packet::Packet;
use crate::trace::trace::{TRACE_CRITICAL_LEVEL, TRACE_DEBUG_LEVEL, TRACE_ERROR_LEVEL, TRACE_INFO_LEVEL, TRACE_WARNING_LEVEL};
use crate::utils::cfmt::Arg;

/// Ground appid_module.h:45 `extern THREAD_LOCAL bool appid_trace_enabled;`
/// (also declared appid_debug.h:35). The port seat is a thread_local Cell,
/// following the main/thread.rs:79-89 thread_local! precedent (INSTANCE_ID):
/// .with() cannot hand out &mut, so mutations happen INSIDE the closure.
thread_local! {
    static APPID_TRACE_ENABLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Ground appid_module.h:45 read face (`appid_trace_enabled` as a bool lvalue).
pub fn appid_trace_enabled_get() -> bool {
    APPID_TRACE_ENABLED.with(|c| c.get())
}

/// Ground appid_module.h:45 write face.
pub fn appid_trace_enabled_set(v: bool) {
    APPID_TRACE_ENABLED.with(|c| c.set(v));
}

// DEFER: ground appid_module.h:44 `extern THREAD_LOCAL const snort::Trace*
// appid_trace;` — NOT landed. The trace_logf legs of appid_log need the
// per-thread Trace seat (and the TraceLoggerPlug vtable, trace_api.rs:93
// runs an empty plug vector). Measured missing face: no `appid_trace`
// thread-local and no trace_logf free fn in the port.

/// Ground appid_debug.cc:42-98 `inline void appid_log(const Packet* p, const
/// uint8_t log_level, const char* format, ...)`.
///
/// Varargs fold: C's `(format, ...)` rides here as `(&str, &[Arg])` — the
/// port has no varargs, so the format string and its already-typed args
/// travel together (cfmt::Arg, src/utils/cfmt.rs:26-31). The ground's
/// va_copy(dup_args, args) (cc:47-48) existed only so the trace_logf leg
/// could re-consume the varargs after the LogEngine leg did; with the trace
/// legs deferred there is nothing to duplicate.
///
/// LogEngine seam: the house has NO global LogEngine seat (extractor.rs:247
/// `pub fn show(&self, e: &mut LogEngine)` precedent), so the engine rides
/// as an explicit `&mut LogEngine` parameter.
pub fn appid_log(e: &mut LogEngine, p: Option<&Packet>, log_level: u8, format: &str, args: &[Arg<'_>]) {
    // DEFER: the `p` leg is consumed only by the trace_logf calls below,
    // which are deferred with the appid_trace / plug-vtable seats.
    let _ = p;

    match log_level {
        // Ground cc:52-54: FatalError(format, args). No trace leg in C.
        TRACE_CRITICAL_LEVEL => {
            e.fatal_error(format, args);
        }
        // Ground cc:56-61: ErrorMessage(format, args); then
        // cc:59-60 `if (p) trace_logf(TRACE_ERROR_LEVEL, appid_trace,
        // DEFAULT_TRACE_OPTION_ID, p, format, dup_args)`.
        TRACE_ERROR_LEVEL => {
            e.error_message(format, args);
            // DEFER: cc:59-60 trace_logf leg — needs `appid_trace`
            // (ground appid_module.h:44, not landed) and the
            // TraceLoggerPlug vtable (trace_api.rs:93 empty plug vector).
        }
        // Ground cc:63-68: WarningMessage + trace leg.
        TRACE_WARNING_LEVEL => {
            e.warning_message(format, args);
            // DEFER: cc:66-67 trace_logf leg — same missing faces as the
            // ERROR leg (appid_trace seat + plug vtable).
        }
        // Ground cc:70-75: LogMessage + trace leg.
        TRACE_INFO_LEVEL => {
            e.log_message_stdout(format, args);
            // DEFER: cc:73-74 trace_logf leg — same missing faces as the
            // ERROR leg (appid_trace seat + plug vtable).
        }
        // Ground cc:77-90: the AppIdDebug is_active()/is_enabled() legs.
        TRACE_DEBUG_LEVEL => {
            // DEFER: cc:78-87 `if (p) { if (appidDebug and
            // appidDebug->is_active()) { msg = "AppIdDbg " +
            // get_debug_session() + " " + format; LogMessage(msg, args); }
            // trace_logf(...) }` — measured missing faces: the port
            // AppIdDebug stub (this file, bottom) has NO is_active(),
            // NO get_debug_session(), and the appidDebug thread-local
            // (ground appid_debug.cc:40) is not landed; the trace_logf
            // leg needs the appid_trace seat (appid_module.h:44).
            // DEFER: cc:88-89 `else if (appidDebug and
            // appidDebug->is_enabled()) LogMessage(format, args)` —
            // is_enabled() not landed on the port AppIdDebug stub.
        }
        // Ground cc:92-93: default: break — nothing.
        _ => {}
    }
    // Ground cc:96-97 va_end(args)/va_end(dup_args): no Rust counterpart —
    // the &[Arg] slice is borrowed, nothing to release.
}

/// Ground appid_debug.h:50-55:
/// ```c
/// #define APPID_LOG(pkt, log_level, ...) do { \
///     if ((log_level >= TRACE_CRITICAL_LEVEL and log_level <= TRACE_INFO_LEVEL) || \
///         (appidDebug and appidDebug->is_active()) || (appid_trace_enabled)) { \
///         appid_log(pkt, log_level, __VA_ARGS__); \
///     } \
/// } while(0)
/// ```
/// The Rust gate keeps the h:51 level-range clause and the h:52
/// appid_trace_enabled clause.
/// DEFER: the h:52 `appidDebug and appidDebug->is_active()` clause — the
/// port AppIdDebug stub has no is_active() face and the appidDebug
/// thread-local (ground appid_debug.cc:40) is not landed, so that half of
/// the OR is measured-missing and dropped from the gate.
/// The do/while(0) wrapper folds to a {{ }} block (single statement in
/// Rust position). $crate paths keep the macro hygienic at expansion sites
/// outside this crate (house precedent: timersub! in time/timersub.rs:10-11
/// is the only other #[macro_export] macro in the port).
#[macro_export]
macro_rules! APPID_LOG {
    ($e:expr, $pkt:expr, $log_level:expr, $format:expr, $args:expr) => {{
        if ($log_level >= $crate::trace::trace::TRACE_CRITICAL_LEVEL
            && $log_level <= $crate::trace::trace::TRACE_INFO_LEVEL)
            || $crate::network_inspectors::appid::appid_debug::appid_trace_enabled_get()
        {
            $crate::network_inspectors::appid::appid_debug::appid_log(
                $e, $pkt, $log_level, $format, $args,
            );
        }
    }};
}

/// Stub struct kept for mod.rs compatibility.
pub struct AppIdDebug;

impl AppIdDebug {
    pub fn new() -> Self { Self }
}

