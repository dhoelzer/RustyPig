// Logger - ported from framework/logger.h (91 L)
// Original: 91 lines, md5: 6d878c165210786fc07fbe6ba15575e7 @ fe29cbe7403a
//
// Logger is used to log packets and IPS events. Events are thresholded
// before they reach the Logger. Packets may be logged along with events
// or as a result of tagging.
//
// C models the plugin API as a vtable struct (LogApi) with function
// pointers; the Rust port models it as a trait (Logger) with a boxed
// vtable shim, matching the repo pattern used by Codec/InspectApi.

use crate::events::event::Event;
use crate::framework::base_api::BaseApi;

/// LOGAPI_VERSION - ground: logger.h:37 `((BASE_API_VERSION << 16) | 3)`
pub const LOGAPI_VERSION: u32 = (crate::framework::base_api::BASE_API_VERSION << 16) | 3;

/// OUTPUT_TYPE_FLAG__NONE - ground: logger.h:39
pub const OUTPUT_TYPE_FLAG_NONE: u32 = 0x0;
/// OUTPUT_TYPE_FLAG__ALERT - ground: logger.h:40
pub const OUTPUT_TYPE_FLAG_ALERT: u32 = 0x1;
/// OUTPUT_TYPE_FLAG__LOG - ground: logger.h:41
pub const OUTPUT_TYPE_FLAG_LOG: u32 = 0x2;

/// Logger trait - ground: class Logger (logger.h:52-74)
///
/// C: virtual methods open/close/reset/reload/alert/log, all defaulted
/// no-ops in the base class. Rust: trait with default empty methods.
pub trait Logger: Send {
    /// ground: virtual void open() { } (logger.h:57)
    fn open(&mut self) {}

    /// ground: virtual void close() { } (logger.h:58)
    fn close(&mut self) {}

    /// ground: virtual void reset() { } (logger.h:59)
    fn reset(&mut self) {}

    /// ground: virtual void reload() { } (logger.h:60)
    fn reload(&mut self) {}

    /// ground: virtual void alert(Packet*, const char*, const Event&) { } (logger.h:62)
    ///
    /// Rust signature: packet data + msg + event. Packet is passed as an
    /// opaque pointer shim until the Packet port lands (it exists in
    /// protocols/packet.rs but the logger consumers are not wired yet).
    fn alert(&mut self, _pkt: *const u8, _msg: &str, _event: &Event) {}

    /// ground: virtual void log(Packet*, const char*, Event*) { } (logger.h:63)
    fn log(&mut self, _pkt: *const u8, _msg: &str, _event: &mut Event) {}
}

/// LogApi - ground: struct LogApi (logger.h:80-85)
///
/// BaseApi prefix + flags bitmask + ctor/dtor function pointers.
#[derive(Debug, Clone)]
#[repr(C)]
pub struct LogApi {
    /// ground: BaseApi base (logger.h:82)
    pub base: BaseApi,

    /// ground: unsigned flags - bitmask of OUTPUT_TYPE_FLAG__* (logger.h:83)
    pub flags: u32,

    // TODO: ctor/dtor function pointers (LogNewFunc/LogDelFunc)
    // Ground: Logger* (*ctor)(Module*) and void (*dtor)(Logger*)
    // These are C function pointers; Rust would use unsafe extern "C" fn.
    // Deferred until the plugin loading system is wired.
}

impl LogApi {
    /// Create a new LogApi with the given base
    pub fn new(base: BaseApi, flags: u32) -> Self {
        LogApi {
            base,
            flags,
        }
    }
}
