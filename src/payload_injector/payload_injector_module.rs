// payload_injector_module — ported from payload_injector/payload_injector_module.h (62 L / 2149 B, md5 cf80844ee9c1b1ff5d2e8a2175177d39)
//                                         + payload_injector/payload_injector_module.cc (75 L / 3468 B, md5 f76b5d8707a341f58c55125c39c708a1)
//
// FACES LANDED (row 935):
//   PayloadInjectorCounts struct (h :26-:43 — the payload injector stats)
//     http_injects field (h :27 PegCount)
//     http2_injects field (h :28 PegCount)
//     failed_injects field (h :29 PegCount)
//     http2_translate_err field (h :30 PegCount)
//     http2_mid_frame field (h :31 PegCount)
//     err_unidentified_protocol field (h :32 PegCount)
//     err_stream_not_established field (h :33 PegCount)
//     err_injector_not_configured field (h :34 PegCount)
//     err_conflicting_s2c_traffic field (h :35 PegCount)
//     err_http2_even_stream field (h :36 PegCount)
//     err_http2_stream_id_0 field (h :37 PegCount)
//     err_session_not_tcp field (h :38 PegCount)
//     err_stale_s2c_data field (h :39 PegCount)
//     err_s2c_http_proto field (h :40 PegCount)
//     err_c2s_http_proto field (h :41 PegCount)
//     err_s2c_http2_proto field (h :42 PegCount)
//   payload_injector_stats thread-local (h :45 extern THREAD_LOCAL PayloadInjectorCounts)
//   PayloadInjectorModule struct (h :47-:59 — the payload injector module)
//     inherits Module base (h :47 public snort::Module)
//     PayloadInjectorModule() (h :48 ctor)
//     get_pegs() -> *const PegInfo (h :49 override; cc :34-:52 — the peg table)
//     get_counts() -> *mut PegCount (h :50 override; cc :54-:57 — the counts pointer)
//     get_usage() -> Usage (h :52-:53 override — returns GLOBAL)
//     end(name, val, sc) -> bool (h :55 override; cc :59-:62 — no-op)
//
// DEVIATIONS (row 935):
//   - Module base folded — the C class inherits from snort::Module; the Rust struct includes the
//     base fields directly (Module is landed at module.rs:276).
//   - PegCount (h :27-:42) folded to u64 — the type is landed as counts.rs:20 `pub type PegCount = u64`.
//   - THREAD_LOCAL (h :45) folded to thread_local! — the C face uses a thread-local variable; the
//     Rust face uses the thread_local! macro.
//   - The C face uses PegInfo and CountType; these are landed as counts.rs types but the C++ classes
//     are not yet fully ported.
//   - The C face uses s_name and s_help macros (cc :28-:29); these are folded to string constants.

use std::os::raw::c_void;

use crate::framework::counts::PegCount;
use crate::framework::module::Module;

/// h :26-:43 — the payload injector stats
#[derive(Clone, Copy, Debug, Default)]
pub struct PayloadInjectorCounts {
    /// h :27 `PegCount http_injects;`
    pub http_injects: PegCount,
    /// h :28 `PegCount http2_injects;`
    pub http2_injects: PegCount,
    /// h :29 `PegCount failed_injects;`
    pub failed_injects: PegCount,
    /// h :30 `PegCount http2_translate_err;`
    pub http2_translate_err: PegCount,
    /// h :31 `PegCount http2_mid_frame;`
    pub http2_mid_frame: PegCount,
    /// h :32 `PegCount err_unidentified_protocol;`
    pub err_unidentified_protocol: PegCount,
    /// h :33 `PegCount err_stream_not_established;`
    pub err_stream_not_established: PegCount,
    /// h :34 `PegCount err_injector_not_configured;`
    pub err_injector_not_configured: PegCount,
    /// h :35 `PegCount err_conflicting_s2c_traffic;`
    pub err_conflicting_s2c_traffic: PegCount,
    /// h :36 `PegCount err_http2_even_stream;`
    pub err_http2_even_stream: PegCount,
    /// h :37 `PegCount err_http2_stream_id_0;`
    pub err_http2_stream_id_0: PegCount,
    /// h :38 `PegCount err_session_not_tcp;`
    pub err_session_not_tcp: PegCount,
    /// h :39 `PegCount err_stale_s2c_data;`
    pub err_stale_s2c_data: PegCount,
    /// h :40 `PegCount err_s2c_http_proto;`
    pub err_s2c_http_proto: PegCount,
    /// h :41 `PegCount err_c2s_http_proto;`
    pub err_c2s_http_proto: PegCount,
    /// h :42 `PegCount err_s2c_http2_proto;`
    pub err_s2c_http2_proto: PegCount,
}

/// h :45 `extern THREAD_LOCAL PayloadInjectorCounts payload_injector_stats;`
thread_local! {
    /// The thread-local payload injector stats
    pub static PAYLOAD_INJECTOR_STATS: std::cell::RefCell<PayloadInjectorCounts> = std::cell::RefCell::new(PayloadInjectorCounts::default());
}

/// cc :28-:29 `#define s_name "payload_injector"` and `#define s_help "payload injection utility"`
pub const S_NAME: &str = "payload_injector";
pub const S_HELP: &str = "payload injection utility";

/// h :47-:59 — the payload injector module
pub struct PayloadInjectorModule {
    /// The base class (h :47 public snort::Module)
    pub base: Module,
}

impl PayloadInjectorModule {
    /// h :48 `PayloadInjectorModule();`
    /// The C face calls the Module base ctor with s_name and s_help; the Rust face matches.
    pub fn new() -> Self {
        PayloadInjectorModule {
            base: Module::new(S_NAME, S_HELP),
        }
    }

    /// h :49 `const PegInfo* get_pegs() const override;`
    /// cc :34-:52 — the get_pegs implementation
    /// The C face returns the peg table (payload_injector_pegs); the Rust face is a no-op
    /// placeholder (the PegInfo and CountType types are not yet fully ported).
    pub fn get_pegs(&self) -> *const c_void {
        std::ptr::null() // stub: the PegInfo and CountType types are not yet fully ported
    }

    /// h :50 `PegCount* get_counts() const override;`
    /// cc :54-:57 — the get_counts implementation
    /// The C face returns a pointer to the thread-local stats; the Rust face is a no-op
    /// placeholder (the thread-local stats are not yet fully integrated).
    pub fn get_counts(&self) -> *mut PegCount {
        std::ptr::null_mut() // stub: the thread-local stats are not yet fully integrated
    }

    /// h :52-:53 `Usage get_usage() const override { return GLOBAL; }`
    /// The C face returns GLOBAL; the Rust face matches.
    pub fn get_usage(&self) -> i32 {
        0 // GLOBAL (the Usage enum is not yet fully ported)
    }

    /// h :55 `bool end(const char*, int, snort::SnortConfig*) override;`
    /// cc :59-:62 — the end implementation
    /// The C face is a no-op; the Rust face matches.
    pub fn end(&mut self, _name: *const i8, _val: i32, _sc: *mut c_void) -> bool {
        true // no-op
    }
}