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
//   - The C face uses PegInfo and CountType; both are landed (counts.rs)
//     and the injector peg table rides PAYLOAD_INJECTOR_PEGS (unit 19).
//   - The C face uses s_name and s_help macros (cc :28-:29); these are folded to string constants.

use std::os::raw::c_void;

use crate::framework::counts::{CountType, PegCount, PegInfo};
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

// h :45 `extern THREAD_LOCAL PayloadInjectorCounts payload_injector_stats;`
thread_local! {
    /// The thread-local payload injector stats
    pub static PAYLOAD_INJECTOR_STATS: std::cell::RefCell<PayloadInjectorCounts> = std::cell::RefCell::new(PayloadInjectorCounts::default());
}

/// cc :28-:29 `#define s_name "payload_injector"` and `#define s_help "payload injection utility"`
pub const S_NAME: &str = "payload_injector";
pub const S_HELP: &str = "payload injection utility";

/// cc :39-:62 `const PegInfo payload_injector_pegs[]` — 16 SUM rows, the
/// `{ CountType::END, nullptr, nullptr }` sentinel DROPPED per the landed
/// MEM_PEGS / PC_NAMES convention (module.rs walkers bound-clamp and skip
/// CountType::End). Row order VERBATIM from ground cc :41-:56.
pub const PAYLOAD_INJECTOR_PEGS: [PegInfo; 16] = [
    PegInfo { peg_type: CountType::Sum, name: "http_injects", help: "total number of HTTP injections" },
    PegInfo { peg_type: CountType::Sum, name: "http2_injects", help: "total number of HTTP/2 injections" },
    PegInfo { peg_type: CountType::Sum, name: "failed_injects", help: "total number of failed HTTP and HTTP/2 injections" },
    PegInfo { peg_type: CountType::Sum, name: "http2_translate_err", help: "total number of HTTP/2 page translation errors" },
    PegInfo { peg_type: CountType::Sum, name: "http2_mid_frame", help: "total number of attempts to inject mid-frame" },
    PegInfo { peg_type: CountType::Sum, name: "err_unidentified_protocol", help: "total number of unidentified-protocol errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_stream_not_established", help: "total number of stream-not-established errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_injector_not_configured", help: "total number of injector-not-configured errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_conflicting_s2c_traffic", help: "total number of conflicting s2c traffic errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_http2_even_stream", help: "total number of HTTP/2 even-numbered stream errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_http2_stream_id_0", help: "total number of HTTP/2 stream ID 0 errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_session_not_tcp", help: "total number of session-not-tcp errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_stale_s2c_data", help: "total number of stale s2c data errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_s2c_http_proto", help: "total number of s2c HTTP protocol errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_c2s_http_proto", help: "total number of c2s HTTP protocol errors" },
    PegInfo { peg_type: CountType::Sum, name: "err_s2c_http2_proto", help: "total number of s2c HTTP2 protocol errors" },
];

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
    /// cc :64-:65 `{ return payload_injector_pegs; }` — the Rust face
    /// returns the landed PAYLOAD_INJECTOR_PEGS table (unit 19; the stale
    /// "not yet fully ported" comment is corrected — PegInfo/CountType
    /// landed at counts.rs:45-:49).
    pub fn get_pegs(&self) -> *const PegInfo {
        PAYLOAD_INJECTOR_PEGS.as_ptr()
    }

    /// h :50 `PegCount* get_counts() const override;`
    /// cc :67-:68 `return reinterpret_cast<PegCount*>(&payload_injector_stats);`
    /// — CITED DEV (unit 19, the packet_count.rs get_counts_snapshot
    /// precedent): the C face reinterprets the thread-local struct as a
    /// PegCount* into a THREAD_LOCAL global, which Rust cannot lawfully
    /// expose as a 'static mutable slice; the face lands as a SNAPSHOT of
    /// the 16 PegCount values instead.
    pub fn get_counts_snapshot(&self) -> [PegCount; 16] {
        PAYLOAD_INJECTOR_STATS.with(|s| {
            let c = s.borrow();
            [
                c.http_injects,
                c.http2_injects,
                c.failed_injects,
                c.http2_translate_err,
                c.http2_mid_frame,
                c.err_unidentified_protocol,
                c.err_stream_not_established,
                c.err_injector_not_configured,
                c.err_conflicting_s2c_traffic,
                c.err_http2_even_stream,
                c.err_http2_stream_id_0,
                c.err_session_not_tcp,
                c.err_stale_s2c_data,
                c.err_s2c_http_proto,
                c.err_c2s_http_proto,
                c.err_s2c_http2_proto,
            ]
        })
    }

    /// h :52-:53 `Usage get_usage() const override { return GLOBAL; }`
    /// module.h :216 `enum Usage { GLOBAL, CONTEXT, INSPECT, DETECT }`
    /// ordinal 0 (the stale "Usage enum not yet fully ported" comment is
    /// corrected — the ordinal rides module.rs C_USAGE_GLOBAL).
    pub fn get_usage(&self) -> i32 {
        0 // GLOBAL (module.h:216 ordinal 0)
    }

    /// h :55 `bool end(const char*, int, snort::SnortConfig*) override;`
    /// cc :59-:62 VERBATIM ground body:
    /// ```text
    /// assert(sc->payload_injector_config == nullptr);
    /// sc->payload_injector_config = new PayloadInjectorConfig;
    /// return true;
    /// ```
    /// CITED DEV (unit 19): the Rust SnortConfig carries no
    /// payload_injector_config slot (the config rides the bare stub seam,
    /// the JsNormConfig precedent), so the Rust face keeps the no-op true
    /// return and the config allocation stays the caller-threaded seam.
    pub fn end(&mut self, _name: *const i8, _val: i32, _sc: *mut c_void) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The peg table is 16 SUM rows in ground cc :41-:56 order, no sentinel.
    #[test]
    fn test_payload_injector_pegs_shape() {
        assert_eq!(PAYLOAD_INJECTOR_PEGS.len(), 16);
        assert!(PAYLOAD_INJECTOR_PEGS.iter().all(|p| p.peg_type == CountType::Sum));
        assert_eq!(PAYLOAD_INJECTOR_PEGS[0].name, "http_injects");
        assert_eq!(PAYLOAD_INJECTOR_PEGS[15].name, "err_s2c_http2_proto");
    }

    /// get_pegs returns a non-null pointer to the table; the snapshot of a
    /// fresh thread-local is all-zero.
    #[test]
    fn test_get_pegs_and_counts_snapshot() {
        let m = PayloadInjectorModule::new();
        assert!(!m.get_pegs().is_null());
        let snap = m.get_counts_snapshot();
        assert_eq!(snap.len(), 16);
        assert!(snap.iter().all(|&v| v == 0));
    }
}