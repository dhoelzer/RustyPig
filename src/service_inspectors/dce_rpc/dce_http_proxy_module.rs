//! The CIP-over-HTTP DCE-RPC PROXY module seat (row 82, the second
//! `dce_rpc/` sub-chapter row; row 81 landed the server-module sibling).
//!
//! Ground pair re-measured 2026-12-08 @ fe29cbe7403a:
//! * `service_inspectors/dce_rpc/dce_http_proxy_module.cc` 46 L / 1718 B
//!   md5 `adb070b097ad357ce307a71d90bf852c`
//! * `service_inspectors/dce_rpc/dce_http_proxy_module.h` 60 L / 1900 B
//!   md5 `7efbbd424da0514186d467e3f6530df1`
//!
//! C names VERBATIM (misc9 :461 law): `DceHttpProxyModule`,
//! `DceHttpProxyStats`, `DCE_HTTP_PROXY_NAME`, `DCE_HTTP_PROXY_HELP`,
//! `dce_http_proxy_pegs`, `dce_http_proxy_stats`.
//!
//! The C base `snort::Module` IS landed (framework/module.rs Module +
//! ModuleVirt), so this module rides the composition seat: a `base:
//! Module` field (the row-81 dce_http_server_module.rs / row-76
//! memory_module.rs precedent), NOT trait-for-inheritance.
//!
//! Deviations (ALL structurally forced, each mirroring the row-81
//! server-module wire row):
//! - cc:45 `reinterpret_cast<PegCount*>(&dce_http_proxy_stats)` has NO
//!   lawful Rust slot (the aliased mutable-pointer posture); the SAME two
//!   counters land as the owned `DceHttpProxyStats::flatten()` array
//!   (the row-81 dce_http_server_module.rs precedent).
//! - h:59 `extern THREAD_LOCAL DceHttpProxyStats dce_http_proxy_stats;`
//!   rides the `thread_local!` face (the row-76 memory_module.rs:195
//!   precedent); the stats struct itself rides as a plain owned seat with
//!   the flatten face, so the module's get_counts leg takes the stats as a
//!   parameter (the caller-threaded seam, the sfdaq_module.rs:415
//!   precedent).
//! - `dce_common.h:44 #define GID_DCE2 133` rides `GID_DCE2: u32 = 133`
//!   (the C integer constant, no enum seat).

use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::Module;

/// h:53-:57 `struct DceHttpProxyStats` — the TWO PegCount fields in the
/// load-bearing C order (the get_counts reinterpret_cast walks them in
/// peg-name order; the row-81 field-order law).
#[derive(Clone, Copy, Debug, Default)]
pub struct DceHttpProxyStats
{
    pub http_proxy_sessions: PegCount,       // h:55
    pub http_proxy_session_failures: PegCount, // h:56
}

impl DceHttpProxyStats
{
    /// the flattened PegCount array the C `reinterpret_cast<PegCount*>`
    /// reads (the row-81 dce_http_server_module.rs flatten precedent —
    /// the aliased mutable-pointer posture has NO lawful Rust slot, so
    /// the SAME 2 counters land as an owned flattened array; the C
    /// pointer-alias leg stays LEFT-OPEN with that wire row, the honest
    /// not-invent face). Field order = the peg-name order.
    pub fn flatten(&self) -> [PegCount; 2] {
        [self.http_proxy_sessions, self.http_proxy_session_failures]
    }
}

/// h:58 `#define DCE_HTTP_PROXY_NAME "dce_http_proxy"`.
pub const DCE_HTTP_PROXY_NAME: &str = "dce_http_proxy";
/// h:59 `#define DCE_HTTP_PROXY_HELP "dce over http inspection - client to/from proxy"`.
pub const DCE_HTTP_PROXY_HELP: &str = "dce over http inspection - client to/from proxy";

/// cc:27-:32 `static const PegInfo dce_http_proxy_pegs[]` — TWO counter
/// rows + the `{ CountType::END, nullptr, nullptr }` terminator (cc:31).
/// The names and help strings ride VERBATIM from the C source; the
/// ordinal order is load-bearing (the peg-table law).
pub static DCE_HTTP_PROXY_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "http_proxy_sessions", help: "successful http proxy sessions" },
    PegInfo { peg_type: CountType::Sum, name: "http_proxy_session_failures", help: "failed http proxy sessions" },
];

/// The DCE-RPC-over-HTTP proxy module seat (ground
/// `class DceHttpProxyModule`, dce_http_proxy_module.h:26-:48). The C
/// base `snort::Module` IS landed, so the struct rides the composition
/// seat: a `base: Module` field (the row-81 dce_http_server_module.rs
/// precedent), NOT trait-for-inheritance.
pub struct DceHttpProxyModule
{
    /// the landed `Module` base (framework/module.rs:309).
    pub base: Module,
}

impl DceHttpProxyModule
{
    /// cc:34-:36 `DceHttpProxyModule() : Module(DCE_HTTP_PROXY_NAME,
    /// DCE_HTTP_PROXY_HELP)` — the two-arg Module ctor face
    /// (module.rs:309 `Module::new(name, help)`).
    pub fn new() -> DceHttpProxyModule {
        DceHttpProxyModule {
            base: Module::new(DCE_HTTP_PROXY_NAME, DCE_HTTP_PROXY_HELP),
        }
    }

    /// h:30-:33 `unsigned get_gid() const override { return GID_DCE2; }`.
    pub fn get_gid() -> u32 {
        crate::service_inspectors::dce_rpc::dce_http_server_module::GID_DCE2
    }

    /// cc:38-:41 `const PegInfo* get_pegs() const { return
    /// dce_http_proxy_pegs; }`.
    pub fn get_pegs() -> &'static [PegInfo] {
        &DCE_HTTP_PROXY_PEGS
    }

    /// cc:43-:46 `PegCount* get_counts() const { return
    /// reinterpret_cast<PegCount*>(&dce_http_proxy_stats); }` — the
    /// reinterpret lands as the owned flattened array
    /// (DceHttpProxyStats::flatten, the row-81 precedent — the
    /// aliased-pointer posture has NO lawful Rust slot, cited deviation).
    pub fn get_counts(stats: &DceHttpProxyStats) -> [PegCount; 2] {
        stats.flatten()
    }

    /// h:40 `Usage get_usage() const override { return INSPECT; }` — the
    /// ordinal face rides the landed codecs/codec_module.rs:276
    /// C_USAGE_INSPECT home (ZERO re-author; the row-81 precedent).
    pub fn get_usage() -> u32 {
        crate::codecs::codec_module::C_USAGE_INSPECT
    }

    /// h:43 `bool is_bindable() const override { return true; }`.
    pub fn is_bindable() -> bool {
        true
    }
}

impl Default for DceHttpProxyModule {
    fn default() -> Self {
        DceHttpProxyModule::new() // the C default-ctor face (clippy new_without_default honest)
    }
}