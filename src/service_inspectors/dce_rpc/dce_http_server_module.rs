//! The CIP-over-HTTP DCE-RPC SERVER module seat (row 81, the first
//! `dce_rpc/` sub-chapter under `service_inspectors/`).
//!
//! Ground pair re-measured 2026-12-08 @ fe29cbe7403a:
//! * `service_inspectors/dce_rpc/dce_http_server_module.cc` 46 L / 1733 B
//!   md5 `1527ae8d6fd18b5ca4414d1bf863be25`
//! * `service_inspectors/dce_rpc/dce_http_server_module.h` 60 L / 1913 B
//!   md5 `175f5ec10163f25beadfc536b07f72a4`
//!
//! C names VERBATIM (misc9 :461 law): `DceHttpServerModule`,
//! `DceHttpServerStats`, `DCE_HTTP_SERVER_NAME`, `DCE_HTTP_SERVER_HELP`,
//! `dce_http_server_pegs`, `dce_http_server_stats`.
//!
//! The C base `snort::Module` IS landed (framework/module.rs Module +
//! ModuleVirt), so this module rides the composition seat: a `base:
//! Module` field (the row-76 memory_module.rs:203-:218 precedent), NOT
//! trait-for-inheritance.
//!
//! Deviations (ALL structurally forced):
//! - cc:42 `reinterpret_cast<PegCount*>(&dce_http_server_stats)` has NO
//!   lawful Rust slot (the aliased mutable-pointer posture); the SAME two
//!   counters land as the owned `DceHttpServerStats::flatten()` array
//!   (the row-76 memory_module.rs:282-:288 precedent).
//! - h:56 `extern THREAD_LOCAL DceHttpServerStats dce_http_server_stats;`
//!   rides the `thread_local!` face (the row-76 memory_module.rs:195
//!   precedent).
//! - `dce_common.h:44 #define GID_DCE2 133` rides `GID_DCE2: u32 = 133`
//!   (the C integer constant, no enum seat).

use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::Module;

/// h:51-:55 `struct DceHttpServerStats` — the TWO PegCount fields in the
/// load-bearing C order (the get_counts reinterpret_cast walks them in
/// peg-name order; the row-76 memory_module.rs:55 field-order law).
#[derive(Clone, Copy, Debug, Default)]
pub struct DceHttpServerStats
{
    pub http_server_sessions: PegCount,       // h:53
    pub http_server_session_failures: PegCount, // h:54
}

impl DceHttpServerStats
{
    /// the flattened PegCount array the C `reinterpret_cast<PegCount*>`
    /// reads (the row-76 memory_module.rs:87-:118 flatten precedent — the
    /// aliased mutable-pointer posture has NO lawful Rust slot, so the
    /// SAME 2 counters land as an owned flattened array; the C
    /// pointer-alias leg stays LEFT-OPEN with that wire row, the honest
    /// not-invent face). Field order = the peg-name order.
    pub fn flatten(&self) -> [PegCount; 2] {
        [self.http_server_sessions, self.http_server_session_failures]
    }
}

/// h:58 `#define DCE_HTTP_SERVER_NAME "dce_http_server"`.
pub const DCE_HTTP_SERVER_NAME: &str = "dce_http_server";
/// h:59 `#define DCE_HTTP_SERVER_HELP "dce over http inspection - proxy to/from server"`.
pub const DCE_HTTP_SERVER_HELP: &str = "dce over http inspection - proxy to/from server";
/// dce_common.h:44 `#define GID_DCE2 133`.
pub const GID_DCE2: u32 = 133;

/// cc:25-:30 `static const PegInfo dce_http_server_pegs[]` — TWO counter
/// rows + the `{ CountType::END, nullptr, nullptr }` terminator (cc:29).
/// The names and help strings ride VERBATIM from the C source; the
/// ordinal order is load-bearing (the peg-table law).
pub static DCE_HTTP_SERVER_PEGS: [PegInfo; 2] = [
    PegInfo { peg_type: CountType::Sum, name: "http_server_sessions", help: "successful http server sessions" },
    PegInfo { peg_type: CountType::Sum, name: "http_server_session_failures", help: "failed http server sessions" },
];

/// The DCE-RPC-over-HTTP server module seat (ground
/// `class DceHttpServerModule`, dce_http_server_module.h:26-:48). The C
/// base `snort::Module` IS landed, so the struct rides the composition
/// seat: a `base: Module` field (the row-76 memory_module.rs:203-:218
/// precedent), NOT trait-for-inheritance.
pub struct DceHttpServerModule
{
    /// the landed `Module` base (framework/module.rs:309).
    pub base: Module,
}

impl DceHttpServerModule
{
    /// cc:32-:34 `DceHttpServerModule() : Module(DCE_HTTP_SERVER_NAME,
    /// DCE_HTTP_SERVER_HELP)` — the two-arg Module ctor face
    /// (module.rs:309 `Module::new(name, help)`).
    pub fn new() -> DceHttpServerModule {
        DceHttpServerModule {
            base: Module::new(DCE_HTTP_SERVER_NAME, DCE_HTTP_SERVER_HELP),
        }
    }

    /// h:30-:33 `unsigned get_gid() const override { return GID_DCE2; }`.
    pub fn get_gid() -> u32 {
        GID_DCE2
    }

    /// cc:36-:39 `const PegInfo* get_pegs() const { return
    /// dce_http_server_pegs; }`.
    pub fn get_pegs() -> &'static [PegInfo] {
        &DCE_HTTP_SERVER_PEGS
    }

    /// cc:41-:44 `PegCount* get_counts() const { return
    /// reinterpret_cast<PegCount*>(&dce_http_server_stats); }` — the
    /// reinterpret lands as the owned flattened array
    /// (DceHttpServerStats::flatten, the row-76 memory_module.rs:286-:288
    /// precedent — the aliased-pointer posture has NO lawful Rust slot,
    /// cited deviation).
    pub fn get_counts(stats: &DceHttpServerStats) -> [PegCount; 2] {
        stats.flatten()
    }

    /// h:40 `Usage get_usage() const override { return INSPECT; }` — the
    /// ordinal face rides the landed codecs/codec_module.rs:276
    /// C_USAGE_INSPECT home (ZERO re-author; the main/modules.rs:167
    /// "pub const fn faces, NEVER the private C face" law).
    pub fn get_usage() -> u32 {
        crate::codecs::codec_module::C_USAGE_INSPECT
    }

    /// h:43 `bool is_bindable() const override { return true; }`.
    pub fn is_bindable() -> bool {
        true
    }
}
impl Default for DceHttpServerModule {
    fn default() -> Self {
        DceHttpServerModule::new() // the C default-ctor face (clippy new_without_default honest)
    }
}
