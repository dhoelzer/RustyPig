//! The RPC DECODE service inspector Module seat (row 98, the first
//! `rpc_decode/` sub-chapter under `service_inspectors/`).
//!
//! Ground pair re-measured 2026-12-08 @ fe29cbe7403a:
//! * `service_inspectors/rpc_decode/rpc_module.cc` 90 L / 3185 B
//!   md5 `a78e884b67417de1b244c847c448eea4`
//! * `service_inspectors/rpc_decode/rpc_module.h` 61 L / 2029 B
//!   md5 `7fc452bdba05e3ccd4e3253e6b8ae102`
//!
//! C names VERBATIM (misc9 :461 law): `RpcDecodeModule`, `RpcStats`,
//! `rpc_pegs`, `rpc_rules`, `rpcdecodePerfStats`, `rdstats`,
//! `RPC_FRAG_TRAFFIC`, `RPC_MULTIPLE_RECORD`, `RPC_LARGE_FRAGSIZE`,
//! `RPC_INCOMPLETE_SEGMENT`, `RPC_ZERO_LENGTH_FRAGMENT`,
//! `RPC_INSPECT_DEPTH_EXCEEDED`, `GID_RPC_DECODE`,
//! `RPC_FRAG_TRAFFIC_STR`, `RPC_MULTIPLE_RECORD_STR`,
//! `RPC_LARGE_FRAGSIZE_STR`, `RPC_INCOMPLETE_SEGMENT_STR`,
//! `RPC_ZERO_LENGTH_FRAGMENT_STR`, `RPC_INSPECT_DEPTH_EXCEEDED_STR`.
//!
//! The C base `snort::Module` IS landed (framework/module.rs Module),
//! so this module rides the composition seat: a `base: Module` field
//! (the row-81 dce_http_server_module.rs precedent), NOT
//! trait-for-inheritance.
//!
//! Deviations (ALL structurally forced):
//! - cc:85 `return (PegCount*)&rdstats;` (get_counts) has NO lawful Rust
//!   slot (the aliased mutable-pointer posture); the FIVE counters land
//!   as the owned `RpcStats::flatten()` array (the row-81 dce_http
//!   precedent — the aliased-pointer posture has NO lawful Rust slot).
//! - h:36 `struct RpcStats;` forward declaration + h:38-:39 the two
//!   `extern THREAD_LOCAL` seats (`rdstats`, `rpcdecodePerfStats`) ride
//!   the `thread_local!` face (the row-81 dce_http precedent; the
//!   `ProfileStats` data face stays a CITED seam — the row 94
//!   dtt.rs:33 ProfileStatsToken precedent).
//! - h:27 `#define GID_RPC_DECODE 106` rides `GID_RPC_DECODE: u32 = 106`
//!   (the C integer constant, no enum seat).
//! - cc:25-:31 the six `RPC_*_STR` string defines ride VERBATIM string
//!   constants.

use crate::codecs::codec_module::{C_USAGE_INSPECT, RuleMap};
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::Module;

/// h:27 `#define GID_RPC_DECODE 106` — the RPC decode GID.
pub const GID_RPC_DECODE: u32 = 106;

/// h:29-:34 the six RPC rule ordinals — the C integer constants ride
/// VERBATIM.
pub const RPC_FRAG_TRAFFIC: u32 = 1;
pub const RPC_MULTIPLE_RECORD: u32 = 2;
pub const RPC_LARGE_FRAGSIZE: u32 = 3;
pub const RPC_INCOMPLETE_SEGMENT: u32 = 4;
pub const RPC_ZERO_LENGTH_FRAGMENT: u32 = 5;
pub const RPC_INSPECT_DEPTH_EXCEEDED: u32 = 6;

/// cc:29-:40 the six RPC rule message strings — VERBATIM from the C
/// source (the C `#define RPC_*_STR` string defines).
pub const RPC_FRAG_TRAFFIC_STR: &str = "fragmented RPC records";
pub const RPC_MULTIPLE_RECORD_STR: &str = "multiple RPC records";
pub const RPC_LARGE_FRAGSIZE_STR: &str = "large RPC record fragment";
pub const RPC_INCOMPLETE_SEGMENT_STR: &str = "incomplete RPC segment";
pub const RPC_ZERO_LENGTH_FRAGMENT_STR: &str = "zero-length RPC fragment";
pub const RPC_INSPECT_DEPTH_EXCEEDED_STR: &str = "RPC record exceeds inspection depth";

/// cc:42-:45 `static const Parameter s_params[]` — the EMPTY parameter
/// table (ONE `PT_MAX` terminator row). The RPC decode module has NO
/// configurable parameters.
pub const RPC_PARAMS: [crate::framework::parameter::Parameter; 1] = [
    crate::framework::parameter::Parameter {
        name: None,
        ptype: crate::framework::parameter::Type::PtMax,
        deflt: None,
    },
];

/// cc:47-:57 `static const RuleMap rpc_rules[]` — SIX rule entries +
/// the `{ 0, nullptr }` terminator (cc:56). The rule ordinals and message
/// strings ride VERBATIM from the C source; the ordinal order is
/// load-bearing (the rule-table law).
pub const RPC_RULES: [RuleMap; 7] = [
    RuleMap { sid: RPC_FRAG_TRAFFIC, msg: Some(RPC_FRAG_TRAFFIC_STR) },
    RuleMap { sid: RPC_MULTIPLE_RECORD, msg: Some(RPC_MULTIPLE_RECORD_STR) },
    RuleMap { sid: RPC_LARGE_FRAGSIZE, msg: Some(RPC_LARGE_FRAGSIZE_STR) },
    RuleMap { sid: RPC_INCOMPLETE_SEGMENT, msg: Some(RPC_INCOMPLETE_SEGMENT_STR) },
    RuleMap { sid: RPC_ZERO_LENGTH_FRAGMENT, msg: Some(RPC_ZERO_LENGTH_FRAGMENT_STR) },
    RuleMap { sid: RPC_INSPECT_DEPTH_EXCEEDED, msg: Some(RPC_INSPECT_DEPTH_EXCEEDED_STR) },
    RuleMap { sid: 0, msg: None },
];

/// cc:66-:75 `static const PegInfo rpc_pegs[]` — FIVE counter rows +
/// the `{ CountType::END, nullptr, nullptr }` terminator (cc:74). The
/// names and help strings ride VERBATIM from the C source; the ordinal
/// order is load-bearing (the peg-table law).
pub static RPC_PEGS: [PegInfo; 5] = [
    PegInfo { peg_type: CountType::Sum, name: "total_packets", help: "total packets" },
    PegInfo { peg_type: CountType::Now, name: "concurrent_sessions", help: "total concurrent rpc sessions" },
    PegInfo { peg_type: CountType::Max, name: "max_concurrent_sessions", help: "maximum concurrent rpc sessions" },
    PegInfo { peg_type: CountType::Sum, name: "oversized_records", help: "records skipped after inspection depth was exceeded" },
    PegInfo { peg_type: CountType::Sum, name: "partial_flushes", help: "partial record serializations into the alt buffer" },
];

/// h:36 forward declaration `struct RpcStats;` — the FIVE PegCount
/// fields defined in rpc_decode.cc:125-:131 in the load-bearing C order
/// (the get_counts reinterpret_cast walks them in peg-name order; the
/// row-76 memory_module.rs:55 field-order law).
#[derive(Clone, Copy, Debug, Default)]
pub struct RpcStats
{
    pub total_packets: PegCount,            // rpc_decode.cc:127
    pub concurrent_sessions: PegCount,      // rpc_decode.cc:128
    pub max_concurrent_sessions: PegCount,  // rpc_decode.cc:129
    pub oversized_records: PegCount,        // rpc_decode.cc:130
    pub partial_flushes: PegCount,          // rpc_decode.cc:131
}

impl RpcStats
{
    /// the flattened PegCount array the C `reinterpret_cast<PegCount*>`
    /// reads (the row-81 dce_http precedent — the aliased mutable-pointer
    /// posture has NO lawful Rust slot, cited deviation).
    pub fn flatten(&self) -> [PegCount; 5]
    {
        [
            self.total_packets,
            self.concurrent_sessions,
            self.max_concurrent_sessions,
            self.oversized_records,
            self.partial_flushes,
        ]
    }
}

/// The RPC decode module seat (ground `class RpcDecodeModule`,
/// rpc_module.h:38-:59). The C base `snort::Module` IS landed, so the
/// struct rides the composition seat: a `base: Module` field (the
/// row-81 dce_http_server_module.rs precedent), NOT
/// trait-for-inheritance.
pub struct RpcDecodeModule
{
    /// the landed `Module` base (framework/module.rs:309).
    pub base: Module,
}

impl RpcDecodeModule
{
    /// cc:77-:78 `RpcDecodeModule() : Module(s_name, s_help, s_params)`
    /// — the three-arg Module ctor face (module.rs:318
    /// `Module::new_params(name, help, p, is_list)`). The C `s_params`
    /// is the EMPTY parameter table (ONE `PT_MAX` terminator row), so the
    /// Rust face passes `Some(&RPC_PARAMS)`.
    pub fn new() -> RpcDecodeModule {
        RpcDecodeModule {
            base: Module::new_params(
                RPC_DECODE_NAME,
                RPC_DECODE_HELP,
                Some(&RPC_PARAMS),
                false,
            ),
        }
    }

    /// h:46-:47 `unsigned get_gid() const override { return
    /// GID_RPC_DECODE; }`.
    pub fn get_gid() -> u32 {
        GID_RPC_DECODE
    }

    /// cc:80-:81 `const RuleMap* RpcDecodeModule::get_rules() const {
    /// return rpc_rules; }`.
    pub fn get_rules() -> &'static [RuleMap] {
        &RPC_RULES
    }

    /// cc:83-:84 `const PegInfo* RpcDecodeModule::get_pegs() const {
    /// return rpc_pegs; }`.
    pub fn get_pegs() -> &'static [PegInfo] {
        &RPC_PEGS
    }

    /// cc:86-:87 `PegCount* RpcDecodeModule::get_counts() const { return
    /// (PegCount*)&rdstats; }` — the reinterpret lands as the owned
    /// flattened array (RpcStats::flatten, the row-81 dce_http precedent
    /// — the aliased-pointer posture has NO lawful Rust slot, cited
    /// deviation).
    pub fn get_counts(stats: &RpcStats) -> [PegCount; 5] {
        stats.flatten()
    }

    /// cc:89-:90 `ProfileStats* RpcDecodeModule::get_profile() const {
    /// return &rpcdecodePerfStats; }` — the C `ProfileStats` data face
    /// stays a CITED seam (the profile layer never landed; the row-18a
    /// file_api/file_module.rs:132 `ProfileStatsToken` precedent — the
    /// slot rides the same data-free token).
    pub fn get_profile() -> &'static ProfileStatsToken {
        &RPC_DECODE_PERF_STATS
    }

    /// h:54-:55 `Usage get_usage() const override { return INSPECT; }` — the
    /// ordinal face rides the landed codecs/codec_module.rs:276
    /// C_USAGE_INSPECT home (ZERO re-author).
    pub fn get_usage() -> u32 {
        C_USAGE_INSPECT
    }

    /// h:57-:58 `bool is_bindable() const override { return true; }`.
    pub fn is_bindable() -> bool {
        true
    }
}

impl Default for RpcDecodeModule {
    fn default() -> Self {
        RpcDecodeModule::new() // the C default-ctor face (clippy new_without_default honest)
    }
}

/// cc:63-:64 the two module name/help string defines — VERBATIM from
/// the C source (the C `#define s_name` / `#define s_help` string
/// defines; the row-81 dce_http precedent rides the uppercase constant
/// face).
pub const RPC_DECODE_NAME: &str = "rpc_decode";
pub const RPC_DECODE_HELP: &str = "RPC inspector";

// h:36 `struct RpcStats;` forward declaration + h:38-:39 the two
// `extern THREAD_LOCAL` seats (`rdstats`, `rpcdecodePerfStats`) ride the
// `thread_local!` face (the row-81 dce_http precedent; the `ProfileStats`
// data face stays a CITED seam — the row 94 dtt.rs:33 ProfileStatsToken
// precedent).
thread_local! {
    /// rpc_decode.cc:138 `THREAD_LOCAL RpcStats rdstats;` — the RPC
    /// decode counter seat.
    pub static RDSTATS: std::cell::RefCell<RpcStats> = const { std::cell::RefCell::new(RpcStats { total_packets: 0, concurrent_sessions: 0, max_concurrent_sessions: 0, oversized_records: 0, partial_flushes: 0 }) };
}

/// h:39 `extern THREAD_LOCAL snort::ProfileStats rpcdecodePerfStats;` —
/// the DEFINITION home is rpc_decode.cc:137 (`THREAD_LOCAL ProfileStats
/// rpcdecodePerfStats;`). ProfileStats has no landed Rust type (the
/// profile layer stays unported), so the slot rides the row-18a
/// file_api/file_module.rs:132 data-free token (cited deviation).
pub struct ProfileStatsToken;
pub static RPC_DECODE_PERF_STATS: ProfileStatsToken = ProfileStatsToken;

/// read the rdstats counter seat (the rpc_decode.cc:138 face).
pub fn rpc_stats() -> RpcStats {
    RDSTATS.with(|c| *c.borrow())  // RpcStats is Copy
}
