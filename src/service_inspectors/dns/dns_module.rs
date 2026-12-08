//! The DNS service inspector Module seat (row 101, the second face in
//! the `service_inspectors/dns/` sub-chapter after row 72's dns_config).
//!
//! Ground pair re-measured 2026-12-08 @ fe29cbe7403a:
//! * `service_inspectors/dns/dns_module.cc` 102 L / 2914 B
//!   md5 `c2e91ce19783201b45d5ca6c115a6a89`
//! * `service_inspectors/dns/dns_module.h` 94 L / 2751 B
//!   md5 `48cc261d2e5b619cd2fd8005f9a9bfc3`
//!
//! C names VERBATIM (misc9 :461 law): `DnsModule`, `DnsStats`,
//! `dns_peg_names`, `dnsstats`, `dnsPerfStats`, `GID_DNS`,
//! `DNS_NAME`, `DNS_HELP`, `DNS_EVENT_OBSOLETE_TYPES`,
//! `DNS_EVENT_EXPERIMENTAL_TYPES`, `DNS_EVENT_RDATA_OVERFLOW`,
//! `DNS_EVENT_OBSOLETE_TYPES_STR`, `DNS_EVENT_EXPERIMENTAL_TYPES_STR`,
//! `DNS_EVENT_RDATA_OVERFLOW_STR`, `s_params`, `dns_rules`.
//!
//! The C base `snort::Module` IS landed (framework/module.rs Module),
//! so this module rides the composition seat: a `base: Module` field
//! (the row-98 rpc_module.rs / row-100 udp_module.rs precedent), NOT
//! trait-for-inheritance.
//!
//! Deviations (ALL structurally forced):
//! - cc:93 `return reinterpret_cast<PegCount*>(&dnsstats);`
//!   (get_counts) has NO lawful Rust slot (the aliased mutable-pointer
//!   posture); the FOURTEEN counters land as the owned `DnsStats::
//!   flatten()` array (the row-98/100 precedent).
//! - h:62-:63 the two `extern` THREAD_LOCAL seats (`dns_peg_names`,
//!   `dnsstats`) ride the `thread_local!` face (the row-98 precedent;
//!   the `dnsstats` DEFINITION home is dns.cc:49, cited LEFT-OPEN).
//! - h:64 `extern THREAD_LOCAL snort::ProfileStats dnsPerfStats;`
//!   (definition dns.cc:48) — ProfileStats has no landed Rust type, so
//!   the slot rides the data-free `ProfileStatsToken` (the row-94
//!   dtt.rs:33 / row-98 rpc_module.rs:239 / row-18a file_module.rs:132
//!   precedent).
//! - h:33 `#define GID_DNS 131` rides `GID_DNS: u32 = 131`.
//! - cc:32-:37 the three `DNS_EVENT_*_STR` string defines ride VERBATIM
//!   string constants.
//! - h:44-:60 `struct DnsStats` folds the FOURTEEN explicit PegCount
//!   fields (NO SESSION_STATS macro here — the struct is already
//!   explicit in the C).
//! - cc:39-:44 `static const Parameter s_params[]` ONE real param
//!   (`publish_response`, PT_BOOL, deflt "false", cc:41) + the
//!   `{ nullptr, PT_MAX, nullptr, nullptr, nullptr }` terminator ->
//!   `DNS_PARAMS: [Parameter; 2]` (the landed Parameter face omits the
//!   help field — the cc:41 help string rides the doc comment).
//! - cc:46-:53 `static const RuleMap dns_rules[]` THREE rule entries +
//!   the `{ 0, nullptr }` terminator -> `DNS_RULES: [RuleMap; 4]`.
//! - cc:66-:70 `~DnsModule() { delete config; }` + h:91 `DnsConfig*
//!   config = nullptr;` ride the `Cell<Option<DnsConfig>>` seat
//!   (row-100 precedent); cc:72-:78 `begin` lazily news a DnsConfig;
//!   cc:80-:88 `set` assigns `publish_response` behind the
//!   `val.is("publish_response")` leg; cc:96-:101 `get_config` moves
//!   the private ptr out (`temp = config; config = nullptr; return
//!   tmp`) -> `Cell::take()`.
//! - the `dns_peg_names` definition (dns.cc:51-:68, FOURTEEN rows +
//!   END terminator) is cited as the fold home; the dns.cc TU itself
//!   stays LEFT-OPEN (a later dns row lands it).

use std::cell::Cell;

use crate::codecs::codec_module::{C_USAGE_INSPECT, RuleMap};
use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type};
use crate::service_inspectors::dns::dns_config::DnsConfig;

/// h:33 `#define GID_DNS 131` — the DNS inspector GID.
pub const GID_DNS: u32 = 131;

/// h:35-:37 the three DNS rule ordinals — the C integer constants ride
/// VERBATIM.
pub const DNS_EVENT_OBSOLETE_TYPES: u32 = 1;
pub const DNS_EVENT_EXPERIMENTAL_TYPES: u32 = 2;
pub const DNS_EVENT_RDATA_OVERFLOW: u32 = 3;

/// cc:32-:37 the three DNS rule message strings — VERBATIM from the C
/// source (the C `#define DNS_EVENT_*_STR` string defines; each spans
/// two C lines via the `\` continuation).
pub const DNS_EVENT_OBSOLETE_TYPES_STR: &str = "obsolete DNS RR types";
pub const DNS_EVENT_EXPERIMENTAL_TYPES_STR: &str = "experimental DNS RR types";
pub const DNS_EVENT_RDATA_OVERFLOW_STR: &str = "DNS client rdata txt overflow";

/// h:39-:40 the two module name/help string defines — VERBATIM.
pub const DNS_NAME: &str = "dns";
pub const DNS_HELP: &str = "dns inspection";

/// cc:39-:44 `static const Parameter s_params[]` — ONE real param
/// (`publish_response`, PT_BOOL, deflt "false", cc:41; the C help
/// string "parse and publish dns responses" rides the doc comment —
/// the landed Parameter face has no help field) + the `{ nullptr,
/// PT_MAX, nullptr, nullptr, nullptr }` terminator (cc:43).
pub const DNS_PARAMS: [Parameter; 2] = [
    Parameter {
        name: Some("publish_response"),
        ptype: Type::PtBool,
        deflt: Some("false"),
    },
    Parameter {
        name: None,
        ptype: Type::PtMax,
        deflt: None,
    },
];

/// cc:46-:53 `static const RuleMap dns_rules[]` — THREE rule entries +
/// the `{ 0, nullptr }` terminator (cc:52). The rule ordinals and
/// message strings ride VERBATIM from the C source; the ordinal order
/// is load-bearing (the rule-table law).
pub const DNS_RULES: [RuleMap; 4] = [
    RuleMap { sid: DNS_EVENT_OBSOLETE_TYPES, msg: Some(DNS_EVENT_OBSOLETE_TYPES_STR) },
    RuleMap { sid: DNS_EVENT_EXPERIMENTAL_TYPES, msg: Some(DNS_EVENT_EXPERIMENTAL_TYPES_STR) },
    RuleMap { sid: DNS_EVENT_RDATA_OVERFLOW, msg: Some(DNS_EVENT_RDATA_OVERFLOW_STR) },
    RuleMap { sid: 0, msg: None },
];

/// dns.cc:51-:68 `const PegInfo dns_peg_names[]` — FOURTEEN counter
/// rows + the `{ CountType::END, nullptr, nullptr }` terminator
/// (dns.cc:67; the terminator row stays OUTSIDE the Rust slice — the
/// row-98/100 peg-table law). Names and help strings ride VERBATIM
/// from the C source; the ordinal order is load-bearing (the
/// get_counts reinterpret walks the DnsStats fields in this order).
pub static DNS_PEGS: [PegInfo; 14] = [
    PegInfo { peg_type: CountType::Sum, name: "packets", help: "total packets processed" },
    PegInfo { peg_type: CountType::Sum, name: "requests", help: "total dns requests" },
    PegInfo { peg_type: CountType::Sum, name: "responses", help: "total dns responses" },
    PegInfo { peg_type: CountType::Sum, name: "dns_over_udp", help: "total dns packets over udp" },
    PegInfo { peg_type: CountType::Sum, name: "dns_over_tcp", help: "total dns packets over tcp" },
    PegInfo { peg_type: CountType::Sum, name: "dns_over_http1", help: "total dns packets over http/1.1" },
    PegInfo { peg_type: CountType::Sum, name: "dns_over_http2", help: "total dns packets over http/2" },
    PegInfo { peg_type: CountType::Sum, name: "dns_over_http3", help: "total dns packets over http/3" },
    PegInfo { peg_type: CountType::Sum, name: "dns_over_quic", help: "total dns packets over quic" },
    PegInfo { peg_type: CountType::Now, name: "concurrent_sessions", help: "total concurrent dns sessions" },
    PegInfo { peg_type: CountType::Max, name: "max_concurrent_sessions", help: "maximum concurrent dns sessions" },
    PegInfo { peg_type: CountType::Sum, name: "aborted_sessions", help: "total dns sessions aborted" },
    PegInfo { peg_type: CountType::Sum, name: "name_len_exceeded", help: "total dns names truncated at limit" },
    PegInfo { peg_type: CountType::Sum, name: "malformed_name_dropped", help: "packets dropped due to domain name exceeding 255-octet limit" },
];

/// h:44-:60 `struct DnsStats` — the FOURTEEN PegCount fields defined
/// in the load-bearing C order (the get_counts reinterpret_cast walks
/// them in peg-name order; the row-76 memory_module.rs:55
/// field-order law).
#[derive(Clone, Copy, Debug, Default)]
pub struct DnsStats
{
    pub packets: PegCount,                  // dns_module.h:46
    pub requests: PegCount,                 // dns_module.h:47
    pub responses: PegCount,                // dns_module.h:48
    pub dns_over_udp: PegCount,             // dns_module.h:49
    pub dns_over_tcp: PegCount,             // dns_module.h:50
    pub dns_over_http1: PegCount,           // dns_module.h:51
    pub dns_over_http2: PegCount,           // dns_module.h:52
    pub dns_over_http3: PegCount,           // dns_module.h:53
    pub dns_over_quic: PegCount,            // dns_module.h:54
    pub concurrent_sessions: PegCount,      // dns_module.h:55
    pub max_concurrent_sessions: PegCount,  // dns_module.h:56
    pub aborted_sessions: PegCount,         // dns_module.h:57
    pub name_len_exceeded: PegCount,        // dns_module.h:58
    pub malformed_name_dropped: PegCount,   // dns_module.h:59
}

impl DnsStats
{
    /// the flattened PegCount array the C `reinterpret_cast<PegCount*>`
    /// reads (the row-98/100 precedent — the aliased mutable-pointer
    /// posture has NO lawful Rust slot, cited deviation).
    pub fn flatten(&self) -> [PegCount; 14]
    {
        [
            self.packets,
            self.requests,
            self.responses,
            self.dns_over_udp,
            self.dns_over_tcp,
            self.dns_over_http1,
            self.dns_over_http2,
            self.dns_over_http3,
            self.dns_over_quic,
            self.concurrent_sessions,
            self.max_concurrent_sessions,
            self.aborted_sessions,
            self.name_len_exceeded,
            self.malformed_name_dropped,
        ]
    }
}

/// The DNS module seat (ground `class DnsModule`, dns_module.h:66-:92).
/// The C base `snort::Module` IS landed, so the struct rides the
/// composition seat: a `base: Module` field (the row-98/100 precedent),
/// NOT trait-for-inheritance. The C `config` private ptr (h:91,
/// `= nullptr`) rides the Cell seat.
pub struct DnsModule
{
    /// the landed `Module` base (framework/module.rs:309).
    pub base: Module,
    /// h:91 `DnsConfig* config = nullptr;` — the lazy config seat.
    config: Cell<Option<DnsConfig>>,
}

impl DnsModule
{
    /// cc:59-:60 `DnsModule::DnsModule() : Module(DNS_NAME, DNS_HELP,
    /// s_params)` — the three-arg Module ctor face (module.rs:318
    /// `Module::new_params(name, help, p, is_list)`). The C `s_params`
    /// is the ONE-param + terminator table, so the Rust face passes
    /// `Some(&DNS_PARAMS)`.
    pub fn new() -> DnsModule {
        DnsModule {
            base: Module::new_params(DNS_NAME, DNS_HELP, Some(&DNS_PARAMS), false),
            config: Cell::new(None),
        }
    }

    /// the C IS-A composition seat accessor (the row-100
    /// `StreamUdpModule::base` precedent — the field is kept for the
    /// inheritance face, never dead).
    pub fn base(&self) -> &Module {
        &self.base
    }

    /// h:62-:64 `~DnsModule() { delete config; }` — the Rust drop
    /// frees the seat; the C dtor face has no Rust counterpart beyond
    /// the Cell going out of scope (cited in KD).
    ///
    /// cc:96-:101 `const DnsConfig* DnsModule::get_config() { temp =
    /// config; config = nullptr; return tmp; }` — the move-out face.
    pub fn get_config(&self) -> Option<DnsConfig> {
        self.config.take()
    }

    /// h:72-:78 `bool DnsModule::begin(const char*, int, SnortConfig*)
    /// { if (!config) config = new DnsConfig; return true; }` — the
    /// lazy `config = new DnsConfig` leg.
    pub fn begin(&self, _name: &str, _idx: i32) -> bool {
        if self.config.take().is_none() {
            self.config.set(Some(DnsConfig::default()));
        }
        true
    }

    /// h:73 / cc:80-:88 `bool DnsModule::set(const char*,
    /// snort::Value&, snort::SnortConfig*)` — the
    /// `if (val.is("publish_response"))` leg + the `publish_response`
    /// assign (cc:82-:85). The C `val.get_bool()` rides the landed
    /// `Value::get_bool` (framework/value.rs:196).
    pub fn set(&self, _name: &str, v: &crate::framework::value::Value) -> bool {
        if v.is("publish_response") {
            match self.config.take() {
                Some(mut c) => {
                    c.publish_response = v.get_bool();
                    self.config.set(Some(c));
                }
                None => return false, // the C set() on a null config is UB; the Rust seat returns false (the row-100 udp_module.rs precedent)
            }
        }
        true
    }

    /// cc:89-:90 `const RuleMap* DnsModule::get_rules() const { return
    /// dns_rules; }`.
    pub fn get_rules(&self) -> &'static [RuleMap] {
        &DNS_RULES
    }

    /// cc:91-:92 `const PegInfo* DnsModule::get_pegs() const { return
    /// dns_peg_names; }`.
    pub fn get_pegs(&self) -> &'static [PegInfo] {
        &DNS_PEGS
    }

    /// cc:93-:94 `PegCount* DnsModule::get_counts() const { return
    /// reinterpret_cast<PegCount*>(&dnsstats); }` — the reinterpret
    /// lands as the owned flattened array (DnsStats::flatten, the
    /// row-98/100 precedent — the aliased-pointer posture has NO lawful
    /// Rust slot, cited deviation).
    pub fn get_counts(&self) -> [PegCount; 14] {
        DNSSTATS.with(|c| c.borrow().flatten())
    }

    /// cc:95-:96 `ProfileStats* DnsModule::get_profile() const { return
    /// &dnsPerfStats; }` — the C `ProfileStats` data face stays a
    /// CITED seam (the profile layer never landed; the row-18a
    /// file_module.rs:132 `ProfileStatsToken` precedent — the slot
    /// rides the same data-free token).
    pub fn get_profile(&self) -> ProfileStatsToken {
        let _ = &DNS_PERF_STATS; // the static perf-stats seat (dns.cc:48 face)
        ProfileStatsToken
    }

    /// h:75-:76 `unsigned get_gid() const override { return GID_DNS; }`.
    pub fn get_gid(&self) -> u32 {
        GID_DNS
    }

    /// h:84-:85 `Usage get_usage() const override { return INSPECT; }`
    /// — the ordinal face rides the landed codecs/codec_module.rs:276
    /// C_USAGE_INSPECT home (ZERO re-author).
    pub fn get_usage(&self) -> u32 {
        C_USAGE_INSPECT
    }

    /// h:87-:88 `bool is_bindable() const override { return true; }`.
    pub fn is_bindable(&self) -> bool {
        true
    }
}

impl Default for DnsModule {
    fn default() -> Self {
        DnsModule::new() // the C default-ctor face (clippy new_without_default honest)
    }
}

// h:63 `extern THREAD_LOCAL DnsStats dnsstats;` — the DEFINITION home
// is dns.cc:49 (`THREAD_LOCAL DnsStats dnsstats;`), cited LEFT-OPEN.
// The data-free token seat for the profile face (dns.cc:48) rides the
// row-98 rpc_module.rs:239 precedent.
thread_local! {
    /// dns.cc:49 `THREAD_LOCAL DnsStats dnsstats;` — the DNS counter
    /// seat.
    pub static DNSSTATS: std::cell::RefCell<DnsStats> = const { std::cell::RefCell::new(DnsStats { packets: 0, requests: 0, responses: 0, dns_over_udp: 0, dns_over_tcp: 0, dns_over_http1: 0, dns_over_http2: 0, dns_over_http3: 0, dns_over_quic: 0, concurrent_sessions: 0, max_concurrent_sessions: 0, aborted_sessions: 0, name_len_exceeded: 0, malformed_name_dropped: 0 }) };
}

/// h:64 `extern THREAD_LOCAL snort::ProfileStats dnsPerfStats;` — the
/// DEFINITION home is dns.cc:48 (`THREAD_LOCAL ProfileStats
/// dnsPerfStats;`). ProfileStats has no landed Rust type (the profile
/// layer stays unported), so the slot rides the row-18a
/// file_api/file_module.rs:132 data-free token (cited deviation).
pub struct ProfileStatsToken;
pub static DNS_PERF_STATS: ProfileStatsToken = ProfileStatsToken;

/// read the dnsstats counter seat (the dns.cc:49 face).
pub fn dns_stats() -> DnsStats {
    DNSSTATS.with(|c| *c.borrow()) // DnsStats is Copy
}