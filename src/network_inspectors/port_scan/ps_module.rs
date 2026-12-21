//! network_inspectors/port_scan/ps_module.h — the port_scan module
//! wall-free data faces (port_scan campaign unit 1; ground:
//! /opt/data/snort3-src/src/network_inspectors/port_scan/ps_module.h,
//! 202 L / 6724 B + the rule table at ps_module.cc :147-:182). The
//! registration body (the `ps_module` Module, `init()`, `get_params()`,
//! `ps_init`, `ps_free`, `ps_reload`) is DEFERRED with the port_scan row:
//! it needs the Parameter framework wiring, IPSET, PortscanConfig and the
//! Module registration face — none of which ride this unit.
//!
//! This unit lands the WALL-FREE DATA faces only (the perf_module.rs
//! / perf_pegs.rs wall-free-first posture):
//! - `PS_NAME` / `PS_HELP` (h :34-:35) — the module name/help strings.
//! - `GID_PORT_SCAN` (h :41) — the detector GID.
//! - the 27 `PSNG_*` signal ids (h :43-:73) and the 27 `PSNG_*_STR`
//!   message strings (h :79-:136) — verbatim.
//! - `PORT_SCAN_RULES` — the C `static const RuleMap port_scan_rules[]`
//!   (cc :147-:182): 27 entries (sid = PSNG id, msg = PSNG_STR string) +
//!   the `{ 0, nullptr }` terminator, in the C order.
//!
//! The `spstats` THREAD_LOCAL seat (h :166), the `PortscanConfig`
//! struct (h :168-:199), `PsTrack`, the Module struct (h :150-:164) and
//! the RuleMap alias (h :146, rides the landed codec_module.rs RuleMap
//! :253) are DEFERRED with the port_scan row.

use crate::codecs::codec_module::RuleMap;
use super::ipobj::{ipset_new, ipset_parse};

/// h :34 `#define PS_NAME "port_scan"`
pub const PS_NAME: &str = "port_scan";

/// h :35 `#define PS_HELP "detect various ip, icmp, tcp, and udp port or protocol scans"`
pub const PS_HELP: &str = "detect various ip, icmp, tcp, and udp port or protocol scans";

/// h :41 `#define GID_PORT_SCAN 122`
pub const GID_PORT_SCAN: u32 = 122;

// h :43-:73 — the 27 PSNG_* signal ids (1..27), verbatim.
pub mod psng {
    /// h :43-:73 `#define PSNG_TCP_PORTSCAN 1`
    pub const PSNG_TCP_PORTSCAN: u32 = 1;
    /// h :43-:73 `#define PSNG_TCP_DECOY_PORTSCAN 2`
    pub const PSNG_TCP_DECOY_PORTSCAN: u32 = 2;
    /// h :43-:73 `#define PSNG_TCP_PORTSWEEP 3`
    pub const PSNG_TCP_PORTSWEEP: u32 = 3;
    /// h :43-:73 `#define PSNG_TCP_DISTRIBUTED_PORTSCAN 4`
    pub const PSNG_TCP_DISTRIBUTED_PORTSCAN: u32 = 4;
    /// h :43-:73 `#define PSNG_TCP_FILTERED_PORTSCAN 5`
    pub const PSNG_TCP_FILTERED_PORTSCAN: u32 = 5;
    /// h :43-:73 `#define PSNG_TCP_FILTERED_DECOY_PORTSCAN 6`
    pub const PSNG_TCP_FILTERED_DECOY_PORTSCAN: u32 = 6;
    /// h :43-:73 `#define PSNG_TCP_PORTSWEEP_FILTERED 7`
    pub const PSNG_TCP_PORTSWEEP_FILTERED: u32 = 7;
    /// h :43-:73 `#define PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN 8`
    pub const PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN: u32 = 8;
    /// h :43-:73 `#define PSNG_IP_PORTSCAN 9`
    pub const PSNG_IP_PORTSCAN: u32 = 9;
    /// h :43-:73 `#define PSNG_IP_DECOY_PORTSCAN 10`
    pub const PSNG_IP_DECOY_PORTSCAN: u32 = 10;
    /// h :43-:73 `#define PSNG_IP_PORTSWEEP 11`
    pub const PSNG_IP_PORTSWEEP: u32 = 11;
    /// h :43-:73 `#define PSNG_IP_DISTRIBUTED_PORTSCAN 12`
    pub const PSNG_IP_DISTRIBUTED_PORTSCAN: u32 = 12;
    /// h :43-:73 `#define PSNG_IP_FILTERED_PORTSCAN 13`
    pub const PSNG_IP_FILTERED_PORTSCAN: u32 = 13;
    /// h :43-:73 `#define PSNG_IP_FILTERED_DECOY_PORTSCAN 14`
    pub const PSNG_IP_FILTERED_DECOY_PORTSCAN: u32 = 14;
    /// h :43-:73 `#define PSNG_IP_PORTSWEEP_FILTERED 15`
    pub const PSNG_IP_PORTSWEEP_FILTERED: u32 = 15;
    /// h :43-:73 `#define PSNG_IP_FILTERED_DISTRIBUTED_PORTSCAN 16`
    pub const PSNG_IP_FILTERED_DISTRIBUTED_PORTSCAN: u32 = 16;
    /// h :43-:73 `#define PSNG_UDP_PORTSCAN 17`
    pub const PSNG_UDP_PORTSCAN: u32 = 17;
    /// h :43-:73 `#define PSNG_UDP_DECOY_PORTSCAN 18`
    pub const PSNG_UDP_DECOY_PORTSCAN: u32 = 18;
    /// h :43-:73 `#define PSNG_UDP_PORTSWEEP 19`
    pub const PSNG_UDP_PORTSWEEP: u32 = 19;
    /// h :43-:73 `#define PSNG_UDP_DISTRIBUTED_PORTSCAN 20`
    pub const PSNG_UDP_DISTRIBUTED_PORTSCAN: u32 = 20;
    /// h :43-:73 `#define PSNG_UDP_FILTERED_PORTSCAN 21`
    pub const PSNG_UDP_FILTERED_PORTSCAN: u32 = 21;
    /// h :43-:73 `#define PSNG_UDP_FILTERED_DECOY_PORTSCAN 22`
    pub const PSNG_UDP_FILTERED_DECOY_PORTSCAN: u32 = 22;
    /// h :43-:73 `#define PSNG_UDP_PORTSWEEP_FILTERED 23`
    pub const PSNG_UDP_PORTSWEEP_FILTERED: u32 = 23;
    /// h :43-:73 `#define PSNG_UDP_FILTERED_DISTRIBUTED_PORTSCAN 24`
    pub const PSNG_UDP_FILTERED_DISTRIBUTED_PORTSCAN: u32 = 24;
    /// h :43-:73 `#define PSNG_ICMP_PORTSWEEP 25`
    pub const PSNG_ICMP_PORTSWEEP: u32 = 25;
    /// h :43-:73 `#define PSNG_ICMP_PORTSWEEP_FILTERED 26`
    pub const PSNG_ICMP_PORTSWEEP_FILTERED: u32 = 26;
    /// h :43-:73 `#define PSNG_OPEN_PORT 27`
    pub const PSNG_OPEN_PORT: u32 = 27;
}

// h :79-:136 — the 27 PSNG_*_STR message strings, verbatim.
pub mod psng_str {
    /// h :79-:136 `#define PSNG_TCP_PORTSCAN_STR`
    pub const PSNG_TCP_PORTSCAN_STR: &str = "TCP portscan";
    /// h :79-:136 `#define PSNG_TCP_DECOY_PORTSCAN_STR`
    pub const PSNG_TCP_DECOY_PORTSCAN_STR: &str = "TCP decoy portscan";
    /// h :79-:136 `#define PSNG_TCP_PORTSWEEP_STR`
    pub const PSNG_TCP_PORTSWEEP_STR: &str = "TCP portsweep";
    /// h :79-:136 `#define PSNG_TCP_DISTRIBUTED_PORTSCAN_STR`
    pub const PSNG_TCP_DISTRIBUTED_PORTSCAN_STR: &str = "TCP distributed portscan";
    /// h :79-:136 `#define PSNG_TCP_FILTERED_PORTSCAN_STR`
    pub const PSNG_TCP_FILTERED_PORTSCAN_STR: &str = "TCP filtered portscan";
    /// h :79-:136 `#define PSNG_TCP_FILTERED_DECOY_PORTSCAN_STR`
    pub const PSNG_TCP_FILTERED_DECOY_PORTSCAN_STR: &str = "TCP filtered decoy portscan";
    /// h :79-:136 `#define PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN_STR`
    pub const PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN_STR: &str = "TCP filtered distributed portscan";
    /// h :79-:136 `#define PSNG_TCP_PORTSWEEP_FILTERED_STR`
    pub const PSNG_TCP_PORTSWEEP_FILTERED_STR: &str = "TCP filtered portsweep";
    /// h :79-:136 `#define PSNG_IP_PORTSCAN_STR`
    pub const PSNG_IP_PORTSCAN_STR: &str = "IP protocol scan";
    /// h :79-:136 `#define PSNG_IP_DECOY_PORTSCAN_STR`
    pub const PSNG_IP_DECOY_PORTSCAN_STR: &str = "IP decoy protocol scan";
    /// h :79-:136 `#define PSNG_IP_PORTSWEEP_STR`
    pub const PSNG_IP_PORTSWEEP_STR: &str = "IP protocol sweep";
    /// h :79-:136 `#define PSNG_IP_DISTRIBUTED_PORTSCAN_STR`
    pub const PSNG_IP_DISTRIBUTED_PORTSCAN_STR: &str = "IP distributed protocol scan";
    /// h :79-:136 `#define PSNG_IP_FILTERED_PORTSCAN_STR`
    pub const PSNG_IP_FILTERED_PORTSCAN_STR: &str = "IP filtered protocol scan";
    /// h :79-:136 `#define PSNG_IP_FILTERED_DECOY_PORTSCAN_STR`
    pub const PSNG_IP_FILTERED_DECOY_PORTSCAN_STR: &str = "IP filtered decoy protocol scan";
    /// h :79-:136 `#define PSNG_IP_FILTERED_DISTRIBUTED_PORTSCAN_STR`
    pub const PSNG_IP_FILTERED_DISTRIBUTED_PORTSCAN_STR: &str = "IP filtered distributed protocol scan";
    /// h :79-:136 `#define PSNG_IP_PORTSWEEP_FILTERED_STR`
    pub const PSNG_IP_PORTSWEEP_FILTERED_STR: &str = "IP filtered protocol sweep";
    /// h :79-:136 `#define PSNG_UDP_PORTSCAN_STR`
    pub const PSNG_UDP_PORTSCAN_STR: &str = "UDP portscan";
    /// h :79-:136 `#define PSNG_UDP_DECOY_PORTSCAN_STR`
    pub const PSNG_UDP_DECOY_PORTSCAN_STR: &str = "UDP decoy portscan";
    /// h :79-:136 `#define PSNG_UDP_PORTSWEEP_STR`
    pub const PSNG_UDP_PORTSWEEP_STR: &str = "UDP portsweep";
    /// h :79-:136 `#define PSNG_UDP_DISTRIBUTED_PORTSCAN_STR`
    pub const PSNG_UDP_DISTRIBUTED_PORTSCAN_STR: &str = "UDP distributed portscan";
    /// h :79-:136 `#define PSNG_UDP_FILTERED_PORTSCAN_STR`
    pub const PSNG_UDP_FILTERED_PORTSCAN_STR: &str = "UDP filtered portscan";
    /// h :79-:136 `#define PSNG_UDP_FILTERED_DECOY_PORTSCAN_STR`
    pub const PSNG_UDP_FILTERED_DECOY_PORTSCAN_STR: &str = "UDP filtered decoy portscan";
    /// h :79-:136 `#define PSNG_UDP_FILTERED_DISTRIBUTED_PORTSCAN_STR`
    pub const PSNG_UDP_FILTERED_DISTRIBUTED_PORTSCAN_STR: &str = "UDP filtered distributed portscan";
    /// h :79-:136 `#define PSNG_UDP_PORTSWEEP_FILTERED_STR`
    pub const PSNG_UDP_PORTSWEEP_FILTERED_STR: &str = "UDP filtered portsweep";
    /// h :79-:136 `#define PSNG_ICMP_PORTSWEEP_STR`
    pub const PSNG_ICMP_PORTSWEEP_STR: &str = "ICMP sweep";
    /// h :79-:136 `#define PSNG_ICMP_PORTSWEEP_FILTERED_STR`
    pub const PSNG_ICMP_PORTSWEEP_FILTERED_STR: &str = "ICMP filtered sweep";
    /// h :79-:136 `#define PSNG_OPEN_PORT_STR`
    pub const PSNG_OPEN_PORT_STR: &str = "open port";
}

// cc :147-:182 `static const RuleMap port_scan_rules[]` — 27 entries
// (sid = PSNG id, msg = PSNG_STR string) + { 0, nullptr } terminator, C order.
pub static PORT_SCAN_RULES: [RuleMap; 28] = [
    RuleMap { sid: psng::PSNG_TCP_PORTSCAN, msg: Some(psng_str::PSNG_TCP_PORTSCAN_STR) },  // cc PSNG_TCP_PORTSCAN
    RuleMap { sid: psng::PSNG_TCP_DECOY_PORTSCAN, msg: Some(psng_str::PSNG_TCP_DECOY_PORTSCAN_STR) },  // cc PSNG_TCP_DECOY_PORTSCAN
    RuleMap { sid: psng::PSNG_TCP_PORTSWEEP, msg: Some(psng_str::PSNG_TCP_PORTSWEEP_STR) },  // cc PSNG_TCP_PORTSWEEP
    RuleMap { sid: psng::PSNG_TCP_DISTRIBUTED_PORTSCAN, msg: Some(psng_str::PSNG_TCP_DISTRIBUTED_PORTSCAN_STR) },  // cc PSNG_TCP_DISTRIBUTED_PORTSCAN
    RuleMap { sid: psng::PSNG_TCP_FILTERED_PORTSCAN, msg: Some(psng_str::PSNG_TCP_FILTERED_PORTSCAN_STR) },  // cc PSNG_TCP_FILTERED_PORTSCAN
    RuleMap { sid: psng::PSNG_TCP_FILTERED_DECOY_PORTSCAN, msg: Some(psng_str::PSNG_TCP_FILTERED_DECOY_PORTSCAN_STR) },  // cc PSNG_TCP_FILTERED_DECOY_PORTSCAN
    RuleMap { sid: psng::PSNG_TCP_PORTSWEEP_FILTERED, msg: Some(psng_str::PSNG_TCP_PORTSWEEP_FILTERED_STR) },  // cc PSNG_TCP_PORTSWEEP_FILTERED
    RuleMap { sid: psng::PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN, msg: Some(psng_str::PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN_STR) },  // cc PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN
    RuleMap { sid: psng::PSNG_IP_PORTSCAN, msg: Some(psng_str::PSNG_IP_PORTSCAN_STR) },  // cc PSNG_IP_PORTSCAN
    RuleMap { sid: psng::PSNG_IP_DECOY_PORTSCAN, msg: Some(psng_str::PSNG_IP_DECOY_PORTSCAN_STR) },  // cc PSNG_IP_DECOY_PORTSCAN
    RuleMap { sid: psng::PSNG_IP_PORTSWEEP, msg: Some(psng_str::PSNG_IP_PORTSWEEP_STR) },  // cc PSNG_IP_PORTSWEEP
    RuleMap { sid: psng::PSNG_IP_DISTRIBUTED_PORTSCAN, msg: Some(psng_str::PSNG_IP_DISTRIBUTED_PORTSCAN_STR) },  // cc PSNG_IP_DISTRIBUTED_PORTSCAN
    RuleMap { sid: psng::PSNG_IP_FILTERED_PORTSCAN, msg: Some(psng_str::PSNG_IP_FILTERED_PORTSCAN_STR) },  // cc PSNG_IP_FILTERED_PORTSCAN
    RuleMap { sid: psng::PSNG_IP_FILTERED_DECOY_PORTSCAN, msg: Some(psng_str::PSNG_IP_FILTERED_DECOY_PORTSCAN_STR) },  // cc PSNG_IP_FILTERED_DECOY_PORTSCAN
    RuleMap { sid: psng::PSNG_IP_PORTSWEEP_FILTERED, msg: Some(psng_str::PSNG_IP_PORTSWEEP_FILTERED_STR) },  // cc PSNG_IP_PORTSWEEP_FILTERED
    RuleMap { sid: psng::PSNG_IP_FILTERED_DISTRIBUTED_PORTSCAN, msg: Some(psng_str::PSNG_IP_FILTERED_DISTRIBUTED_PORTSCAN_STR) },  // cc PSNG_IP_FILTERED_DISTRIBUTED_PORTSCAN
    RuleMap { sid: psng::PSNG_UDP_PORTSCAN, msg: Some(psng_str::PSNG_UDP_PORTSCAN_STR) },  // cc PSNG_UDP_PORTSCAN
    RuleMap { sid: psng::PSNG_UDP_DECOY_PORTSCAN, msg: Some(psng_str::PSNG_UDP_DECOY_PORTSCAN_STR) },  // cc PSNG_UDP_DECOY_PORTSCAN
    RuleMap { sid: psng::PSNG_UDP_PORTSWEEP, msg: Some(psng_str::PSNG_UDP_PORTSWEEP_STR) },  // cc PSNG_UDP_PORTSWEEP
    RuleMap { sid: psng::PSNG_UDP_DISTRIBUTED_PORTSCAN, msg: Some(psng_str::PSNG_UDP_DISTRIBUTED_PORTSCAN_STR) },  // cc PSNG_UDP_DISTRIBUTED_PORTSCAN
    RuleMap { sid: psng::PSNG_UDP_FILTERED_PORTSCAN, msg: Some(psng_str::PSNG_UDP_FILTERED_PORTSCAN_STR) },  // cc PSNG_UDP_FILTERED_PORTSCAN
    RuleMap { sid: psng::PSNG_UDP_FILTERED_DECOY_PORTSCAN, msg: Some(psng_str::PSNG_UDP_FILTERED_DECOY_PORTSCAN_STR) },  // cc PSNG_UDP_FILTERED_DECOY_PORTSCAN
    RuleMap { sid: psng::PSNG_UDP_PORTSWEEP_FILTERED, msg: Some(psng_str::PSNG_UDP_PORTSWEEP_FILTERED_STR) },  // cc PSNG_UDP_PORTSWEEP_FILTERED
    RuleMap { sid: psng::PSNG_UDP_FILTERED_DISTRIBUTED_PORTSCAN, msg: Some(psng_str::PSNG_UDP_FILTERED_DISTRIBUTED_PORTSCAN_STR) },  // cc PSNG_UDP_FILTERED_DISTRIBUTED_PORTSCAN
    RuleMap { sid: psng::PSNG_ICMP_PORTSWEEP, msg: Some(psng_str::PSNG_ICMP_PORTSWEEP_STR) },  // cc PSNG_ICMP_PORTSWEEP
    RuleMap { sid: psng::PSNG_ICMP_PORTSWEEP_FILTERED, msg: Some(psng_str::PSNG_ICMP_PORTSWEEP_FILTERED_STR) },  // cc PSNG_ICMP_PORTSWEEP_FILTERED
    RuleMap { sid: psng::PSNG_OPEN_PORT, msg: Some(psng_str::PSNG_OPEN_PORT_STR) },  // cc PSNG_OPEN_PORT
    RuleMap { sid: 0, msg: None },  // cc :182 { 0, nullptr } terminator
];

// ============================================================================
// port_scan campaign unit 3 — the Parameter tables (ps_module.cc :46-:145).
// Wall-free data faces: the `scan_params` sub-table (cc :46-:61) and the
// `ps_params` module table (cc :63-:145), plus the `protos`/`scan_types`
// PT_MULTI range strings (cc :39-:44). The landed Parameter seat is
// src/framework/parameter.rs (Parameter :36, Type :9).
//
// DEVIATION: the Rust Parameter struct (parameter.rs :36-:40) carries
// only name/ptype/deflt — the ground `range` face (the char* / Parameter*
// / RangeQuery* variant) is OMITTED here ("until the option-validating
// layer needs it", parameter.rs :38-:39). The PT_MULTI protos/scan_types
// range strings and the PT_TABLE sub-table pointers are therefore
// recorded as doc comments, not as table fields.
// ============================================================================

use crate::framework::parameter::{Parameter, Type};

/// cc :40-:41 `#define protos "tcp | udp | icmp | ip | all"` — the PT_MULTI
/// range for the `protos` param (cc :68-:69). The range face is omitted
/// from the landed Parameter (see the DEVIATION note above).
pub const PS_PROTOS_RANGE: &str = "tcp | udp | icmp | ip | all";

/// cc :43-:44 `#define scan_types "portscan | portsweep | decoy_portscan |
/// distributed_portscan | all"` — the PT_MULTI range for the `scan_types`
/// param (cc :71-:72).
pub const PS_SCAN_TYPES_RANGE: &str =
    "portscan | portsweep | decoy_portscan | distributed_portscan | all";

/// cc :46-:61 `static const Parameter scan_params[]` — the per-scan-config
/// sub-table (scans/rejects/nets/ports + the { nullptr, PT_MAX } terminator).
/// DEVIATION: the ground `range` face ("0:65535") is omitted from the
/// landed Parameter (parameter.rs :38-:39).
pub static SCAN_PARAMS: [Parameter; 5] = [
    Parameter { name: Some("scans"), ptype: Type::PtInt, deflt: Some("100") },  // cc :48-:49
    Parameter { name: Some("rejects"), ptype: Type::PtInt, deflt: Some("15") },  // cc :51-:52
    Parameter { name: Some("nets"), ptype: Type::PtInt, deflt: Some("25") },  // cc :54-:55
    Parameter { name: Some("ports"), ptype: Type::PtInt, deflt: Some("25") },  // cc :57-:58
    Parameter { name: None, ptype: Type::PtMax, deflt: None },  // cc :60 terminator
];

/// cc :63-:145 `static const Parameter ps_params[]` — the module table
/// (memcap, protos, scan_types, watch_ip, ignore_scanners, ignore_scanned,
/// alert_all, include_midstream, the 13 PT_TABLE scan configs, the 4
/// PT_INT windows + the { nullptr, PT_MAX } terminator).
/// DEVIATION: the ground `range` face (the char* / scan_params* variant)
/// is omitted from the landed Parameter (parameter.rs :38-:39).
pub static PS_PARAMS: [Parameter; 26] = [
    Parameter { name: Some("memcap"), ptype: Type::PtInt, deflt: Some("10485760") },  // cc :65-:66
    Parameter { name: Some("protos"), ptype: Type::PtMulti, deflt: Some("all") },  // cc :68-:69
    Parameter { name: Some("scan_types"), ptype: Type::PtMulti, deflt: Some("all") },  // cc :71-:72
    Parameter { name: Some("watch_ip"), ptype: Type::PtString, deflt: None },  // cc :74-:75
    Parameter { name: Some("ignore_scanners"), ptype: Type::PtString, deflt: None },  // cc :77-:78
    Parameter { name: Some("ignore_scanned"), ptype: Type::PtString, deflt: None },  // cc :80-:81
    Parameter { name: Some("alert_all"), ptype: Type::PtBool, deflt: Some("false") },  // cc :83-:84
    Parameter { name: Some("include_midstream"), ptype: Type::PtBool, deflt: Some("false") },  // cc :86-:87
    Parameter { name: Some("tcp_ports"), ptype: Type::PtTable, deflt: None },  // cc :89-:90
    Parameter { name: Some("tcp_decoy"), ptype: Type::PtTable, deflt: None },  // cc :92-:93
    Parameter { name: Some("tcp_sweep"), ptype: Type::PtTable, deflt: None },  // cc :95-:96
    Parameter { name: Some("tcp_dist"), ptype: Type::PtTable, deflt: None },  // cc :98-:99
    Parameter { name: Some("udp_ports"), ptype: Type::PtTable, deflt: None },  // cc :101-:102
    Parameter { name: Some("udp_decoy"), ptype: Type::PtTable, deflt: None },  // cc :104-:105
    Parameter { name: Some("udp_sweep"), ptype: Type::PtTable, deflt: None },  // cc :107-:108
    Parameter { name: Some("udp_dist"), ptype: Type::PtTable, deflt: None },  // cc :110-:111
    Parameter { name: Some("ip_proto"), ptype: Type::PtTable, deflt: None },  // cc :113-:114
    Parameter { name: Some("ip_decoy"), ptype: Type::PtTable, deflt: None },  // cc :116-:117
    Parameter { name: Some("ip_sweep"), ptype: Type::PtTable, deflt: None },  // cc :119-:120
    Parameter { name: Some("ip_dist"), ptype: Type::PtTable, deflt: None },  // cc :122-:123
    Parameter { name: Some("icmp_sweep"), ptype: Type::PtTable, deflt: None },  // cc :125-:126
    Parameter { name: Some("tcp_window"), ptype: Type::PtInt, deflt: Some("0") },  // cc :128-:129
    Parameter { name: Some("udp_window"), ptype: Type::PtInt, deflt: Some("0") },  // cc :131-:132
    Parameter { name: Some("ip_window"), ptype: Type::PtInt, deflt: Some("0") },  // cc :134-:135
    Parameter { name: Some("icmp_window"), ptype: Type::PtInt, deflt: Some("0") },  // cc :136-:137
    Parameter { name: None, ptype: Type::PtMax, deflt: None },  // cc :140 terminator
];

// ============================================================================
// class PortScanModule (ps_module.h :171-:199; bodies ps_module.cc
// :189-:390) — port_scan campaign unit 5.
// ============================================================================

use crate::codecs::codec_module::C_USAGE_GLOBAL;
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::value::Value;
use crate::network_inspectors::port_scan::ps_detect::{
    PortscanConfig, PS_PROTO_ALL, PS_TYPE_ALL,
};
use crate::network_inspectors::port_scan::ps_pegs::{PS_MODULE_PEGS, PsPegStats};

thread_local! {
    /// h :166 `extern THREAD_LOCAL PsPegStats spstats;` — the thread-local
    /// peg-stats seat. DEVIATION: the ground declares it extern; the Rust
    /// seat owns a Default-initialized PsPegStats per thread (the C
    /// definition site in the ground .cc is zero-initialized).
    static SPSTATS: std::cell::RefCell<PsPegStats> = std::cell::RefCell::new(PsPegStats { packets: 0, trackers: 0, alloc_prunes: 0, reload_prunes: 0, bytes_in_use: 0 });
}

/// cc :89 `extern THREAD_LOCAL PsPegStats spstats;` — public accessor
/// into the thread-local seat (U70: ps_detect_logic reads/writes the
/// peg stats through it; no second seat).
pub fn with_spstats<F: FnOnce(&mut PsPegStats)>(f: F) {
    SPSTATS.with(|s| f(&mut s.borrow_mut()));
}

/// cc :189-:192 `PortScanModule::PortScanModule() : Module(PS_NAME,
/// PS_HELP, ps_params) { config = nullptr; }` — the ground ctor installs
/// the three statics; `config` starts null (h :198).
pub struct PortScanModule {
    #[allow(dead_code)]
    base: Module,
    config: Option<PortscanConfig>,
}

impl PortScanModule {
    pub fn new() -> PortScanModule {
        PortScanModule {
            base: Module::new_params(PS_NAME, PS_HELP, Some(&PS_PARAMS), false),
            config: None, // cc :192 `config = nullptr;`
        }
    }

    /// h :189 `PortscanConfig* get_data();` (cc :382-:387) — hands the
    /// config out and leaves the seat null.
    pub fn get_data(&mut self) -> Option<PortscanConfig> {
        self.config.take() // cc :384-:386
    }

    /// h :197 `PS_ALERT_CONF* get_alert_conf(const char* fqn);` (cc
    /// :338-:379) — the per-scan-config field selector. DEVIATION: the
    /// ground strncmp-matches the "port_scan.<table>" prefix with exact
    /// lengths (19/19/19/18/17/20); Rust strips the ".<field>" suffix
    /// and exact-matches the table name — equivalent for the well-formed
    /// fqn grammar (the 13 arms land 1:1 in ground order).
    fn get_alert_conf(&mut self, fqn: &str) -> Option<&mut super::ps_detect::PsAlertConf> {
        // The ground receives the FULL "port_scan.<table>.<field>" fqn
        // and strncmp-matches the "port_scan.<table>" prefix (cc
        // :340-:377); v.is() matched the bare param name (value.h:128-:129
        // strcmp against param->name). Rust strips the module prefix and
        // the ".<field>" suffix to recover the table name.
        let rest = fqn.strip_prefix("port_scan.").unwrap_or(fqn);
        let table = rest.split('.').next().unwrap_or(rest);
        let cfg = self.config.as_mut()?;
        match table {
            "tcp_ports" => Some(&mut cfg.tcp_ports),   // cc :340-:341
            "tcp_decoy" => Some(&mut cfg.tcp_decoy),   // cc :343-:344
            "tcp_sweep" => Some(&mut cfg.tcp_sweep),   // cc :346-:347
            "tcp_dist" => Some(&mut cfg.tcp_dist),     // cc :349-:350
            "udp_ports" => Some(&mut cfg.udp_ports),   // cc :352-:353
            "udp_decoy" => Some(&mut cfg.udp_decoy),   // cc :355-:356
            "udp_sweep" => Some(&mut cfg.udp_sweep),   // cc :358-:359
            "udp_dist" => Some(&mut cfg.udp_dist),     // cc :361-:362
            "ip_proto" => Some(&mut cfg.ip_proto),     // cc :364-:365
            "ip_decoy" => Some(&mut cfg.ip_decoy),     // cc :367-:368
            "ip_sweep" => Some(&mut cfg.ip_sweep),     // cc :370-:371
            "ip_dist" => Some(&mut cfg.ip_dist),       // cc :373-:374
            "icmp_sweep" => Some(&mut cfg.icmp_sweep), // cc :376-:377
            _ => None, // cc :379 `return nullptr;`
        }
    }

    /// h :177 `bool set(const char*, snort::Value&, snort::SnortConfig*)
    /// override;` (cc :242-:329). DEVIATIONS:
    /// - The three `ipset_parse`-based arms (watch_ip cc :267-:273,
    ///   ignore_scanners cc :274-:280, ignore_scanned cc :281-:287) now
    ///   ride the landed ipobj::ipset_parse (U72). The C `IPSET*` pointer
    ///   seat lands as Option<IpSet> (None = nullptr); a parse failure
    ///   returns false, matching the C.
    /// - The `end()` reload-handler arm (cc :331-:336) needs
    ///   PigPen::snort_is_reloading + the reload-handler registry; NOT
    ///   landed (end() rides the ModuleVirt default true).
    pub fn set(&mut self, fqn: &str, v: &mut Value) -> bool {
        if self.config.is_none() {
            self.config = Some(PortscanConfig::new()); // cc :218-:219 posture in begin; set() derefs
        }
        if v.is("memcap") {
            self.config.as_mut().unwrap().memcap = v.get_size() as usize; // cc :244-:245
        } else if v.is("protos") {
            let mut u = v.get_uint32(); // cc :248
            if u & (PS_PROTO_ALL + 1) != 0 {
                u = PS_PROTO_ALL; // cc :249-:251
            }
            self.config.as_mut().unwrap().detect_scans = u as i32; // cc :252
        } else if v.is("scan_types") {
            let mut u = v.get_uint32(); // cc :255
            if u & (PS_TYPE_ALL + 1) != 0 {
                u = PS_TYPE_ALL; // cc :256-:258
            }
            self.config.as_mut().unwrap().detect_scan_type = u as i32; // cc :259
        } else if v.is("alert_all") {
            self.config.as_mut().unwrap().alert_all = v.get_bool(); // cc :262
        } else if v.is("include_midstream") {
            self.config.as_mut().unwrap().include_midstream = i32::from(v.get_bool()); // cc :265
        } else if v.is("watch_ip") {
            // cc :267-:273: IPSET*& ips = config->watch_ip; ips = ipset_new();
            // if (!ips || ipset_parse(ips, v.get_string())) return false;
            let mut ips = ipset_new();
            let s = String::from_utf8_lossy(v.get_string()).into_owned();
            if ipset_parse(&mut ips, &s) != 0 {
                return false;
            }
            self.config.as_mut().unwrap().watch_ip = Some(ips);
        } else if v.is("ignore_scanners") {
            // cc :274-:280
            let mut ips = ipset_new();
            let s = String::from_utf8_lossy(v.get_string()).into_owned();
            if ipset_parse(&mut ips, &s) != 0 {
                return false;
            }
            self.config.as_mut().unwrap().ignore_scanners = Some(ips);
        } else if v.is("ignore_scanned") {
            // cc :281-:287
            let mut ips = ipset_new();
            let s = String::from_utf8_lossy(v.get_string()).into_owned();
            if ipset_parse(&mut ips, &s) != 0 {
                return false;
            }
            self.config.as_mut().unwrap().ignore_scanned = Some(ips);
        } else if v.is("scans") {
            match self.get_alert_conf(fqn) {
                Some(p) => p.connection_count = v.get_uint16() as i16, // cc :289-:290
                None => return false, // cc :292
            }
        } else if v.is("rejects") {
            match self.get_alert_conf(fqn) {
                Some(p) => p.priority_count = v.get_uint16() as i16, // cc :296-:297
                None => return false, // cc :299
            }
        } else if v.is("nets") {
            match self.get_alert_conf(fqn) {
                Some(p) => p.u_ip_count = v.get_uint16() as i16, // cc :303-:304
                None => return false, // cc :306
            }
        } else if v.is("ports") {
            match self.get_alert_conf(fqn) {
                Some(p) => p.u_port_count = v.get_uint16() as i16, // cc :310-:311
                None => return false, // cc :313
            }
        } else if v.is("tcp_window") {
            self.config.as_mut().unwrap().tcp_window = v.get_uint32(); // cc :317
        } else if v.is("udp_window") {
            self.config.as_mut().unwrap().udp_window = v.get_uint32(); // cc :320
        } else if v.is("ip_window") {
            self.config.as_mut().unwrap().ip_window = v.get_uint32(); // cc :323
        } else if v.is("icmp_window") {
            self.config.as_mut().unwrap().icmp_window = v.get_uint32(); // cc :326
        }
        true // cc :328
    }

    /// h :178 `bool begin(const char*, int, snort::SnortConfig*) override;`
    /// (cc :216-:224) — first bind allocates the config; a second
    /// non-port_scan fqn fails.
    pub fn begin(&mut self, fqn: &str) -> bool {
        if self.config.is_none() {
            self.config = Some(PortscanConfig::new()); // cc :218-:219
        } else if fqn != "port_scan" {
            return false; // cc :221-:222
        }
        true // cc :224
    }

    /// cc :207-:211 `get_counts()` — the C body bumps the memusage peg
    /// then reinterprets &spstats; the Rust seat returns the thread-local
    /// stats slice. DEVIATION: ps_update_memusage_peg() is NOT landed
    /// (no hash/tracker seat), so this returns the raw spstats fields.
    pub fn counts(&self) -> [u64; 5] {
        SPSTATS.with(|s| {
            let st = s.borrow();
            [st.packets, st.trackers, st.alloc_prunes, st.reload_prunes, st.bytes_in_use]
        })
    }
}

impl Default for PortScanModule {
    fn default() -> Self {
        PortScanModule::new()
    }
}

impl ModuleVirt for PortScanModule {
    /// h :186-:188 `unsigned get_gid() const override { return
    /// GID_PORT_SCAN; }`
    fn get_gid(&self) -> u32 {
        GID_PORT_SCAN
    }
    /// h :181 `const PegInfo* get_pegs() const override;` (cc :204-:206)
    fn get_pegs(&self) -> Option<&'static [crate::framework::counts::PegInfo]> {
        Some(&PS_MODULE_PEGS[..PS_MODULE_PEGS.len() - 1]) // the C table is NUL-terminated; Rust slice drops it
    }
    /// h :184 `const snort::RuleMap* get_rules() const override;` (cc
    /// :213-:215)
    fn get_rules(&self) -> Option<&'static [RuleMap]> {
        Some(&PORT_SCAN_RULES[..PORT_SCAN_RULES.len() - 1]) // same terminator posture
    }
    /// h :193-:195 `Usage get_usage() const override { return GLOBAL; }`
    fn get_usage(&self) -> u32 {
        C_USAGE_GLOBAL
    }
    /// h :183 `snort::ProfileStats* get_profile() const override;` (cc
    /// :201-:202) — DEVIATION: the trait face is `bool` (non-null
    /// posture, module.rs :218-:222); the ground returns &psPerfStats, a
    /// non-null pointer, so the Rust face returns true.
    fn get_profile(&self) -> bool {
        true
    }
}

// cc :194-:199 the dtor deletes config — Rust drops it with the struct;
// no explicit face needed.
