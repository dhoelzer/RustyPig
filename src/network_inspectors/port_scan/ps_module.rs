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
