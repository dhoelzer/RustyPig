//! ps_detect data faces — ported from network_inspectors/port_scan/ps_detect.h.
//!
//! port_scan campaign unit 4: the PS_PROTO_*/PS_TYPE_*/PS_SENSE_*/PS_ALERT_*
//! defines (ps_detect.h :35-:65), the PS_ALERT_CONF struct (ps_detect.h
//! :69-:75) and the PortscanConfig struct (ps_detect.h :77-:118). The
//! ground ctor/dtor are empty (ps_detect.cc :98-:100 / :102-:104), so the
//! Rust faces are plain data structs with Default.
//!
//! DEVIATIONS:
//! - The C `IPSET* ignore_scanners/ignore_scanned/watch_ip` (ps_detect.h
//!   :95-:97) are raw heap pointers initialised to nullptr; Rust carries
//!   Option<IpSet> (None = nullptr). IpSet is the unit-7 landed seat
//!   (ipobj.rs:82), so the fields are owned by value when present.
//! - The ground ctor/dtor do nothing observable (ps_detect.cc :98-:104);
//!   the Rust Default impl covers it.
//! - The detection/logic faces of ps_detect (ps_init_hash, ps_prune_hash,
//!   the tracker) are NOT landed — they need the hash/tracker seats.

#![allow(dead_code)]

use super::ipobj::IpSet;

/// #define PS_OPEN_PORTS 8 (ps_detect.h :35).
pub const PS_OPEN_PORTS: u32 = 8;

/// #define PS_PROTO_NONE 0x00 (ps_detect.h :37).
pub const PS_PROTO_NONE: u32 = 0x00;
/// #define PS_PROTO_TCP 0x01 (ps_detect.h :38).
pub const PS_PROTO_TCP: u32 = 0x01;
/// #define PS_PROTO_UDP 0x02 (ps_detect.h :39).
pub const PS_PROTO_UDP: u32 = 0x02;
/// #define PS_PROTO_ICMP 0x04 (ps_detect.h :40).
pub const PS_PROTO_ICMP: u32 = 0x04;
/// #define PS_PROTO_IP 0x08 (ps_detect.h :41).
pub const PS_PROTO_IP: u32 = 0x08;
/// #define PS_PROTO_ALL 0x0f (ps_detect.h :42).
pub const PS_PROTO_ALL: u32 = 0x0f;
/// #define PS_PROTO_OPEN_PORT 0x80 (ps_detect.h :44).
pub const PS_PROTO_OPEN_PORT: u32 = 0x80;

/// #define PS_TYPE_PORTSCAN 0x01 (ps_detect.h :46).
pub const PS_TYPE_PORTSCAN: u32 = 0x01;
/// #define PS_TYPE_PORTSWEEP 0x02 (ps_detect.h :47).
pub const PS_TYPE_PORTSWEEP: u32 = 0x02;
/// #define PS_TYPE_DECOYSCAN 0x04 (ps_detect.h :48).
pub const PS_TYPE_DECOYSCAN: u32 = 0x04;
/// #define PS_TYPE_DISTPORTSCAN 0x08 (ps_detect.h :49).
pub const PS_TYPE_DISTPORTSCAN: u32 = 0x08;
/// #define PS_TYPE_ALL 0x0f (ps_detect.h :50).
pub const PS_TYPE_ALL: u32 = 0x0f;

/// #define PS_SENSE_HIGH 3 (ps_detect.h :52).
pub const PS_SENSE_HIGH: u32 = 3;
/// #define PS_SENSE_MEDIUM 2 (ps_detect.h :53).
pub const PS_SENSE_MEDIUM: u32 = 2;
/// #define PS_SENSE_LOW 1 (ps_detect.h :54).
pub const PS_SENSE_LOW: u32 = 1;

/// #define PS_ALERT_ONE_TO_ONE 1 (ps_detect.h :56).
pub const PS_ALERT_ONE_TO_ONE: u32 = 1;
/// #define PS_ALERT_ONE_TO_ONE_DECOY 2 (ps_detect.h :57).
pub const PS_ALERT_ONE_TO_ONE_DECOY: u32 = 2;
/// #define PS_ALERT_PORTSWEEP 3 (ps_detect.h :58).
pub const PS_ALERT_PORTSWEEP: u32 = 3;
/// #define PS_ALERT_DISTRIBUTED 4 (ps_detect.h :59).
pub const PS_ALERT_DISTRIBUTED: u32 = 4;
/// #define PS_ALERT_ONE_TO_ONE_FILTERED 5 (ps_detect.h :60).
pub const PS_ALERT_ONE_TO_ONE_FILTERED: u32 = 5;
/// #define PS_ALERT_ONE_TO_ONE_DECOY_FILTERED 6 (ps_detect.h :61).
pub const PS_ALERT_ONE_TO_ONE_DECOY_FILTERED: u32 = 6;
/// #define PS_ALERT_DISTRIBUTED_FILTERED 7 (ps_detect.h :62).
pub const PS_ALERT_DISTRIBUTED_FILTERED: u32 = 7;
/// #define PS_ALERT_PORTSWEEP_FILTERED 8 (ps_detect.h :63).
pub const PS_ALERT_PORTSWEEP_FILTERED: u32 = 8;
/// #define PS_ALERT_GENERATED 255 (ps_detect.h :65).
pub const PS_ALERT_GENERATED: u32 = 255;

/// struct PS_ALERT_CONF (ps_detect.h :69-:75) — the per-scan-config alert
/// counters. DEVIATION: the C `short` fields (16-bit signed) land as i16;
/// the ground in-class initialisers are all {0}.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PsAlertConf {
    pub connection_count: i16,  // ps_detect.h :71
    pub priority_count: i16,    // ps_detect.h :72
    pub u_ip_count: i16,        // ps_detect.h :73
    pub u_port_count: i16,      // ps_detect.h :74
}

/// struct PortscanConfig (ps_detect.h :77-:118) — the module's detection
/// config. DEVIATIONS:
/// - C `size_t memcap` lands as usize.
/// - C `int` fields land as i32.
/// - C `unsigned` window fields land as u32.
/// - C `IPSET*` pointers (ps_detect.h :95-:97) land as Option<IpSet>
///   (None = nullptr).
#[derive(Default)]
pub struct PortscanConfig {
    pub memcap: usize,                     // ps_detect.h :79
    pub detect_scans: i32,                 // ps_detect.h :81
    pub detect_scan_type: i32,             // ps_detect.h :82
    pub proto_cnt: i32,                    // ps_detect.h :83
    pub include_midstream: i32,            // ps_detect.h :84
    pub print_tracker: i32,                // ps_detect.h :85
    pub alert_all: bool,                   // ps_detect.h :87
    pub logfile: bool,                     // ps_detect.h :88
    pub tcp_window: u32,                   // ps_detect.h :90
    pub udp_window: u32,                   // ps_detect.h :91
    pub ip_window: u32,                    // ps_detect.h :92
    pub icmp_window: u32,                  // ps_detect.h :93
    pub ignore_scanners: Option<IpSet>,    // ps_detect.h :95
    pub ignore_scanned: Option<IpSet>,     // ps_detect.h :96
    pub watch_ip: Option<IpSet>,           // ps_detect.h :97
    pub tcp_ports: PsAlertConf,            // ps_detect.h :99
    pub tcp_decoy: PsAlertConf,            // ps_detect.h :100
    pub tcp_sweep: PsAlertConf,            // ps_detect.h :101
    pub tcp_dist: PsAlertConf,             // ps_detect.h :102
    pub udp_ports: PsAlertConf,            // ps_detect.h :104
    pub udp_decoy: PsAlertConf,            // ps_detect.h :105
    pub udp_sweep: PsAlertConf,            // ps_detect.h :106
    pub udp_dist: PsAlertConf,             // ps_detect.h :107
    pub ip_proto: PsAlertConf,             // ps_detect.h :109
    pub ip_decoy: PsAlertConf,             // ps_detect.h :110
    pub ip_sweep: PsAlertConf,             // ps_detect.h :111
    pub ip_dist: PsAlertConf,              // ps_detect.h :112
    pub icmp_sweep: PsAlertConf,           // ps_detect.h :114
}

impl PortscanConfig {
    /// Ground ctor (ps_detect.cc :98-:100) is empty; Default covers it.
    pub fn new() -> Self {
        Self::default()
    }
}

// ---------------------------------------------------------------------------
// U69: PS_PROTO / PS_TRACKER / PS_PKT (ps_detect.h :120-:162)
// ---------------------------------------------------------------------------

/// struct PS_PROTO (ps_detect.h :120-:141) — per-protocol scan state.
/// DEVIATIONS:
/// - C `int` fields land as i32.
/// - C `unsigned short` fields land as u16.
/// - C `snort::SfIp` fields land as SfIp (by value; ground has them by value too).
/// - C `unsigned char` fields land as u8.
/// - C `time_t` field lands as i64 (time_t is i64 on Linux x86_64).
#[derive(Clone, Copy, Debug, Default)]
pub struct PsProto {
    pub connection_count: i32,  // ps_detect.h :122
    pub priority_count: i32,    // ps_detect.h :123
    pub u_ip_count: i32,        // ps_detect.h :124
    pub u_port_count: i32,      // ps_detect.h :125
    pub high_p: u16,            // ps_detect.h :127
    pub low_p: u16,             // ps_detect.h :128
    pub u_ports: u16,           // ps_detect.h :129
    pub high_ip: crate::sfip::sf_ip::SfIp,  // ps_detect.h :131
    pub low_ip: crate::sfip::sf_ip::SfIp,   // ps_detect.h :132
    pub u_ips: crate::sfip::sf_ip::SfIp,    // ps_detect.h :133
    pub open_ports: [u16; PS_OPEN_PORTS as usize],  // ps_detect.h :135
    pub open_ports_cnt: u8,     // ps_detect.h :136
    pub alerts: u8,             // ps_detect.h :138
    pub window: i64,            // ps_detect.h :140 (time_t = i64 on Linux)
}

/// struct PS_TRACKER (ps_detect.h :143-:147) — tracker node.
/// DEVIATIONS: C `int` fields land as i32; C `PS_PROTO` lands as PsProto.
#[derive(Clone, Copy, Debug, Default)]
pub struct PsTracker {
    pub priority_node: i32,  // ps_detect.h :145
    pub protocol: i32,       // ps_detect.h :146
    pub proto: PsProto,      // ps_detect.h :147
}

/// struct PS_PKT (ps_detect.h :150-:161) — packet wrapper for ps_detect.
/// DEVIATIONS:
/// - C `snort::Packet*` lands as *mut Packet (raw pointer; ground is raw pointer).
/// - C `PS_TRACKER*` lands as *mut PsTracker (raw pointer; ground is raw pointer).
/// - C `int` fields land as i32.
/// - The ground ctor PS_PKT(Packet*) (ps_detect.h :160) initialises pkt and
///   zeroes the rest; Rust provides a `new` that does the same.
#[derive(Debug)]
pub struct PsPkt {
    pub pkt: *mut crate::protocols::packet::Packet,  // ps_detect.h :152
    pub scanner: *mut PsTracker,                     // ps_detect.h :154
    pub scanned: *mut PsTracker,                     // ps_detect.h :155
    pub proto: i32,                                  // ps_detect.h :157
    pub reverse_pkt: i32,                            // ps_detect.h :158
}

impl PsPkt {
    /// Ground ctor PS_PKT(Packet*) (ps_detect.h :160):
    /// ```cpp
    /// PS_PKT(snort::Packet* p) : pkt(p), scanner(nullptr), scanned(nullptr),
    ///     proto(PS_PROTO_NONE), reverse_pkt(0) {}
    /// ```
    pub fn new(pkt: *mut crate::protocols::packet::Packet) -> Self {
        Self {
            pkt,
            scanner: std::ptr::null_mut(),
            scanned: std::ptr::null_mut(),
            proto: PS_PROTO_NONE as i32,
            reverse_pkt: 0,
        }
    }
}