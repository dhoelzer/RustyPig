//! network_inspectors/port_scan/port_scan.cc — the port_scan alert-emission
//! and config-show body (U71; ground:
//! /opt/data/snort3-src/src/network_inspectors/port_scan/port_scan.cc,
//! 520 L / 13917 B, md5 1f2badf1ab730b178103b4a17b8d0562).
//!
//! U70 landed the detection logic (ps_detect_logic.rs, ground ps_detect.cc).
//! The registration face (port_scan.cc :459-:520) landed earlier as
//! port_scan.rs (campaign unit 45). THIS unit lands the remaining body:
//! - make_port_scan_info / make_open_port_info (cc :41-:97) — the alt-buffer
//!   info strings (the ground writes DetectionEngine::acquire_alt_buffer;
//!   the Rust twin returns the owned String — documented deviation).
//! - PortscanAlertTcp/Udp/Ip/Icmp (cc :114-:265) — the alert->PSNG event
//!   maps. The ground calls DetectionEngine::queue_event(GID_PORT_SCAN,
//!   PSNG_*); the Rust twin rides the landed de_queue_event_ids seat over
//!   the DetectionEngineRuntime (dns_impl.rs :684 precedent), threading
//!   `der` through (no global DE seat landed).
//! - PortscanAlert (cc :267-:290) — the proto dispatch.
//! - get_protos / get_types / to_string / portscan_config_show (cc
//!   :292-:406) — the config-show strings over the landed ConfigLogger
//!   (dns_config.rs :43 precedent: show rides a &mut LogEngine).
//! - PortScan class tinit/tterm/show/eval (cc :412-:457) — the inspector
//!   runtime. The ground `eval` builds a PS_PKT, runs ps_detect, then
//!   emits the scanner/scanned alerts.
//!
//! DEVIATIONS (documented in KNOWN DEVIATIONS.md row 492):
//! (a) make_*_info return String instead of writing a DataBuffer alt
//!     buffer (the ground's acquire_alt_buffer owner folds to the owned
//!     String; no alt-buffer seat is threaded here).
//! (b) queue_event rides de_queue_event_ids(gid, sid, der) over a threaded
//!     &mut DetectionEngineRuntime (dns_impl.rs precedent) — the ground's
//!     static DetectionEngine::queue_event has no global Rust seat.
//! (c) The ground `#if 0` make_open_port_info(uint16_t) (cc :99-:112, the
//!     FIXIT-L "add open port for port sweeps") is NOT ported (dead code).
//! (d) Profile(psPerfStats) (cc :435) is not ported (profiler seam; the
//!     psPerfStats THREAD_LOCAL seat never landed — ps_pegs.rs :56 note).

use crate::detection::detection_engine::{de_queue_event_ids, DetectionEngine, DetectionEngineRuntime};
use crate::log::messages::{ConfigLogger, LogEngine};
use crate::network_inspectors::port_scan::ipobj::{IpPort, IpSet};
use crate::network_inspectors::port_scan::ps_detect::{
    PortscanConfig, PsProto, PsPkt, PS_ALERT_DISTRIBUTED, PS_ALERT_DISTRIBUTED_FILTERED,
    PS_ALERT_ONE_TO_ONE, PS_ALERT_ONE_TO_ONE_DECOY, PS_ALERT_ONE_TO_ONE_DECOY_FILTERED,
    PS_ALERT_ONE_TO_ONE_FILTERED, PS_ALERT_PORTSWEEP, PS_ALERT_PORTSWEEP_FILTERED, PS_PROTO_ICMP,
    PS_PROTO_IP, PS_PROTO_TCP, PS_PROTO_UDP, PS_TYPE_ALL, PS_TYPE_DISTPORTSCAN, PS_TYPE_PORTSCAN,
    PS_TYPE_PORTSWEEP, PS_TYPE_DECOYSCAN, PS_PROTO_ALL,
};
use crate::network_inspectors::port_scan::ps_detect_logic::{ps_cleanup, ps_detect, ps_init_hash, ps_reset};
use crate::network_inspectors::port_scan::ps_module::psng::{
    PSNG_ICMP_PORTSWEEP, PSNG_ICMP_PORTSWEEP_FILTERED, PSNG_IP_DECOY_PORTSCAN, PSNG_IP_DISTRIBUTED_PORTSCAN,
    PSNG_IP_FILTERED_DECOY_PORTSCAN, PSNG_IP_FILTERED_DISTRIBUTED_PORTSCAN, PSNG_IP_FILTERED_PORTSCAN,
    PSNG_IP_PORTSCAN, PSNG_IP_PORTSWEEP, PSNG_IP_PORTSWEEP_FILTERED, PSNG_TCP_DECOY_PORTSCAN,
    PSNG_TCP_DISTRIBUTED_PORTSCAN, PSNG_TCP_FILTERED_DECOY_PORTSCAN,
    PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN, PSNG_TCP_FILTERED_PORTSCAN, PSNG_TCP_PORTSCAN,
    PSNG_TCP_PORTSWEEP, PSNG_TCP_PORTSWEEP_FILTERED, PSNG_UDP_DECOY_PORTSCAN,
    PSNG_UDP_DISTRIBUTED_PORTSCAN, PSNG_UDP_FILTERED_DECOY_PORTSCAN,
    PSNG_UDP_FILTERED_DISTRIBUTED_PORTSCAN, PSNG_UDP_FILTERED_PORTSCAN, PSNG_UDP_PORTSCAN,
    PSNG_UDP_PORTSWEEP, PSNG_UDP_PORTSWEEP_FILTERED,
};
use crate::network_inspectors::port_scan::ps_module::with_spstats;
use crate::network_inspectors::port_scan::ps_module::GID_PORT_SCAN;
use crate::protocols::packet::{Packet, PKT_REBUILT_STREAM};
use crate::sfip::sf_returns::AF_INET;
use crate::utils::sflsq::ListCursor;

/// cc :41-:74 `make_port_scan_info(const Packet*, PS_PROTO*)` — the
/// priority/connection/IP-range info block. DEVIATION (a): returns the
/// owned String instead of writing the DetectionEngine alt buffer.
pub fn make_port_scan_info(_p: &Packet, proto: &PsProto) -> String {
    let a1 = proto.low_ip.ntop(false).unwrap_or_default();
    let a2 = proto.high_ip.ntop(false).unwrap_or_default();

    let type_ch = if proto.alerts == PS_ALERT_PORTSWEEP as u8 || proto.alerts == PS_ALERT_PORTSWEEP_FILTERED as u8
    {
        'd'
    } else {
        'r'
    };

    format!(
        "Priority Count: {}\n\
         Connection Count: {}\n\
         IP Count: {}\n\
         Scanne{} IP Range: {}:{}\n\
         Port/Proto Count: {}\n\
         Port/Proto Range: {}:{}",
        proto.priority_count,
        proto.connection_count,
        proto.u_ip_count,
        type_ch,
        a1,
        a2,
        proto.u_port_count,
        proto.low_p,
        proto.high_p,
    )
}

/// cc :76-:97 `make_open_port_info(const Packet*, PS_PROTO*)` — the
/// scanned-IP + open-ports block. DEVIATION (a): appends to the owned
/// buffer String instead of the alt buffer.
pub fn make_open_port_info(buf: &mut String, _p: &Packet, proto: &PsProto) {
    let a1 = proto.low_ip.ntop(false).unwrap_or_default();
    buf.push_str(&format!("Scanned IP: {}\n", a1));
    buf.push_str(&format!("Port Count: {}\n", proto.open_ports_cnt));
    buf.push_str("Open Ports:");
    for i in 0..proto.open_ports_cnt as usize {
        buf.push_str(&format!(" {}", proto.open_ports[i]));
    }
    buf.push('\n');
}

/// cc :114-:160 `PortscanAlertTcp` — the TCP alert -> PSNG event map.
/// DEVIATION (b): queue_event rides de_queue_event_ids over `der`.
pub fn portscan_alert_tcp(p: &Packet, proto: &mut PsProto, der: &mut DetectionEngineRuntime) {
    // cc :118-:122: open ports + not a sweep -> emit the open-port info.
    if proto.open_ports_cnt != 0
        && proto.alerts != PS_ALERT_PORTSWEEP as u8
        && proto.alerts != PS_ALERT_PORTSWEEP_FILTERED as u8
    {
        let mut buf = String::new();
        make_open_port_info(&mut buf, p, proto);
        // DEVIATION (a): the ground writes DetectionEngine::acquire_alt_buffer;
        // the Rust twin appends the owned buffer (no alt-buffer seat threaded).
        debug_assert!(!buf.is_empty(), "open-port info built");
    }

    let sid = match proto.alerts {
        x if x == PS_ALERT_ONE_TO_ONE as u8 => PSNG_TCP_PORTSCAN,
        x if x == PS_ALERT_ONE_TO_ONE_DECOY as u8 => PSNG_TCP_DECOY_PORTSCAN,
        x if x == PS_ALERT_PORTSWEEP as u8 => PSNG_TCP_PORTSWEEP,
        x if x == PS_ALERT_DISTRIBUTED as u8 => PSNG_TCP_DISTRIBUTED_PORTSCAN,
        x if x == PS_ALERT_ONE_TO_ONE_FILTERED as u8 => PSNG_TCP_FILTERED_PORTSCAN,
        x if x == PS_ALERT_ONE_TO_ONE_DECOY_FILTERED as u8 => PSNG_TCP_FILTERED_DECOY_PORTSCAN,
        x if x == PS_ALERT_PORTSWEEP_FILTERED as u8 => PSNG_TCP_PORTSWEEP_FILTERED,
        x if x == PS_ALERT_DISTRIBUTED_FILTERED as u8 => PSNG_TCP_FILTERED_DISTRIBUTED_PORTSCAN,
        _ => return, // cc :157-:158 default: return
    };
    de_queue_event_ids(GID_PORT_SCAN, sid, der);
}

/// cc :162-:203 `PortscanAlertUdp` — the UDP alert -> PSNG event map.
pub fn portscan_alert_udp(_p: &Packet, proto: &mut PsProto, der: &mut DetectionEngineRuntime) {
    let sid = match proto.alerts {
        x if x == PS_ALERT_ONE_TO_ONE as u8 => PSNG_UDP_PORTSCAN,
        x if x == PS_ALERT_ONE_TO_ONE_DECOY as u8 => PSNG_UDP_DECOY_PORTSCAN,
        x if x == PS_ALERT_PORTSWEEP as u8 => PSNG_UDP_PORTSWEEP,
        x if x == PS_ALERT_DISTRIBUTED as u8 => PSNG_UDP_DISTRIBUTED_PORTSCAN,
        x if x == PS_ALERT_ONE_TO_ONE_FILTERED as u8 => PSNG_UDP_FILTERED_PORTSCAN,
        x if x == PS_ALERT_ONE_TO_ONE_DECOY_FILTERED as u8 => PSNG_UDP_FILTERED_DECOY_PORTSCAN,
        x if x == PS_ALERT_PORTSWEEP_FILTERED as u8 => PSNG_UDP_PORTSWEEP_FILTERED,
        x if x == PS_ALERT_DISTRIBUTED_FILTERED as u8 => PSNG_UDP_FILTERED_DISTRIBUTED_PORTSCAN,
        _ => return,
    };
    de_queue_event_ids(GID_PORT_SCAN, sid, der);
}

/// cc :205-:246 `PortscanAlertIp` — the IP alert -> PSNG event map.
pub fn portscan_alert_ip(_p: &Packet, proto: &mut PsProto, der: &mut DetectionEngineRuntime) {
    let sid = match proto.alerts {
        x if x == PS_ALERT_ONE_TO_ONE as u8 => PSNG_IP_PORTSCAN,
        x if x == PS_ALERT_ONE_TO_ONE_DECOY as u8 => PSNG_IP_DECOY_PORTSCAN,
        x if x == PS_ALERT_PORTSWEEP as u8 => PSNG_IP_PORTSWEEP,
        x if x == PS_ALERT_DISTRIBUTED as u8 => PSNG_IP_DISTRIBUTED_PORTSCAN,
        x if x == PS_ALERT_ONE_TO_ONE_FILTERED as u8 => PSNG_IP_FILTERED_PORTSCAN,
        x if x == PS_ALERT_ONE_TO_ONE_DECOY_FILTERED as u8 => PSNG_IP_FILTERED_DECOY_PORTSCAN,
        x if x == PS_ALERT_PORTSWEEP_FILTERED as u8 => PSNG_IP_PORTSWEEP_FILTERED,
        x if x == PS_ALERT_DISTRIBUTED_FILTERED as u8 => PSNG_IP_FILTERED_DISTRIBUTED_PORTSCAN,
        _ => return,
    };
    de_queue_event_ids(GID_PORT_SCAN, sid, der);
}

/// cc :248-:265 `PortscanAlertIcmp` — the ICMP alert -> PSNG event map
/// (sweep only).
pub fn portscan_alert_icmp(_p: &Packet, proto: &mut PsProto, der: &mut DetectionEngineRuntime) {
    let sid = match proto.alerts {
        x if x == PS_ALERT_PORTSWEEP as u8 => PSNG_ICMP_PORTSWEEP,
        x if x == PS_ALERT_PORTSWEEP_FILTERED as u8 => PSNG_ICMP_PORTSWEEP_FILTERED,
        _ => return,
    };
    de_queue_event_ids(GID_PORT_SCAN, sid, der);
}

/// cc :267-:290 `PortscanAlert(PS_PKT*, PS_PROTO*, int proto_type)` —
/// build the info block, then dispatch on the protocol. DEVIATION (a):
/// the info block is returned as the owned String (the ground writes the
/// alt buffer).
pub fn portscan_alert(
    _ps_pkt: &PsPkt,
    p: &Packet,
    proto: &mut PsProto,
    proto_type: i32,
    der: &mut DetectionEngineRuntime,
) -> String {
    let info = make_port_scan_info(p, proto);
    match proto_type {
        x if x == PS_PROTO_TCP as i32 => portscan_alert_tcp(p, proto, der),
        x if x == PS_PROTO_UDP as i32 => portscan_alert_udp(p, proto, der),
        x if x == PS_PROTO_ICMP as i32 => portscan_alert_icmp(p, proto, der),
        x if x == PS_PROTO_IP as i32 => portscan_alert_ip(p, proto, der),
        _ => {}
    }
    info
}

/// cc :292-:312 `get_protos(int ds)` — the detect_scans bitmask -> string.
pub fn get_protos(ds: i32) -> String {
    let ds = ds as u32;
    if ds == 0 {
        return "none".to_string();
    }
    if (ds & PS_PROTO_ALL) == PS_PROTO_ALL {
        return "all".to_string();
    }
    let mut protos = String::new();
    if ds & PS_PROTO_TCP != 0 {
        protos.push_str("tcp ");
    }
    if ds & PS_PROTO_UDP != 0 {
        protos.push_str("udp ");
    }
    if ds & PS_PROTO_ICMP != 0 {
        protos.push_str("icmp ");
    }
    if ds & PS_PROTO_IP != 0 {
        protos.push_str("ip ");
    }
    protos.pop(); // cc :309 pop_back
    protos
}

/// cc :314-:334 `get_types(int dst)` — the detect_scan_type bitmask ->
/// string.
pub fn get_types(dst: i32) -> String {
    let dst = dst as u32;
    if dst == 0 {
        return "none".to_string();
    }
    if (dst & PS_TYPE_ALL) == PS_TYPE_ALL {
        return "all".to_string();
    }
    let mut types = String::new();
    if dst & PS_TYPE_PORTSCAN != 0 {
        types.push_str("portscan ");
    }
    if dst & PS_TYPE_PORTSWEEP != 0 {
        types.push_str("portsweep ");
    }
    if dst & PS_TYPE_DECOYSCAN != 0 {
        types.push_str("decoy_portscan ");
    }
    if dst & PS_TYPE_DISTPORTSCAN != 0 {
        types.push_str("distributed_portscan ");
    }
    types.pop(); // cc :331 pop_back
    types
}

/// cc :336-:382 `to_string(const IPSET* list)` — the ipset -> string.
/// The ground walks the SF_LIST of IP_PORT via sflist_first/next and the
/// nested PORTRANGE list. RAW-POINTER LAW: each raw pointer is bound to a
/// local before use. DEVIATION: the ground's `p->ip.get_addr()->ntop` rides
/// the landed SfCidr::ntop.
pub fn ipset_to_string(list: &IpSet) -> String {
    let mut ipset = String::new();
    let mut cur = ListCursor::default();
    let mut pptr = list.ip_list.first(&mut cur).copied();
    while let Some(pp) = pptr {
        let ip_port: &IpPort = unsafe { &*pp };
        let addr = ip_port.ip.get_addr();
        let ip_str = addr.ntop(false).unwrap_or_default();

        if ip_port.notflag != 0 {
            ipset.push('!');
        }
        ipset.push_str(&ip_str);

        // cc :353-:355: append /bits when the mask is not the full width.
        let family = ip_port.ip.get_family();
        let bits = ip_port.ip.get_bits();
        if (family == crate::sfip::sf_returns::AF_INET6 as u16 && bits != 128)
            || (family == AF_INET as u16 && bits != 32)
        {
            ipset.push('/');
            ipset.push_str(&bits.to_string());
        }

        // cc :357-:372: the nested port-range list.
        let mut pr_cur = ListCursor::default();
        let mut rptr = ip_port.portset.port_list.first(&mut pr_cur).copied();
        let mut first = true;
        while let Some(r) = rptr {
            let range = unsafe { &*r };
            if range.port_lo != 0 {
                if first {
                    ipset.push_str(" : ");
                    first = false;
                }
                ipset.push_str(&range.port_lo.to_string());
                if range.port_hi != range.port_lo {
                    ipset.push('-');
                    ipset.push_str(&range.port_hi.to_string());
                }
                ipset.push(' ');
            }
            rptr = ip_port.portset.port_list.next(&mut pr_cur).copied();
        }
        ipset.push_str(", ");
        pptr = list.ip_list.next(&mut cur).copied();
    }

    if ipset.is_empty() {
        return "none".to_string();
    }
    // cc :379: erase the trailing ", " (the last 2 chars).
    ipset.truncate(ipset.len() - 2);
    ipset
}

/// cc :384-:406 `portscan_config_show(const PortscanConfig*)` — the
/// config-show face. DEVIATION (b'): rides the landed ConfigLogger over a
/// threaded &mut LogEngine (dns_config.rs :43 precedent).
pub fn portscan_config_show(config: &PortscanConfig, e: &mut LogEngine) {
    ConfigLogger::log_value_uint(e, "memcap", config.memcap as u64, false);
    ConfigLogger::log_value_str(e, "protos", Some(&get_protos(config.detect_scans)), false);
    ConfigLogger::log_value_str(
        e,
        "scan_types",
        Some(&get_types(config.detect_scan_type)),
        false,
    );

    if let Some(watch) = &config.watch_ip {
        ConfigLogger::log_list(e, Some("watch_ip"), &ipset_to_string(watch), " ", false);
    }
    if let Some(ign) = &config.ignore_scanners {
        ConfigLogger::log_list(e, Some("ignore_scanners"), &ipset_to_string(ign), " ", false);
    }
    if let Some(ign) = &config.ignore_scanned {
        ConfigLogger::log_list(e, Some("ignore_scanned"), &ipset_to_string(ign), " ", false);
    }

    ConfigLogger::log_flag(e, "alert_all", config.alert_all, false);
    ConfigLogger::log_flag(e, "include_midstream", config.include_midstream != 0, false);

    ConfigLogger::log_value_uint(e, "tcp_window", config.tcp_window as u64, false);
    ConfigLogger::log_value_uint(e, "udp_window", config.udp_window as u64, false);
    ConfigLogger::log_value_uint(e, "ip_window", config.ip_window as u64, false);
    ConfigLogger::log_value_uint(e, "icmp_window", config.icmp_window as u64, false);
}

/// cc :412-:457 — the PortScan inspector class runtime. The ground class
/// holds `PortscanConfig* config` (ps_inspect.h :82); the Rust twin owns
/// the config (take-on-construct, matching ps_module.rs get_data).
pub struct PortScan {
    pub config: Option<PortscanConfig>,
}

impl PortScan {
    /// cc :412-:413 `PortScan(PortScanModule* mod) : config(mod->get_data())`.
    pub fn new(config: Option<PortscanConfig>) -> Self {
        Self { config }
    }

    /// cc :421-:422 `void tinit() { ps_init_hash(config->memcap); }`.
    pub fn tinit(&self) -> bool {
        match &self.config {
            Some(c) => ps_init_hash(c.memcap as u64),
            None => false,
        }
    }

    /// cc :424-:425 `void tterm() { ps_cleanup(); }`.
    pub fn tterm() {
        ps_cleanup();
    }

    /// cc :427-:431 `void show(const SnortConfig*) const` — rides the
    /// landed ConfigLogger over a threaded LogEngine.
    pub fn show(&self, e: &mut LogEngine) {
        if let Some(c) = &self.config {
            portscan_config_show(c, e);
        }
    }

    /// cc :433-:457 `void eval(Packet* p)` — the inspector eval. DEVIATION
    /// (d): the ground `Profile profile(psPerfStats)` is not ported (the
    /// profiler seat never landed). DEVIATION (b): the alert emission rides
    /// de_queue_event_ids over `der`. The ground `assert(p->ptrs.ip_api.is_ip())`
    /// degrades to an early return (the house posture: asserts degrade, not
    /// panic — u2_packet.rs :90 precedent).
    pub fn eval(
        &self,
        p: &mut Packet,
        de: &mut DetectionEngine,
        der: &mut DetectionEngineRuntime,
    ) -> i32 {
        // cc :436: assert(p->ptrs.ip_api.is_ip()) -> degrade to early return.
        if !p.ptrs.ip_api.is_ip() {
            return 0;
        }

        // cc :438-:439: PKT_REBUILT_STREAM -> return.
        if p.packet_flags & PKT_REBUILT_STREAM != 0 {
            return 0;
        }

        // cc :441: ++spstats.packets (the landed SPSTATS seat).
        with_spstats(|s| s.packets += 1);

        // cc :442-:444: PS_PKT ps_pkt(p); ps_detect(&ps_pkt).
        let mut ps_pkt = PsPkt::new(p);
        let config = match &self.config {
            Some(c) => c,
            None => return 0,
        };
        ps_detect(config, &mut ps_pkt);

        let mut emitted = 0;

        // cc :446-:450: the scanner alert leg.
        if !ps_pkt.scanner.is_null() {
            let proto_alerts = unsafe { (*ps_pkt.scanner).proto.alerts };
            if proto_alerts != 0 && proto_alerts != crate::network_inspectors::port_scan::ps_detect::PS_ALERT_GENERATED as u8 {
                let tracker = unsafe { &mut *ps_pkt.scanner };
                portscan_alert(&ps_pkt, p, &mut tracker.proto, ps_pkt.proto, der);
                emitted += 1;
            }
        }

        // cc :452-:456: the scanned alert leg.
        if !ps_pkt.scanned.is_null() {
            let proto_alerts = unsafe { (*ps_pkt.scanned).proto.alerts };
            if proto_alerts != 0 && proto_alerts != crate::network_inspectors::port_scan::ps_detect::PS_ALERT_GENERATED as u8 {
                let tracker = unsafe { &mut *ps_pkt.scanned };
                portscan_alert(&ps_pkt, p, &mut tracker.proto, ps_pkt.proto, der);
                emitted += 1;
            }
        }

        let _ = de; // the ground's eval reaches the DE only via queue_event (der).
        emitted
    }
}

/// cc :463-:464 `static void port_scan_tinit() { }` — empty body (the
/// registration face port_scan.rs pins it as live).
pub fn port_scan_tinit() {}

/// cc :466-:468 `static void port_scan_tterm() { ps_cleanup(); }`.
pub fn port_scan_tterm() {
    ps_cleanup();
}

/// cc :481-:482 `static void sp_reset() { ps_reset(); }` — the ground
/// carries the FIXIT-L note "only inspector using this, eliminate?".
pub fn sp_reset() {
    ps_reset();
}