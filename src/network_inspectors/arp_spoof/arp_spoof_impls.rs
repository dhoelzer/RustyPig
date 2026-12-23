// Phase 3 unit 16 — arp_spoof pure-config subset.
//
// Additive landing of the config/inspection-support mass of ground
// network_inspectors/arp_spoof/arp_module.h (84 L / 2,512 B /
// md5 3fdef3d647da33a2bcbe6efdb9a26288) and
// network_inspectors/arp_spoof/arp_module.cc (132 L / 4,029 B /
// md5 f6890ac97b910e3c09be8135f0cd645b), plus the pure helpers of
// network_inspectors/arp_spoof/arp_spoof.cc (321 L / 9,615 B /
// md5 d1ec08d22871a01588817de8f32aa7cf).
//
// Faces landed (pure-config subset):
//   - MOD_NAME / MOD_HELP           arp_module.h :26, :27
//   - GID_ARP_SPOOF = 112           arp_module.h :29
//   - ARPSPOOF_* event ids 1..4     arp_module.h :31-:34
//   - IPMacEntry / ArpSpoofConfig   arp_module.h :39-:43, :47-:51
//   - to_hex_string                 arp_spoof.cc :105-:112
//   - lookup_ip_mac_entry_by_ip     arp_spoof.cc :98-:103
//   - ARP_BCAST                     arp_spoof.cc :90
//   - ARP_SPOOF_HOSTS_PARAMS        arp_module.cc :44-:53 (PT_IP4/PT_MAC rows)
//   - ARP_SPOOF_PARAMS              arp_module.cc :55-:61 (PT_LIST row)
//   - ARP_SPOOF_RULES               arp_module.cc :63-:70 (4 rows + terminator)
//   - ArpSpoofModule set/begin/end  arp_module.cc :89-:95, :107-:113, :118-:126
//   - arp_config_show               arp_spoof.cc :114-:130 (as Option<String>)
//
// DEFERRED (no Rust seat) — documented in wiki Deviations:
//   - ArpSpoof::show (arp_spoof.cc :159-:162) calls arp_config_show, which
//     needs ConfigLogger::log_option/log_list — no global LogEngine seat.
//   - arpPerfStats thread_local ProfileStats (arp_spoof.cc :92) — no Rust
//     ProfileStats type; the eval's `Profile profile(arpPerfStats)` scope
//     (cc :167) is dropped (DEVIATION (1) at eval). NOTE: the asstats
//     thread_local SimpleStats seat (arp_module.cc :38) LANDED this row —
//     the eval increments it (cc :219); see the ASSTATS seat below.
//   - ArpSpoofModule as Module subclass + get_pegs/get_counts/get_profile
//     faces (arp_module.cc :77-:87, :128-:132) — Module vtable unported here.
//   - Parameter PT_LIST/PT_IP4/PT_MAC sub-table range seat: Rust Parameter
//     is range-less (see norm_module_impls.rs precedent), so ARP_SPOOF_PARAMS
//     omits the arp_spoof_hosts_params sub-table pointer.

use crate::codecs::codec_module::RuleMap;
use crate::framework::parameter::{Parameter, Type};
use crate::framework::value::Value;
use crate::sfip::sf_ip::snort_inet_ntop_raw;
use crate::sfip::sf_returns::AF_INET;

/// ground: arp_module.h :26 `#define MOD_NAME "arp_spoof"`.
pub const MOD_NAME: &str = "arp_spoof";

/// ground: arp_module.h :27 `#define MOD_HELP "detect ARP attacks and anomalies"`.
pub const MOD_HELP: &str = "detect ARP attacks and anomalies";

/// ground: arp_module.h :29 `#define GID_ARP_SPOOF 112`.
pub const GID_ARP_SPOOF: u32 = 112;

/// ground: arp_module.h :31 `#define ARPSPOOF_UNICAST_ARP_REQUEST 1`.
pub const ARPSPOOF_UNICAST_ARP_REQUEST: u32 = 1;
/// ground: arp_module.h :32 `#define ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC 2`.
pub const ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC: u32 = 2;
/// ground: arp_module.h :33 `#define ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST 3`.
pub const ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST: u32 = 3;
/// ground: arp_module.h :34 `#define ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK 4`.
pub const ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK: u32 = 4;

/// ground: arp_module.h :39-:43 `struct IPMacEntry { uint32_t ipv4_addr;
/// uint8_t mac_addr[6]; }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpMacEntry {
    pub ipv4_addr: u32,
    pub mac_addr: [u8; 6],
}

/// ground: arp_module.h :45 `typedef std::vector<IPMacEntry> IPMacEntryList;`
pub type IpMacEntryList = Vec<IpMacEntry>;

/// ground: arp_module.h :47-:51 `struct ArpSpoofConfig { bool
/// check_overwrite = false; IPMacEntryList ipmel; }`.
#[derive(Debug, Clone, Default)]
pub struct ArpSpoofConfig {
    pub check_overwrite: bool,
    pub ipmel: IpMacEntryList,
}

/// ground: arp_spoof.cc :90 `static const uint8_t bcast[6] = {0xff x6}`.
pub const ARP_BCAST: [u8; 6] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];

/// ground: arp_module.cc :29-:36 the four `*_STR` rule-message macros.
pub const ARPSPOOF_UNICAST_ARP_REQUEST_STR: &str = "unicast ARP request";
pub const ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC_STR: &str =
    "ethernet/ARP mismatch for source hardware address";
pub const ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST_STR: &str =
    "ethernet/ARP mismatch for destination hardware address in reply";
pub const ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK_STR: &str =
    "attempted ARP cache overwrite attack";

/// ground: arp_module.cc :44-:53 `static const Parameter
/// arp_spoof_hosts_params[]` — 2 entries + PT_MAX sentinel. (PT_IP4/PT_MAC.)
pub static ARP_SPOOF_HOSTS_PARAMS: [Parameter; 3] = [
    // cc :46-:47 { "ip", PT_IP4, ... "host ip address" }
    Parameter { name: Some("ip"), ptype: Type::PtIp4, deflt: None },
    // cc :49-:50 { "mac", PT_MAC, ... "host mac address" }
    Parameter { name: Some("mac"), ptype: Type::PtMac, deflt: None },
    // cc :52 terminator
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// ground: arp_module.cc :55-:61 `static const Parameter s_params[]` —
/// 1 PT_LIST entry ("hosts") + PT_MAX sentinel. (The hosts sub-table
/// pointer is unrepresentable — Rust Parameter is range-less.)
pub static ARP_SPOOF_PARAMS: [Parameter; 2] = [
    // cc :57-:58 { "hosts", PT_LIST, arp_spoof_hosts_params, nullptr,
    //              "configure ARP cache overwrite attacks" }
    Parameter { name: Some("hosts"), ptype: Type::PtList, deflt: None },
    // cc :60 terminator
    Parameter { name: None, ptype: Type::PtMax, deflt: None },
];

/// ground: arp_module.cc :63-:70 `static const RuleMap s_rules[]` —
/// 4 rows + `{ 0, nullptr }` terminator.
pub static ARP_SPOOF_RULES: [RuleMap; 5] = [
    // cc :65
    RuleMap { sid: ARPSPOOF_UNICAST_ARP_REQUEST, msg: Some(ARPSPOOF_UNICAST_ARP_REQUEST_STR) },
    // cc :66
    RuleMap { sid: ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC, msg: Some(ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC_STR) },
    // cc :67
    RuleMap { sid: ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST, msg: Some(ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST_STR) },
    // cc :68
    RuleMap { sid: ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK, msg: Some(ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK_STR) },
    // cc :70 terminator
    RuleMap { sid: 0, msg: None },
];

/// ground: arp_spoof.cc :105-:112 `static std::string to_hex_string(const
/// uint8_t* data, size_t len)` — std::hex, setw(2), setfill('0').
pub fn to_hex_string(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// ground: arp_spoof.cc :98-:103 `static const IPMacEntry*
/// LookupIPMacEntryByIP(const IPMacEntryList&, uint32_t)` — first match or
/// None (ground returns nullptr).
pub fn lookup_ip_mac_entry_by_ip<'a>(ipmel: &'a IpMacEntryList, ipv4_addr: u32) -> Option<&'a IpMacEntry> {
    ipmel.iter().find(|p| p.ipv4_addr == ipv4_addr)
}

/// ground: arp_module.cc :89-:95 `ArpSpoofModule::set` — `v.is("ip")` ->
/// host.ipv4_addr = v.get_ip4(); else `v.is("mac")` -> v.get_mac(host.mac_addr).
/// Always returns true.
pub fn arp_spoof_set(host: &mut IpMacEntry, v: &Value) -> bool {
    if v.is("ip") {
        host.ipv4_addr = v.get_ip4();
    } else if v.is("mac") {
        host.mac_addr = v.get_mac();
    }
    true
}

/// ground: arp_module.cc :107-:113 `ArpSpoofModule::begin` — allocate config
/// (check_overwrite=false) if absent; memset host to zero.
pub fn arp_spoof_begin(config: &mut Option<ArpSpoofConfig>, host: &mut IpMacEntry) -> bool {
    if config.is_none() {
        *config = Some(ArpSpoofConfig { check_overwrite: false, ipmel: IpMacEntryList::new() });
    }
    *host = IpMacEntry::default();
    true
}

/// ground: arp_module.cc :118-:126 `ArpSpoofModule::end` — idx != 0 pushes
/// host onto ipmel; idx == 0 sets check_overwrite = !ipmel.empty().
pub fn arp_spoof_end(config: &mut ArpSpoofConfig, host: &IpMacEntry, idx: i32) -> bool {
    if idx != 0 {
        config.ipmel.push(*host);
    } else {
        config.check_overwrite = !config.ipmel.is_empty();
    }
    true
}

/// ground: arp_spoof.cc :114-:130 `static void arp_config_show(const
/// ArpSpoofConfig*)` — logs a "hosts" option + one "{ ip = .., mac = .. }"
/// list line per entry. Rust returns the composed lines as Option<String>
/// (None when ipmel empty, matching the early return at cc :115-:116); the
/// ConfigLogger::log_option/log_list sinks are deferred (no LogEngine seat).
/// IP stringification uses snort_inet_ntop (sf_ip.rs snort_inet_ntop_raw).
pub fn arp_config_show(config: &ArpSpoofConfig) -> Option<String> {
    if config.ipmel.is_empty() {
        return None;
    }
    let mut out = String::new();
    out.push_str("hosts\n");
    for ip in &config.ipmel {
        let ip_bytes = ip.ipv4_addr.to_be_bytes();
        let ip_str = snort_inet_ntop_raw(AF_INET, &ip_bytes, false).unwrap_or_default();
        out.push_str(&format!("{{ ip = {}, mac = {} }}\n", ip_str, to_hex_string(&ip.mac_addr)));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_hex_string_matches_ground_format() {
        // ground cc :105-:112 — setw(2), setfill('0'), std::hex (lowercase).
        assert_eq!(to_hex_string(&[0x29, 0xa2, 0x9a, 0x29, 0xa2, 0x9a]), "29a29a29a29a");
        assert_eq!(to_hex_string(&[0x00, 0x0f, 0x00, 0xf0, 0x0f, 0x00]), "000f00f00f00");
        assert_eq!(to_hex_string(&[]), "");
    }

    #[test]
    fn lookup_matches_first_entry() {
        let mel = vec![
            IpMacEntry { ipv4_addr: 0x0a0a0a0a, mac_addr: [1; 6] },
            IpMacEntry { ipv4_addr: 0xc0a82801, mac_addr: [2; 6] },
        ];
        assert_eq!(lookup_ip_mac_entry_by_ip(&mel, 0x0a0a0a0a).unwrap().mac_addr, [1; 6]);
        assert_eq!(lookup_ip_mac_entry_by_ip(&mel, 0xc0a82801).unwrap().mac_addr, [2; 6]);
        assert!(lookup_ip_mac_entry_by_ip(&mel, 0xdeadbeef).is_none());
    }

    #[test]
    fn set_populates_host() {
        let mut host = IpMacEntry::default();
        // ip branch: build a Value carrying a u32 and bind param "ip".
        let p = Box::leak(Box::new(Parameter { name: Some("ip"), ptype: Type::PtIp4, deflt: None }));
        let mut v = Value::from_u64(0x0a0a0a0a);
        v.set_param(p);
        assert!(arp_spoof_set(&mut host, &v));
        assert_eq!(host.ipv4_addr, 0x0a0a0a0a);
    }

    #[test]
    fn begin_then_end_pushes_and_flags() {
        let mut cfg: Option<ArpSpoofConfig> = None;
        let mut host = IpMacEntry { ipv4_addr: 7, mac_addr: [9; 6] };
        assert!(arp_spoof_begin(&mut cfg, &mut host));
        let c = cfg.as_mut().unwrap();
        assert!(!c.check_overwrite);
        // idx != 0 pushes
        assert!(arp_spoof_end(c, &host, 1));
        assert_eq!(c.ipmel.len(), 1);
        // idx == 0 flips the flag
        assert!(arp_spoof_end(c, &host, 0));
        assert!(c.check_overwrite);
    }

    #[test]
    fn config_show_empty_is_none() {
        let cfg = ArpSpoofConfig::default();
        assert!(arp_config_show(&cfg).is_none());
    }

    #[test]
    fn rule_ids_and_messages() {
        assert_eq!(ARP_SPOOF_RULES.len(), 5);
        assert_eq!(ARP_SPOOF_RULES[0].sid, 1);
        assert_eq!(ARP_SPOOF_RULES[4].sid, 0);
        assert!(ARP_SPOOF_RULES[4].msg.is_none());
    }
}

// ============================================================================
// U76 — the ARP-SPOOF RUNTIME face: ArpSpoof::eval + show + the as_api record
// ============================================================================
//
// Ground: network_inspectors/arp_spoof/arp_spoof.cc (321 L / 9,615 B /
// md5 d1ec08d22871a01588817de8f32aa7cf), the faces the pure-config header
// above deferred:
//
//   - ArpSpoof class + ctor/dtor/show     arp_spoof.cc :136-:163
//   - ArpSpoof::eval                      arp_spoof.cc :165-:265
//   - mod_ctor / mod_dtor / as_ctor / as_dtor   arp_spoof.cc :272-:283
//   - as_api registration record          arp_spoof.cc :285-:312
//   - nin_arp_spoof[] export array        arp_spoof.cc :314-:321
//
// The layer getters the eval rides (get_eth_layer / get_wifi_layer /
// get_arp_layer / get_root_layer + find_inner_layer) landed in
// src/protocols/layer.rs this row; the WLAN_FLAG_* flags landed in
// src/protocols/wlan.rs this row.

use crate::detection::detection_engine::{DetectionEngineRuntime, de_queue_event_ids};
use crate::file_api::file_inspect::{
    API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
};
use crate::framework::base_api::{BaseApi, PlugType, PLUGIN_SO_RELOAD};
use crate::framework::codec::PROTO_BIT__ARP;
use crate::framework::inspector::InspectorType;
use crate::framework::counts::SimpleStats;
use crate::network_inspectors::arp_spoof::arp_module::ArpSpoofModule;
use crate::protocols::arp::{ARPOP_REQUEST, ARPOP_REPLY};
use crate::protocols::eth::eth_types;
use crate::protocols::packet::{Packet, PROTO_BIT__ETH};
use crate::protocols::wlan::{WLAN_FLAG_FROMDS, WLAN_FLAG_TODS};

// ground: arp_module.cc :38 `THREAD_LOCAL SimpleStats asstats;` — the
// per-thread stats seat. The ground `++asstats.total_packets` (arp_spoof.cc
// :219) increments it and `ArpSpoofModule::get_counts()` (arp_module.cc
// :131-:132) exposes it via `reinterpret_cast<PegCount*>(&asstats)`. The
// ground file-static has no crate-level home, so the Rust twin lands it
// here as a thread_local seat (the data_bus.rs :39-:43 precedent);
// SimpleStats is Copy+Default (counts.rs), so the seat clones out. The
// ModuleVirt get_counts() seat stays None (DEVIATION (c) at arp_module.rs);
// asstats_total_packets() below is the read twin of the reinterpret_cast.
thread_local! {
    static ASSTATS: std::cell::Cell<SimpleStats> = std::cell::Cell::new(SimpleStats::default());
}

/// ground: arp_spoof.cc :219 `++asstats.total_packets;` — the per-thread
/// counter increment the eval rides after the hrd/pro gate.
fn asstats_increment() {
    ASSTATS.with(|seat| {
        let mut v = seat.get();
        v.total_packets += 1;
        seat.set(v);
    });
}

/// The read twin of the ground `get_counts()` reinterpret_cast (arp_module.cc
/// :131-:132): this thread's `asstats.total_packets`. Free seat so the twin
/// test can observe the increment (the ModuleVirt get_counts() seat stays
/// None per DEVIATION (c) at arp_module.rs).
pub fn asstats_total_packets() -> u64 {
    ASSTATS.with(|seat| seat.get().total_packets)
}

/// Read a little-endian u16 from a raw byte slice (the ntohs face — the
/// eval's `ntohs(ah->ea_hdr.ar_hrd)` etc. ride this; the ground reads the
/// wire bytes big-endian via ntohs, so the Rust twin reads them
/// big-endian too — from_be_bytes).
#[inline]
fn be_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// Read a big-endian (network-order) u32 from 4 raw bytes — the
/// `ah->arp_spa32` face (arp.h :38-:39 the union of arp_spa[4]/arp_spa32;
/// the wire is big-endian, so from_be_bytes).
#[inline]
fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Overlay helper: the layer getters (layer.rs) return `*const u8` (the
/// Layer::start bytes); the eval reads them as fixed-size slices. DEVIATION
/// (3): the raw-pointer-to-slice conversion is unsafe (the ground rides
/// typed pointers; the Rust twin rides the wire bytes). The caller
/// guarantees the layer is non-null and the header fits (the hrd/pro gate
/// at cc :215-:217 precedes the ARP overlay; the ETH/WIFI branches read
/// fixed-size heads).
#[inline]
unsafe fn layer_slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

/// ground: arp_spoof.cc :136-:147 `class ArpSpoof : public Inspector` —
/// the inspector face. The ctor (cc :149-:152) takes the module and pulls
/// its config via `mod->get_config()`; the dtor (cc :154-:157) deletes it.
/// DEVIATION (b, arp_module.rs): the config is OWNED (Option<...>), so the
/// dtor has no manual free — the value drops with the inspector.
#[derive(Default)]
pub struct ArpSpoof {
    /// cc :146 `ArpSpoofConfig* config;` — the module-transferred config
    /// (None when the module carried no config).
    config: Option<ArpSpoofConfig>,
}

impl ArpSpoof {
    /// ground: arp_spoof.cc :149-:152 `ArpSpoof::ArpSpoof(ArpSpoofModule*
    /// mod) { config = mod->get_config(); }` — the ownership transfer.
    pub fn new(module: &mut ArpSpoofModule) -> ArpSpoof {
        ArpSpoof {
            config: module.get_config(), // cc :151 `config = mod->get_config();`
        }
    }

    /// ground: arp_spoof.cc :159-:163 `ArpSpoof::show(const SnortConfig*)
    /// const` — `if (config) arp_config_show(config);`. The ground's
    /// arp_config_show rides ConfigLogger::log_option/log_list (cc :117/
    /// :127); the Rust arp_config_show (this file) returns the composed
    /// lines as Option<String> (the no-LogEngine-seat posture, documented
    /// at arp_config_show). The show face returns that Option.
    pub fn show(&self) -> Option<String> {
        match &self.config {
            Some(cfg) => arp_config_show(cfg), // cc :161-:162
            None => None,                      // cc :160 `if (config)` gate
        }
    }

    /// ground: arp_spoof.cc :165-:265 `ArpSpoof::eval(Packet* p)`.
    ///
    /// DEVIATIONS (ground-cited, one per unrepresentable face):
    ///
    /// (1) `Profile profile(arpPerfStats)` (cc :167) — the profiler scope
    ///     guard has NO landed Rust owner (the 18a data-free posture; the
    ///     U74 capture_module.rs :20 posture). Dropped, cited here.
    ///
    /// (2) `assert(p->proto_bits & PROTO_BIT__ARP)` (cc :170) — the
    ///     un-assert posture (the ips_msg.rs :144 precedent): the gate
    ///     rides as a debug_assert + an early return when the bit is
    ///     absent (the C caller guarantees the registration; the Rust
    ///     face must not fault on an unregistered packet).
    ///
    /// (3) `const eth::EtherHdr* eh = layer::get_eth_layer(p)` (cc :177) —
    ///     the Rust get_eth_layer (layer.rs) returns the Layer::start
    ///     BYTES; the eval overlays the 14-byte EtherHdr shape (eth.h
    ///     :44-:48: dst[6], src[6], type[2]) off those bytes. Same for the
    ///     WifiHdr (24-byte 3-address, wlan.h :29-:37) and the EtherARP
    ///     (28-byte, arp.h :32-:44) overlays.
    ///
    /// (4) `DetectionEngine::queue_event(GID, SID)` (cc :226/:231/:238/
    ///     :243/:262) — the static seat has no Rust owner; the eval rides
    ///     de_queue_event_ids(GID_ARP_SPOOF, sid, der) over a threaded
    ///     `der: &mut DetectionEngineRuntime` (the ps_alert.rs U71
    ///     precedent, ps_alert.rs :115/:138).
    ///
    /// (5) `++asstats.total_packets` (cc :219) — LANDED: the eval
    ///     increments the ASSTATS thread_local seat (arp_module.cc :38
    ///     `THREAD_LOCAL SimpleStats asstats;`) via asstats_increment().
    pub fn eval(&self, p: &Packet, der: &mut DetectionEngineRuntime) {
        // cc :167 `Profile profile(arpPerfStats);` — DEVIATION (1): dropped.
        // cc :170 `assert(p->proto_bits & PROTO_BIT__ARP);` — DEVIATION (2):
        // the ground assert is a hard precondition (the inspector only ever
        // sees ARP packets — the as_api proto_bits gate at cc :301). The
        // Rust twin rides an early-return instead of a debug_assert so the
        // no-ARP-bit path is a safe no-op (the ground would abort).
        if (p.proto_bits & PROTO_BIT__ARP) == 0 {
            return; // the un-assert early-return (DEVIATION (2))
        }

        // cc :175-:208: the ETH branch vs the WIFI branch dst/src selection.
        let dst_mac_addr: [u8; 6];
        let src_mac_addr: [u8; 6];

        if (p.proto_bits & PROTO_BIT__ETH) != 0 {
            // cc :175-:180
            let Some(eh_bytes) = p.get_eth_layer() else {
                return; // the ground would fault on nullptr; the Rust gate
            };
            // DEVIATION (3): overlay the 14-byte EtherHdr (eth.h :44-:48).
            // ether_dst = bytes[0..6], ether_src = bytes[6..12].
            let eh = unsafe { layer_slice(eh_bytes, 14) };
            let mut dst = [0u8; 6];
            let mut src = [0u8; 6];
            dst.copy_from_slice(&eh[0..6]); // cc :178 ether_dst
            src.copy_from_slice(&eh[6..12]); // cc :179 ether_src
            dst_mac_addr = dst;
            src_mac_addr = src;
        } else {
            // cc :183-:208: the WIFI branch.
            let Some(wifi_bytes) = p.get_wifi_layer() else {
                return; // cc :185-:186 `if (wifih == nullptr) return;`
            };
            // DEVIATION (3): overlay the 30-byte packed WifiHdr (the Rust
            // twin wlan.rs :11-:28 is #[repr(C, packed)], so all fields
            // are packed with no padding): frame_control u16 (0..2),
            // duration_id u16 (2..4), addr1[6] (4..10), addr2[6] (10..16),
            // addr3[6] (16..22), seq_control u16 (22..24), addr4[6]
            // (24..30). NOTE: the C struct (wlan.h :29-:37) is NOT
            // packed, but the Rust twin is; the eval rides the Rust
            // layout (the wire bytes are read via the packed offsets).
            let wifi = unsafe { layer_slice(wifi_bytes, 30) };
            let frame_control = u16::from_le_bytes([wifi[0], wifi[1]]);
            let mut addr1 = [0u8; 6];
            let mut addr2 = [0u8; 6];
            let mut addr3 = [0u8; 6];
            let mut addr4 = [0u8; 6];
            addr1.copy_from_slice(&wifi[4..10]); // wlan.h :32
            addr2.copy_from_slice(&wifi[10..16]); // wlan.h :33
            addr3.copy_from_slice(&wifi[16..22]); // wlan.h :34
            addr4.copy_from_slice(&wifi[24..30]); // wlan.h :36 (packed offset 24)

            if (frame_control & WLAN_FLAG_TODS) != 0 && (frame_control & WLAN_FLAG_FROMDS) != 0 {
                // cc :189-:193
                dst_mac_addr = addr3; // cc :191
                src_mac_addr = addr4; // cc :192
            } else if (frame_control & WLAN_FLAG_TODS) != 0 {
                // cc :195-:198
                src_mac_addr = addr2; // cc :196
                dst_mac_addr = addr3; // cc :197
            } else if (frame_control & WLAN_FLAG_FROMDS) != 0 {
                // cc :200-:203
                dst_mac_addr = addr1; // cc :201
                src_mac_addr = addr3; // cc :202
            } else {
                // cc :205-:206
                dst_mac_addr = addr1; // cc :205
                src_mac_addr = addr2; // cc :206
            }
        }

        // cc :210-:217: the ARP layer + the hrd/pro guard.
        let Some(arp_bytes) = p.get_arp_layer() else {
            return; // cc :213-:214 `if(!ah) return;`
        };
        // DEVIATION (3): overlay the 28-byte EtherARP (arp.h :32-:44):
        // ea_hdr {ar_hrd u16, ar_pro u16, ar_hln u8, ar_pln u8, ar_op
        // u16}, arp_sha[6], arp_spa[4], arp_tha[6], arp_tpa[4].
        let ah = unsafe { layer_slice(arp_bytes, 28) };
        let ar_hrd = be_u16(&ah[0..2]); // arp.h :25 (ar_hrd)
        let ar_pro = be_u16(&ah[2..4]); // arp.h :26 (ar_pro)
        // cc :215-:217: `ntohs(ar_hrd) != 0x0001 || ntohs(ar_pro) !=
        // ETHERNET_TYPE_IP` -> return.
        if ar_hrd != 0x0001 || ar_pro != eth_types::ETHERTYPE_IP {
            return;
        }

        // cc :219 `++asstats.total_packets;` — the ground increments the
        // THREAD_LOCAL SimpleStats (arp_module.cc :38); the Rust twin rides
        // the ASSTATS thread_local seat (asstats_increment()).
        asstats_increment();

        // cc :221-:250: the switch on ntohs(ar_op).
        // arp.h :29 (ar_op): the packed EA header is ar_hrd[0..2] +
        // ar_pro[2..4] + ar_hln[4] + ar_pln[5] + ar_op[6..8], so ar_op
        // rides bytes 6..8 (the 8-byte ea_hdr ends at 8).
        let ar_op = be_u16(&ah[6..8]);
        match ar_op {
            ARPOP_REQUEST => {
                // cc :222-:232
                if dst_mac_addr != ARP_BCAST {
                    // cc :223-:225
                    de_queue_event_ids(GID_ARP_SPOOF, ARPSPOOF_UNICAST_ARP_REQUEST, der); // cc :226
                } else if src_mac_addr != arp_sha(ah) {
                    // cc :228-:230
                    de_queue_event_ids(GID_ARP_SPOOF, ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC, der); // cc :231
                }
            }
            ARPOP_REPLY => {
                // cc :233-:245
                if src_mac_addr != arp_sha(ah) {
                    // cc :234-:236
                    de_queue_event_ids(GID_ARP_SPOOF, ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC, der); // cc :238
                } else if dst_mac_addr != arp_tha(ah) {
                    // cc :240-:242
                    de_queue_event_ids(GID_ARP_SPOOF, ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST, der); // cc :243
                }
            }
            _ => {} // the ground switch has no default arm
        }

        // cc :252-:253: the overwrite gate.
        let Some(cfg) = &self.config else {
            return; // the ground derefs config without a null check; the
                    // Rust null-gate (the end() posture, arp_module.rs)
        };
        if !cfg.check_overwrite {
            return; // cc :253
        }

        // cc :255-:264: the cache-overwrite lookup + alert.
        // arp.h :38 (arp_spa32): the packed EtherARP is ea_hdr[0..8] +
        // arp_sha[8..14] + arp_spa/arp_spa32[14..18] + arp_tha[18..24] +
        // arp_tpa[24..28], so the sender protocol address rides bytes 14..18.
        let arp_spa32 = be_u32(&ah[14..18]);
        if let Some(ipme) = lookup_ip_mac_entry_by_ip(&cfg.ipmel, arp_spa32) {
            // cc :256-:257
            let cmp_ether_src = src_mac_addr != ipme.mac_addr; // cc :258
            let cmp_arp_sha = arp_sha(ah) != ipme.mac_addr; // cc :259
            // cc :262-:263: `if (cmp_ether_src || cmp_arp_sha)`
            if cmp_ether_src || cmp_arp_sha {
                de_queue_event_ids(GID_ARP_SPOOF, ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK, der); // cc :262
            }
        }
    }
}

/// Overlay helper: the 6-byte `arp_sha` (sender hardware address) off the
/// 28-byte EtherARP bytes (arp.h :40, packed offset 8..14 — right after the
/// 8-byte ea_hdr). DEVIATION (3): the raw-bytes overlay.
#[inline]
fn arp_sha(arp_bytes: &[u8]) -> [u8; 6] {
    let mut a = [0u8; 6];
    a.copy_from_slice(&arp_bytes[8..14]);
    a
}

/// Overlay helper: the 6-byte `arp_tha` (target hardware address) off the
/// 28-byte EtherARP bytes (arp.h :46, packed offset 18..24 — after the
/// 8-byte ea_hdr + arp_sha[6] + arp_spa[4]). DEVIATION (3): the raw-bytes
/// overlay.
#[inline]
fn arp_tha(arp_bytes: &[u8]) -> [u8; 6] {
    let mut a = [0u8; 6];
    a.copy_from_slice(&arp_bytes[18..24]);
    a
}

// ============================================================================
// as_api registration record (ground cc:272-:321)
// ============================================================================

/// mod_ctor / mod_dtor liveness pins — the InspectApiRecord has NO
/// mod_ctor/mod_dtor slots (file_inspect.rs:486-508), so the module
/// ctor/dtor liveness rides separate constants (the port_scan.rs /
/// packet_capture.rs MOD_CTOR_LIVE/MOD_DTOR_LIVE law).
/// ground cc:272-275: static Module* mod_ctor() { return new
/// ArpSpoofModule; }  static void mod_dtor(Module* m) { delete m; }
pub const MOD_CTOR_LIVE: bool = true;
pub const MOD_DTOR_LIVE: bool = true;

/// as_ctor / as_dtor liveness pins — ground cc:277-283:
///   static Inspector* as_ctor(Module* m) { return new
///   ArpSpoof(static_cast<ArpSpoofModule*>(m)); }
///   static void as_dtor(Inspector* p) { delete p; }
pub const AS_CTOR_LIVE: bool = true;
pub const AS_DTOR_LIVE: bool = true;

/// as_api - ground cc:285-312:
///   InspectApi as_api = {
///       { PT_INSPECTOR, sizeof(InspectApi), INSAPI_VERSION, 0,
///         PLUGIN_SO_RELOAD, API_OPTIONS, MOD_NAME, MOD_HELP,
///         mod_ctor, mod_dtor },
///       IT_NETWORK, PROTO_BIT__ARP,
///       nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
///       as_ctor, as_dtor, nullptr, nullptr };
/// The InspectApiRecord (file_inspect.rs:486-508) is the landed 20-field
/// record shape; the null faces ride as None/""/false (the packet_capture
/// registration-only law). The mod_ctor/mod_dtor slots have no record
/// counterpart; the liveness pins above record them.
pub const ARP_SPOOF_API: InspectApiRecord = InspectApiRecord {
    ptype: PT_INSPECTOR,
    size: PROBE_SIZEOF_INSPECT_API,
    api_version: INSAPI_VERSION,
    version: 0,
    features: PLUGIN_SO_RELOAD,
    options: API_OPTIONS,
    name: MOD_NAME,
    help: MOD_HELP,
    itype: InspectorType::Network as u32, // IT_NETWORK (inspector.h :250)
    proto_bits: PROTO_BIT__ARP,           // cc :301
    buffers: None,                        // cc :302 nullptr
    service: "",                          // cc :303 nullptr -> ""
    pinit: false,                         // cc :304 nullptr
    pterm: false,                         // cc :305 nullptr
    tinit: false,                         // cc :306 nullptr
    tterm: false,                         // cc :307 nullptr
    ctor: AS_CTOR_LIVE,                   // cc :308 as_ctor
    dtor: AS_DTOR_LIVE,                   // cc :309 as_dtor
    ssn: false,                           // cc :310 nullptr
    reset: false,                         // cc :311 nullptr
};

/// nin_arp_spoof - ground cc:314-321:
///   const BaseApi* nin_arp_spoof[] = { &as_api.base, nullptr };
/// (Under BUILDING_SO the ground exports the same array as
/// `SO_PUBLIC const BaseApi* snort_plugins[]` — cc:314-317.)
/// The registration entry: the as_api base pointer + the null sentinel.
pub const NIN_ARP_SPOOF: [Option<&InspectApiRecord>; 2] = [Some(&ARP_SPOOF_API), None];

// ============================================================================
// record->BaseApi bridge + 'static nin storage + load face
// (Class A inspector campaign task 3; ground arp_spoof.cc:285-:321)
// ============================================================================

/// Bridge an InspectApiRecord to its BaseApi head (base_api.h:74-:86; the
/// record's base prefix by construction of the C struct — ground as_api
/// base seat, cc:285-:298). Slot map: plugin_type=PT_INSPECTOR (cc:288),
/// size=the 152 probe pin (cc:289, never Rust size_of), api_version=
/// INSAPI_VERSION (cc:290), version (cc:291), features=PLUGIN_SO_RELOAD
/// (cc:292), name=MOD_NAME (cc:294), help=MOD_HELP (cc:295). options: the
/// ground seat `const char* options` (base_api.h:81) fed from
/// API_OPTIONS (cc:293, a 0 constant); the Rust record stores it as u32
/// (file_inspect.rs:492 `pub options: u32`), so the head face maps it to
/// None — the load walk never dereferences the C string (register_plugin
/// plugin_manager.rs:910-:963 reads name/type only).
pub const fn inspector_record_to_base_api(r: &InspectApiRecord) -> BaseApi {
    BaseApi {
        plugin_type: PlugType::PtInspector,
        size: r.size as u32,
        api_version: r.api_version,
        version: r.version,
        features: r.features,
        options: None, // cc:293 API_OPTIONS=0 -> None (see doc above)
        name: Some(r.name),
        help: Some(r.help),
    }
}

/// cc:316-:320 `const BaseApi* nin_arp_spoof[] = { &as_api.base,
/// nullptr };` as 'static storage: PluginManager stores the api pointer
/// long-term (plugin_manager.rs:962 `api as *const BaseApi as *const c_void`
/// into the plug map), so the load face must point at 'static storage, not
/// a call-local Vec (a stack Vec would dangle in the map). ONE real entry;
/// the cc:320 nullptr rides the slice length (the 19p posture).
static NIN_ARP_SPOOF_STORAGE: [BaseApi; 1] = [inspector_record_to_base_api(&ARP_SPOOF_API)];

/// The load face: `&[&BaseApi]` — the single cc:319 `&as_api.base,` head.
static NIN_ARP_SPOOF_REFS: [&'static BaseApi; 1] = [&NIN_ARP_SPOOF_STORAGE[0]];

/// cc:314-:321 nin_arp_spoof[] as the loader consumes it —
/// network_inspectors.cc:73 `PluginManager::load_plugins(nin_arp_spoof);`.
/// ONE real head; the cc:320 nullptr terminator is implicit in the slice
/// length (the 19p posture). The record-level walk above (NIN_ARP_SPOOF)
/// stays as the InspectApiRecord-shape twin.
pub fn nin_arp_spoof_api_refs() -> &'static [&'static BaseApi] {
    &NIN_ARP_SPOOF_REFS
}