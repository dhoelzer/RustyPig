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
//   - ArpSpoof::eval (arp_spoof.cc :165-:265): needs Packet/layer getters
//     (get_eth_layer/get_wifi_layer/get_arp_layer), DetectionEngine::queue_event,
//     asstats thread_local, Profile/arpPerfStats, WLAN_FLAG_* constants.
//   - ArpSpoof::show (arp_spoof.cc :159-:162) calls arp_config_show, which
//     needs ConfigLogger::log_option/log_list — no global LogEngine seat.
//   - asstats/arpPerfStats thread_local stats (arp_module.cc :38, arp_spoof.cc :92).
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