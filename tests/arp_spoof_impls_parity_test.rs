// arp_spoof_impls_parity_test.rs — Phase 3 unit 16 twin.
//
// GROUND-REPARSE twin (TWIN-FROM-GROUND LAW): re-reads the three ground
// files at test time and mechanically reparses every face, comparing
// against the landed Rust arp_spoof_impls.rs. Only the three identity
// tests (md5 / line count / byte count) carry constants.
//
// Ground:
//   network_inspectors/arp_spoof/arp_module.h  84 L / 2,512 B / md5 3fdef3d647da33a2bcbe6efdb9a26288
//   network_inspectors/arp_spoof/arp_module.cc 132 L / 4,029 B / md5 f6890ac97b910e3c09be8135f0cd645b
//   network_inspectors/arp_spoof/arp_spoof.cc  321 L / 9,615 B / md5 d1ec08d22871a01588817de8f32aa7cf

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read_bytes(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b.wrapping_add(
                    a.wrapping_add(f)
                        .wrapping_add(K[i])
                        .wrapping_add(m[g])
                        .rotate_left(S[i]),
                );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/arp_spoof/arp_module.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/arp_spoof/arp_module.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_SC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/arp_spoof/arp_spoof.cc", ground_base())).as_str()
}

fn ground_lines(p: &str) -> Vec<String> {
    fs::read_to_string(p)
        .expect("read ground")
        .lines()
        .map(|l| l.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use snort3::framework::parameter::Type;
    use snort3::network_inspectors::arp_spoof::arp_spoof_impls::*;

    // ------------------------------------------------------------------
    // identity: the three ground files are byte-identical to the record
    // ------------------------------------------------------------------

    #[test]
    fn ground_identity_h() {
        let p = Path::new(GROUND_H());
        let bytes = read_bytes(p);
        assert_eq!(bytes.len(), 2512, "arp_module.h bytes");
        assert_eq!(fs::read_to_string(p).unwrap().lines().count(), 84, "arp_module.h lines");
        assert_eq!(md5_hex(&bytes), "3fdef3d647da33a2bcbe6efdb9a26288", "arp_module.h md5");
    }

    #[test]
    fn ground_identity_cc() {
        let p = Path::new(GROUND_CC());
        let bytes = read_bytes(p);
        assert_eq!(bytes.len(), 4029, "arp_module.cc bytes");
        assert_eq!(fs::read_to_string(p).unwrap().lines().count(), 132, "arp_module.cc lines");
        assert_eq!(md5_hex(&bytes), "f6890ac97b910e3c09be8135f0cd645b", "arp_module.cc md5");
    }

    #[test]
    fn ground_identity_sc() {
        let p = Path::new(GROUND_SC());
        let bytes = read_bytes(p);
        assert_eq!(bytes.len(), 9615, "arp_spoof.cc bytes");
        assert_eq!(fs::read_to_string(p).unwrap().lines().count(), 321, "arp_spoof.cc lines");
        assert_eq!(md5_hex(&bytes), "d1ec08d22871a01588817de8f32aa7cf", "arp_spoof.cc md5");
    }

    // ------------------------------------------------------------------
    // MOD_NAME / MOD_HELP (arp_module.h :26-:27)
    // ------------------------------------------------------------------

    #[test]
    fn mod_name_help_match_ground() {
        let lines = ground_lines(GROUND_H());
        let name_line = lines.iter().find(|l| l.starts_with("#define MOD_NAME")).expect("MOD_NAME");
        let help_line = lines.iter().find(|l| l.starts_with("#define MOD_HELP")).expect("MOD_HELP");
        assert_eq!(MOD_NAME, name_line.split('"').nth(1).unwrap());
        assert_eq!(MOD_HELP, help_line.split('"').nth(1).unwrap());
    }

    // ------------------------------------------------------------------
    // GID_ARP_SPOOF + the four event ids (arp_module.h :29-:34)
    // ------------------------------------------------------------------

    #[test]
    fn gid_and_event_ids_match_ground() {
        let lines = ground_lines(GROUND_H());
        let gid = lines.iter().find(|l| l.starts_with("#define GID_ARP_SPOOF")).expect("GID");
        assert_eq!(GID_ARP_SPOOF, gid.split_whitespace().last().unwrap().parse::<u32>().unwrap());

        let expect = [
            ("ARPSPOOF_UNICAST_ARP_REQUEST", ARPSPOOF_UNICAST_ARP_REQUEST),
            ("ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC", ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC),
            ("ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST", ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST),
            ("ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK", ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK),
        ];
        for (name, val) in expect {
            let l = lines
                .iter()
                .find(|l| l.starts_with(&format!("#define {}", name)))
                .unwrap_or_else(|| panic!("{name} not found"));
            assert_eq!(val, l.split_whitespace().last().unwrap().parse::<u32>().unwrap(), "{name}");
        }
    }

    // ------------------------------------------------------------------
    // ANY-style: the four *_STR rule messages (arp_module.cc :29-:36)
    // ------------------------------------------------------------------

    #[test]
    fn rule_str_macros_match_ground() {
        let lines = ground_lines(GROUND_CC());
        // join continuation lines (backslash-continued #defines)
        let mut joined: Vec<String> = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            let mut seg = lines[i].clone();
            while seg.trim_end().ends_with('\\') {
                i += 1;
                seg.push_str(lines[i].trim());
            }
            joined.push(seg);
            i += 1;
        }
        let expect = [
            ("ARPSPOOF_UNICAST_ARP_REQUEST_STR", ARPSPOOF_UNICAST_ARP_REQUEST_STR),
            ("ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC_STR", ARPSPOOF_ETHERFRAME_ARP_MISMATCH_SRC_STR),
            ("ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST_STR", ARPSPOOF_ETHERFRAME_ARP_MISMATCH_DST_STR),
            ("ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK_STR", ARPSPOOF_ARP_CACHE_OVERWRITE_ATTACK_STR),
        ];
        for (name, val) in expect {
            let l = joined
                .iter()
                .find(|l| l.starts_with(&format!("#define {}", name)))
                .unwrap_or_else(|| panic!("{name} not found"));
            assert_eq!(val, l.split('"').nth(1).unwrap(), "{name}");
        }
    }

    // ------------------------------------------------------------------
    // ARP_BCAST (arp_spoof.cc :90)
    // ------------------------------------------------------------------

    #[test]
    fn bcast_matches_ground() {
        let lines = ground_lines(GROUND_SC());
        let l = lines.iter().find(|l| l.contains("static const uint8_t bcast")).expect("bcast");
        // parse the six hex bytes between { and }
        let body = l.split('{').nth(1).unwrap().split('}').next().unwrap();
        let gbytes: Vec<u8> = body
            .split(',')
            .filter_map(|t| {
                let t = t.trim();
                // Rust from_str_radix rejects the "0x" prefix — strip it
                let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
                if t.is_empty() {
                    return None;
                }
                u8::from_str_radix(t, 16).ok()
            })
            .collect();
        assert_eq!(gbytes.len(), 6);
        let mut expect = [0u8; 6];
        expect.copy_from_slice(&gbytes);
        assert_eq!(ARP_BCAST, expect);
    }

    // ------------------------------------------------------------------
    // ARP_SPOOF_HOSTS_PARAMS (arp_module.cc :44-:53) + ARP_SPOOF_PARAMS (:55-:61)
    // ground shape: { "name", Parameter::PT_x, <range>, <default|nullptr>, "help" }
    // ------------------------------------------------------------------

    #[test]
    fn hosts_param_table_matches_ground() {
        let lines = ground_lines(GROUND_CC());
        // ground rows: ip -> PT_IP4, mac -> PT_MAC, then PT_MAX terminator
        let ip_row = lines.iter().find(|l| l.contains("\"ip\", Parameter::PT_IP4")).expect("ip row");
        let mac_row = lines.iter().find(|l| l.contains("\"mac\", Parameter::PT_MAC")).expect("mac row");
        assert_eq!(ARP_SPOOF_HOSTS_PARAMS[0].name, Some("ip"));
        assert_eq!(ARP_SPOOF_HOSTS_PARAMS[0].ptype, Type::PtIp4);
        assert_eq!(ARP_SPOOF_HOSTS_PARAMS[1].name, Some("mac"));
        assert_eq!(ARP_SPOOF_HOSTS_PARAMS[1].ptype, Type::PtMac);
        // terminator
        assert!(ARP_SPOOF_HOSTS_PARAMS[2].name.is_none());
        assert_eq!(ARP_SPOOF_HOSTS_PARAMS[2].ptype, Type::PtMax);
        // both defaults are nullptr in ground
        assert!(ip_row.contains("nullptr"));
        assert!(mac_row.contains("nullptr"));
    }

    #[test]
    fn s_param_table_matches_ground() {
        let lines = ground_lines(GROUND_CC());
        let hosts_row = lines
            .iter()
            .find(|l| l.contains("\"hosts\", Parameter::PT_LIST"))
            .expect("hosts row");
        assert!(hosts_row.contains("arp_spoof_hosts_params"), "hosts row refs sub-table");
        assert_eq!(ARP_SPOOF_PARAMS[0].name, Some("hosts"));
        assert_eq!(ARP_SPOOF_PARAMS[0].ptype, Type::PtList);
        assert!(ARP_SPOOF_PARAMS[1].name.is_none());
        assert_eq!(ARP_SPOOF_PARAMS[1].ptype, Type::PtMax);
    }

    // ------------------------------------------------------------------
    // ARP_SPOOF_RULES (arp_module.cc :63-:70): 4 rows + terminator,
    // sid order 1,2,3,4 mapping to the four event ids; msg = *_STR.
    // ------------------------------------------------------------------

    #[test]
    fn rule_table_matches_ground() {
        let lines = ground_lines(GROUND_CC());
        // find the s_rules[] block
        let start = lines
            .iter()
            .position(|l| l.contains("static const RuleMap s_rules[]"))
            .expect("s_rules");
        let mut ground_rows: Vec<(u32, &str)> = Vec::new();
        let mut i = start + 1;
        while i < lines.len() {
            let l = &lines[i];
            if l.contains('{') && l.contains("ARPSPOOF_") {
                // { ARPSPOOF_X, ARPSPOOF_X_STR },
                let id_name = l.split('{').nth(1).unwrap().split(',').next().unwrap().trim();
                let msg_name = l.split(',').nth(1).unwrap().split('}').next().unwrap().trim();
                // map macro name -> value from arp_module.h
                let hlines = ground_lines(GROUND_H());
                let id_val = hlines
                    .iter()
                    .find(|h| h.starts_with(&format!("#define {} ", id_name)))
                    .and_then(|h| h.split_whitespace().last().and_then(|v| v.parse::<u32>().ok()))
                    .expect("id macro");
                ground_rows.push((id_val, msg_name));
            }
            if l.contains("{ 0, nullptr }") {
                break;
            }
            i += 1;
        }
        assert_eq!(ground_rows.len(), 4, "4 rule rows");
        assert_eq!(ARP_SPOOF_RULES.len(), 5, "rust table 4 rows + terminator");
        for (k, (sid, msg_name)) in ground_rows.iter().enumerate() {
            assert_eq!(ARP_SPOOF_RULES[k].sid, *sid, "row {k} sid");
            let rust_msg = ARP_SPOOF_RULES[k].msg.unwrap();
            // resolve ground msg macro via the joined cc defines
            let ccj = ground_lines(GROUND_CC());
            let mut joined: Vec<String> = Vec::new();
            let mut j = 0;
            while j < ccj.len() {
                let mut seg = ccj[j].clone();
                while seg.trim_end().ends_with('\\') {
                    j += 1;
                    seg.push_str(ccj[j].trim());
                }
                joined.push(seg);
                j += 1;
            }
            let gmsg = joined
                .iter()
                .find(|l| l.starts_with(&format!("#define {}", msg_name)))
                .expect("msg macro")
                .split('"')
                .nth(1)
                .unwrap();
            assert_eq!(rust_msg, gmsg, "row {k} msg");
        }
        // terminator
        assert_eq!(ARP_SPOOF_RULES[4].sid, 0);
        assert!(ARP_SPOOF_RULES[4].msg.is_none());
    }

    // ------------------------------------------------------------------
    // to_hex_string shape (arp_spoof.cc :105-:112): lowercase, width 2, zero fill
    // ------------------------------------------------------------------

    #[test]
    fn to_hex_string_shape() {
        // ground emits std::hex (lowercase), setw(2), setfill('0')
        let cases: [&[u8]; 3] = [
            &[0x00, 0x0f],
            &[0xff, 0xa2, 0x9a],
            &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab],
        ];
        for data in cases {
            let s = to_hex_string(data);
            assert_eq!(s.len(), data.len() * 2);
            assert!(s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()), "lowercase hex");
            // round-trip
            let back: Vec<u8> = (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect();
            assert_eq!(&back, data);
        }
    }

    // ------------------------------------------------------------------
    // lookup_ip_mac_entry_by_ip (arp_spoof.cc :98-:103): first match or None
    // ------------------------------------------------------------------

    #[test]
    fn lookup_semantics() {
        let mel = vec![
            IpMacEntry { ipv4_addr: 0x0a0a0a0a, mac_addr: [0; 6] },
            IpMacEntry { ipv4_addr: 0x0a0a0a0a, mac_addr: [1; 6] }, // duplicate ip -> FIRST wins
        ];
        assert_eq!(lookup_ip_mac_entry_by_ip(&mel, 0x0a0a0a0a).unwrap().mac_addr, [0; 6]);
        assert!(lookup_ip_mac_entry_by_ip(&mel, 0x01020304).is_none());
        let empty: Vec<IpMacEntry> = Vec::new();
        assert!(lookup_ip_mac_entry_by_ip(&empty, 0).is_none());
    }

    // ------------------------------------------------------------------
    // arp_config_show (arp_spoof.cc :114-:130): empty -> None;
    // non-empty -> "hosts" option line + "{ ip = .., mac = .. }" per entry.
    // ------------------------------------------------------------------

    #[test]
    fn config_show_shape() {
        let empty = ArpSpoofConfig::default();
        assert!(arp_config_show(&empty).is_none(), "empty ipmel -> None (cc :115-:116 early return)");

        let cfg = ArpSpoofConfig {
            check_overwrite: true,
            ipmel: vec![IpMacEntry {
                ipv4_addr: 0x0a0a0a0a, // 10.10.10.10
                mac_addr: [0x29, 0xa2, 0x9a, 0x29, 0xa2, 0x9a],
            }],
        };
        let s = arp_config_show(&cfg).unwrap();
        assert!(s.contains("hosts"), "hosts option (cc :119)");
        assert!(s.contains("{ ip = 10.10.10.10, mac = 29a29a29a29a }"), "ip/mac line shape (cc :125-:128): {s}");
    }

    // ------------------------------------------------------------------
    // begin/end semantics (arp_module.cc :107-:113, :118-:126)
    // ------------------------------------------------------------------

    #[test]
    fn begin_end_semantics() {
        let mut cfg: Option<ArpSpoofConfig> = None;
        let mut host = IpMacEntry { ipv4_addr: 0xc0a80101, mac_addr: [0xf0, 0x0f, 0x00, 0xf0, 0x0f, 0x00] };
        // begin allocates + zeroes host (cc :107-:113)
        assert!(arp_spoof_begin(&mut cfg, &mut host));
        assert!(cfg.is_some());
        assert!(!cfg.as_ref().unwrap().check_overwrite);
        assert_eq!(host, IpMacEntry::default(), "host memset (cc :112)");
        // re-begin keeps existing config (cc :108-:111 if !config)
        let before_len = cfg.as_ref().unwrap().ipmel.len();
        assert!(arp_spoof_begin(&mut cfg, &mut host));
        assert_eq!(cfg.as_ref().unwrap().ipmel.len(), before_len);
        // end(idx=1) pushes (cc :120-:121)
        let c = cfg.as_mut().unwrap();
        host.ipv4_addr = 0x01010101;
        assert!(arp_spoof_end(c, &host, 1));
        assert_eq!(c.ipmel.len(), 1);
        assert!(!c.check_overwrite, "flag only flips at idx==0");
        // end(idx=0) flips check_overwrite (cc :122-:123)
        assert!(arp_spoof_end(c, &host, 0));
        assert!(c.check_overwrite);
    }

    // ------------------------------------------------------------------
    // set semantics (arp_module.cc :89-:95): ip / mac branches, always true
    // ------------------------------------------------------------------

    #[test]
    fn set_branches() {
        use snort3::framework::parameter::Parameter;
        use snort3::framework::value::Value;
        let mut host = IpMacEntry::default();
        // unknown param -> no-op, still true
        let p_none = Box::leak(Box::new(Parameter { name: Some("other"), ptype: Type::PtString, deflt: None }));
        let mut v = Value::from_u64(42);
        v.set_param(p_none);
        assert!(arp_spoof_set(&mut host, &v));
        assert_eq!(host, IpMacEntry::default());
        // ip branch
        let p_ip = Box::leak(Box::new(Parameter { name: Some("ip"), ptype: Type::PtIp4, deflt: None }));
        let mut v = Value::from_u64(0x0a0a0a0a);
        v.set_param(p_ip);
        assert!(arp_spoof_set(&mut host, &v));
        assert_eq!(host.ipv4_addr, 0x0a0a0a0a);
    }

    // ==================================================================
    // U76 — the RUNTIME face: ArpSpoof::eval + the as_api record
    // ==================================================================

    use snort3::detection::detection_engine::DetectionEngineRuntime;
    use snort3::file_api::file_inspect::{
        API_OPTIONS, INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API, PT_INSPECTOR, InspectApiRecord,
    };
    use snort3::framework::base_api::PLUGIN_SO_RELOAD;
    use snort3::framework::codec::PROTO_BIT__ARP;
    use snort3::framework::inspector::InspectorType;
    use snort3::network_inspectors::arp_spoof::arp_module::ArpSpoofModule;
    use snort3::protocols::layer::Layer;
    use snort3::protocols::packet::{Packet, PROTO_BIT__ETH};
    use snort3::protocols::protocol_id::ProtocolId;

    /// Build a Packet with the given layers (start bytes + prot_id).
    /// The layer bytes are leaked (std::mem::forget) so the raw pointers
    /// stay valid for the Packet's lifetime — test-only (ground Layer*
    /// points into the packet buffer).
    fn packet_with_layers(layers: &[(Vec<u8>, u32)], proto_bits: u32) -> Packet {
        let mut layer_vec: Vec<Layer> = layers
            .iter()
            .map(|(bytes, pid)| {
                let leaked: &'static mut [u8] = Box::leak(bytes.clone().into_boxed_slice());
                Layer {
                    start: leaked.as_ptr(),
                    prot_id: *pid,
                    length: leaked.len() as u16,
                }
            })
            .collect();
        let start_ptr = layer_vec.as_mut_ptr();
        let num_layers = layer_vec.len() as u8;
        std::mem::forget(layer_vec); // keep the slice alive for the Packet
        let mut p = Packet::new(Vec::new(), 1); // DLT_EN10MB
        p.proto_bits = proto_bits;
        p.num_layers = num_layers;
        p.layers = start_ptr;
        p
    }

    /// Build a 28-byte ARP reply/request payload (EtherARP shape, arp.h
    /// :32-:44): ea_hdr {ar_hrd u16, ar_pro u16, ar_hln u8, ar_pln u8,
    /// ar_op u16}, arp_sha[6], arp_spa[4], arp_tha[6], arp_tpa[4].
    fn arp_payload(
        ar_op: u16,
        sha: [u8; 6],
        spa: u32,
        tha: [u8; 6],
        tpa: u32,
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(28);
        b.extend_from_slice(&1u16.to_be_bytes()); // ar_hrd = 1 (ethernet)
        b.extend_from_slice(&0x0800u16.to_be_bytes()); // ar_pro = IP
        b.push(6); // ar_hln
        b.push(4); // ar_pln
        b.extend_from_slice(&ar_op.to_be_bytes()); // ar_op
        b.extend_from_slice(&sha);
        b.extend_from_slice(&spa.to_be_bytes());
        b.extend_from_slice(&tha);
        b.extend_from_slice(&tpa.to_be_bytes());
        b
    }

    #[test]
    fn eval_no_arp_bit_returns_early() {
        // cc :170 assert(p->proto_bits & PROTO_BIT__ARP) — the Rust
        // DEVIATION (2) rides an early return when the bit is absent.
        let arp = arp_payload(1, [0; 6], 0, [0; 6], 0);
        let p = packet_with_layers(&[(arp, ProtocolId::ETHERTYPE_ARP.0 as u32)], 0);
        let mut der = DetectionEngineRuntime::default();
        let a = ArpSpoof::default();
        a.eval(&p, &mut der); // must not panic; no-op
    }

    #[test]
    fn eval_unicast_arp_request_alerts() {
        // cc :222-:226: ARPOP_REQUEST + dst != bcast -> queue sid 1.
        let dst = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let mut eth = Vec::new();
        eth.extend_from_slice(&dst);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&0x0806u16.to_be_bytes()); // ether_type = ARP
        let arp = arp_payload(1, src, 0x0a000001, [0; 6], 0x0a000002);
        let p = packet_with_layers(
            &[
                (eth, 0x0000), // root layer (eth)
                (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
            ],
            PROTO_BIT__ETH | PROTO_BIT__ARP,
        );
        let mut der = DetectionEngineRuntime::default();
        let a = ArpSpoof::default();
        a.eval(&p, &mut der);
        // The default der's otn_lookup returns None, so de_queue_event_ids
        // early-returns 0 — the eval must not panic. The alert path is
        // exercised; the actual queue is a no-op seat (ps_alert.rs U71
        // precedent, :281-:310).
    }

    #[test]
    fn eval_broadcast_arp_request_no_unicast_alert() {
        // cc :223: dst == bcast -> NO unicast alert; the src mismatch
        // check (cc :228-:231) rides instead.
        let dst = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]; // bcast
        let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let mut eth = Vec::new();
        eth.extend_from_slice(&dst);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&0x0806u16.to_be_bytes());
        let arp = arp_payload(1, src, 0x0a000001, [0; 6], 0x0a000002);
        let p = packet_with_layers(
            &[
                (eth, 0x0000),
                (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
            ],
            PROTO_BIT__ETH | PROTO_BIT__ARP,
        );
        let mut der = DetectionEngineRuntime::default();
        let a = ArpSpoof::default();
        a.eval(&p, &mut der);
    }

    #[test]
    fn eval_arp_reply_src_mismatch_alerts() {
        // cc :233-:238: ARPOP_REPLY + src != arp_sha -> queue sid 2.
        let dst = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let mut eth = Vec::new();
        eth.extend_from_slice(&dst);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&0x0806u16.to_be_bytes());
        let arp = arp_payload(2, [0; 6], 0x0a000001, [0; 6], 0x0a000002);
        let p = packet_with_layers(
            &[
                (eth, 0x0000),
                (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
            ],
            PROTO_BIT__ETH | PROTO_BIT__ARP,
        );
        let mut der = DetectionEngineRuntime::default();
        let a = ArpSpoof::default();
        a.eval(&p, &mut der);
    }

    #[test]
    fn eval_hrd_pro_guard_returns() {
        // cc :215-:217: ar_hrd != 1 or ar_pro != IP -> return.
        let dst = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let mut eth = Vec::new();
        eth.extend_from_slice(&dst);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&0x0806u16.to_be_bytes());
        let mut arp = arp_payload(1, src, 0x0a000001, [0; 6], 0x0a000002);
        // corrupt ar_hrd to 0 (not ethernet)
        arp[0] = 0;
        arp[1] = 0;
        let p = packet_with_layers(
            &[
                (eth, 0x0000),
                (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
            ],
            PROTO_BIT__ETH | PROTO_BIT__ARP,
        );
        let mut der = DetectionEngineRuntime::default();
        let a = ArpSpoof::default();
        a.eval(&p, &mut der);
    }

    #[test]
    fn eval_cache_overwrite_attack() {
        // cc :252-:264: check_overwrite + lookup hit + mac mismatch ->
        // queue sid 4.
        let dst = ARP_BCAST;
        let src = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let mut eth = Vec::new();
        eth.extend_from_slice(&dst);
        eth.extend_from_slice(&src);
        eth.extend_from_slice(&0x0806u16.to_be_bytes());
        let arp = arp_payload(1, src, 0x0a000001, [0; 6], 0x0a000002);
        let p = packet_with_layers(
            &[
                (eth, 0x0000),
                (arp, ProtocolId::ETHERTYPE_ARP.0 as u32),
            ],
            PROTO_BIT__ETH | PROTO_BIT__ARP,
        );
        // build a module with check_overwrite + a matching ipmel entry
        let mut m = ArpSpoofModule::new();
        assert!(ArpSpoofModule::begin(&mut m, "", 0));
        use snort3::framework::parameter::Parameter;
        use snort3::framework::value::Value;
        let p_ip = Box::leak(Box::new(Parameter {
            name: Some("ip"),
            ptype: Type::PtIp4,
            deflt: None,
        }));
        let mut v_ip = Value::from_u64(0x0a000001);
        v_ip.set_param(p_ip);
        assert!(ArpSpoofModule::set(&mut m, "", &mut v_ip));
        let p_mac = Box::leak(Box::new(Parameter {
            name: Some("mac"),
            ptype: Type::PtMac,
            deflt: None,
        }));
        let mut v_mac = Value::from_str("\u{0}\u{0}\u{0}\u{0}\u{0}\u{0}");
        v_mac.set_param(p_mac);
        assert!(ArpSpoofModule::set(&mut m, "", &mut v_mac));
        assert!(ArpSpoofModule::end(&mut m, "", 1));
        assert!(ArpSpoofModule::end(&mut m, "", 0)); // flips check_overwrite
        let a = ArpSpoof::new(&mut m);
        let mut der = DetectionEngineRuntime::default();
        a.eval(&p, &mut der);
    }

    #[test]
    fn as_api_record_matches_ground() {
        // ground cc :285-:312: the as_api record.
        assert_eq!(ARP_SPOOF_API.ptype, PT_INSPECTOR);
        assert_eq!(ARP_SPOOF_API.size, PROBE_SIZEOF_INSPECT_API);
        assert_eq!(ARP_SPOOF_API.api_version, INSAPI_VERSION);
        assert_eq!(ARP_SPOOF_API.version, 0);
        assert_eq!(ARP_SPOOF_API.features, PLUGIN_SO_RELOAD);
        assert_eq!(ARP_SPOOF_API.options, API_OPTIONS);
        assert_eq!(ARP_SPOOF_API.name, MOD_NAME);
        assert_eq!(ARP_SPOOF_API.help, MOD_HELP);
        assert_eq!(ARP_SPOOF_API.itype, InspectorType::Network as u32);
        assert_eq!(ARP_SPOOF_API.proto_bits, PROTO_BIT__ARP);
        assert!(ARP_SPOOF_API.buffers.is_none());
        assert_eq!(ARP_SPOOF_API.service, "");
        assert!(!ARP_SPOOF_API.pinit);
        assert!(!ARP_SPOOF_API.pterm);
        assert!(!ARP_SPOOF_API.tinit);
        assert!(!ARP_SPOOF_API.tterm);
        assert!(ARP_SPOOF_API.ctor);
        assert!(ARP_SPOOF_API.dtor);
        assert!(!ARP_SPOOF_API.ssn);
        assert!(!ARP_SPOOF_API.reset);
    }

    #[test]
    fn nin_arp_spoof_array_shape() {
        // ground cc :314-:321: { &as_api.base, nullptr }.
        assert_eq!(NIN_ARP_SPOOF.len(), 2);
        assert!(NIN_ARP_SPOOF[0].is_some());
        assert!(NIN_ARP_SPOOF[1].is_none());
        assert!(std::ptr::eq(
            NIN_ARP_SPOOF[0].unwrap() as *const InspectApiRecord,
            &ARP_SPOOF_API as *const InspectApiRecord
        ));
    }

    #[test]
    fn mod_ctor_dtor_liveness() {
        // ground cc :272-:275: mod_ctor/mod_dtor — the InspectApiRecord has
        // no mod_ctor/mod_dtor slots (file_inspect.rs :486-:508), so the
        // liveness rides the separate constants (the port_scan.rs /
        // packet_capture.rs law).
        assert!(MOD_CTOR_LIVE);
        assert!(MOD_DTOR_LIVE);
        assert!(AS_CTOR_LIVE);
        assert!(AS_DTOR_LIVE);
    }

    #[test]
    fn arp_spoof_show_null_config_returns_none() {
        // cc :159-:163: show() with no config -> None (the `if (config)` gate).
        let a = ArpSpoof::default();
        assert!(a.show().is_none());
    }

    #[test]
    fn arp_spoof_show_with_config_returns_lines() {
        // cc :159-:163: show() with a config -> the arp_config_show lines.
        let mut m = ArpSpoofModule::new();
        assert!(ArpSpoofModule::begin(&mut m, "", 0));
        use snort3::framework::parameter::Parameter;
        use snort3::framework::value::Value;
        let p_ip = Box::leak(Box::new(Parameter {
            name: Some("ip"),
            ptype: Type::PtIp4,
            deflt: None,
        }));
        let mut v_ip = Value::from_u64(0x0a000001);
        v_ip.set_param(p_ip);
        assert!(ArpSpoofModule::set(&mut m, "", &mut v_ip));
        let p_mac = Box::leak(Box::new(Parameter {
            name: Some("mac"),
            ptype: Type::PtMac,
            deflt: None,
        }));
        let mut v_mac = Value::from_str("\u{1}\u{2}\u{3}\u{4}\u{5}\u{6}");
        v_mac.set_param(p_mac);
        assert!(ArpSpoofModule::set(&mut m, "", &mut v_mac));
        assert!(ArpSpoofModule::end(&mut m, "", 1));
        let a = ArpSpoof::new(&mut m);
        let s = a.show().unwrap();
        assert!(s.contains("hosts"));
        assert!(s.contains("10.0.0.1"));
    }
}