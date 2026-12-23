// Row 100 parity twin — stream/udp/udp_module.{cc,h} -> src/stream/udp/udp_module.rs.
// Ground identities + module faces pinned against the C sources.

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
fn read(p: &Path) -> Vec<u8> {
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
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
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

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

const CC_REL: &str = "stream/udp/udp_module.cc";
const H_REL: &str = "stream/udp/udp_module.h";

/// md5 + byte-count identity of the ground pair (the misc9 :461 gate face).
#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.len(), 2856, "udp_module.cc byte count");
    assert_eq!(h.len(), 2633, "udp_module.h byte count");
    assert_eq!(md5_hex(&cc), "e6b313a43e5168a99b45650ccd1f5584", "udp_module.cc md5");
    assert_eq!(md5_hex(&h), "65849f691b0fe2043085939aac24472d", "udp_module.h md5");
}

/// h:51-:52 MOD_NAME / MOD_HELP verbatim.
#[test]
fn mod_name_help_identity() {
    use snort3::stream::udp::udp_module::{MOD_HELP, MOD_NAME};
    assert_eq!(MOD_NAME, "stream_udp");
    assert_eq!(MOD_HELP, "stream inspector for UDP flow tracking");
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    let h = std::str::from_utf8(&h).unwrap();
    assert!(h.contains("#define MOD_NAME \"stream_udp\""), "h:51");
    assert!(h.contains("stream inspector for UDP flow tracking"), "h:52");
    let _ = cc;
}

/// h:35-:40 UdpStats = SESSION_STATS(7) + total_bytes + ignored = 9 PegCounts.
#[test]
fn udp_stats_nine_fields() {
    use snort3::stream::udp::udp_module::UdpStats;
    let s = UdpStats {
        sessions: 1, max: 2, created: 3, released: 4, timeouts: 5,
        prunes: 6, stale_packets: 7, total_bytes: 8, ignored: 9,
    };
    assert_eq!(s.flatten(), [1, 2, 3, 4, 5, 6, 7, 8, 9], "cc:93 field order");
}

/// cc:89-:90 / udp_session.cc:46-:52 udp_pegs: SEVEN real rows + END.
#[test]
fn udp_pegs_rows() {
    use snort3::framework::counts::{CountType, PegInfo};
    use snort3::stream::udp::udp_module::UDP_PEGS;
    assert_eq!(UDP_PEGS.len(), 7);
    assert!(matches!(UDP_PEGS[0], PegInfo { peg_type: CountType::Sum, name: "sessions", .. }));
    assert!(matches!(UDP_PEGS[1], PegInfo { peg_type: CountType::Max, name: "max", .. }));
    assert_eq!(UDP_PEGS[5].name, "total_bytes");
    assert_eq!(UDP_PEGS[6].name, "ignored");
    // the END terminator is NOT an array row (row-81 precedent)
    assert!(!UDP_PEGS.iter().any(|p| p.peg_type == CountType::End));
}

/// cc:46-:52 s_params: session_timeout + PT_MAX terminator.
#[test]
fn udp_params_row() {
    use snort3::framework::parameter::Type;
    use snort3::stream::udp::udp_module::UDP_PARAMS;
    assert_eq!(UDP_PARAMS.len(), 2);
    assert_eq!(UDP_PARAMS[0].name, Some("session_timeout"));
    assert!(matches!(UDP_PARAMS[0].ptype, Type::PtInt));
    assert_eq!(UDP_PARAMS[0].deflt, Some("30"));
    assert!(matches!(UDP_PARAMS[1].ptype, Type::PtMax));
    assert!(UDP_PARAMS[1].name.is_none());
}

/// cc:36-:40 stream_udp_trace_options: state + terminator; h:54-:57 TRACE_UDP_STATE=0.
#[test]
fn trace_options_row() {
    use snort3::stream::udp::udp_module::{STREAM_UDP_TRACE_OPTIONS, TRACE_UDP_STATE};
    assert_eq!(TRACE_UDP_STATE, 0);
    assert_eq!(STREAM_UDP_TRACE_OPTIONS.len(), 2);
    assert_eq!(STREAM_UDP_TRACE_OPTIONS[0].name, Some("state"));
    assert_eq!(STREAM_UDP_TRACE_OPTIONS[0].id, 0);
    assert!(STREAM_UDP_TRACE_OPTIONS[1].name.is_none());
}

/// the module faces: usage INSPECT, bindable, pegs/counts wiring.
#[test]
fn module_faces() {
    use snort3::codecs::codec_module::C_USAGE_INSPECT;
    use snort3::stream::udp::udp_module::StreamUdpModule;
    let m = StreamUdpModule::new();
    assert_eq!(m.get_usage(), C_USAGE_INSPECT);
    assert!(m.is_bindable());
    assert_eq!(m.get_pegs().len(), 7);
    assert_eq!(m.get_counts().len(), 9);
    assert!(m.end("", 0));
}

/// the config lifecycle: begin news, set assigns, get_data moves out.
#[test]
fn config_lifecycle() {
    use snort3::framework::value::Value;
    use snort3::stream::udp::udp_module::{StreamUdpModule, UDP_PARAMS};
    let m = StreamUdpModule::new();
    assert!(m.get_data().is_none(), "cc:65 config starts nullptr");
    assert!(m.begin("", 0), "cc:77-:82 begin");
    // HYGIENE: cc:71 `assert(v.is("session_timeout"))` checks the Value's
    // OWN param name, not the set() name arg. `Value::from_u64` leaves
    // param None, so is() was FALSE and the debug_assert fired. Attach the
    // s_params[0] session_timeout Parameter (the established pattern, cf.
    // stream_file_module_parity_test.rs:154-155) so the Value carries the name.
    let mut v = Value::from_u64(45);
    v.set_param(&UDP_PARAMS[0]);
    assert!(m.set("session_timeout", &v), "cc:69-:74 set");
    let cfg = m.get_data().expect("cc:62-:67 get_data moves out");
    assert_eq!(cfg.session_timeout, 45);
    assert!(m.get_data().is_none(), "the move-out nulls the seat");
}
