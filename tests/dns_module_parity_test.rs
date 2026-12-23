// Row 101 parity twin — service_inspectors/dns/dns_module.{cc,h} -> src/service_inspectors/dns/dns_module.rs.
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

const CC_REL: &str = "service_inspectors/dns/dns_module.cc";
const H_REL: &str = "service_inspectors/dns/dns_module.h";

#[test]
fn ground_pair_identity()
{
    // cc 102 L / 2914 B md5 c2e91ce19783201b45d5ca6c115a6a89
    let cc = ground(CC_REL);
    assert_eq!(cc.len(), 2914, "ground udp_module.cc byte count");
    assert_eq!(md5_hex(&cc), "c2e91ce19783201b45d5ca6c115a6a89");
    assert_eq!(cc.iter().filter(|b| **b == b'\n').count(), 102, "ground cc line count");
    // h 94 L / 2751 B md5 48cc261d2e5b619cd2fd8005f9a9bfc3
    let h = ground(H_REL);
    assert_eq!(h.len(), 2751, "ground dns_module.h byte count");
    assert_eq!(md5_hex(&h), "48cc261d2e5b619cd2fd8005f9a9bfc3");
    assert_eq!(h.iter().filter(|b| **b == b'\n').count(), 94, "ground h line count");
}

#[test]
fn name_help_gid_identity()
{
    use snort3::service_inspectors::dns::dns_module::{DNS_HELP, DNS_NAME, GID_DNS};
    let cc = ground(CC_REL);
    let h_bytes = ground(H_REL);
    let h_s = std::str::from_utf8(&h_bytes).unwrap();
    // h:39-:40 the module name/help defines
    assert!(h_s.contains("#define DNS_NAME \"dns\""), "h:39 DNS_NAME");
    assert!(h_s.contains("#define DNS_HELP \"dns inspection\""), "h:40 DNS_HELP");
    assert_eq!(DNS_NAME, "dns");
    assert_eq!(DNS_HELP, "dns inspection");
    // h:33 GID_DNS 131
    assert!(h_s.contains("#define GID_DNS 131"), "h:33 GID_DNS");
    assert_eq!(GID_DNS, 131);
    // cc:59 ctor rides Module(DNS_NAME, DNS_HELP, s_params)
    let cc_s = std::str::from_utf8(&cc).unwrap();
    assert!(cc_s.contains("Module(DNS_NAME, DNS_HELP, s_params)"), "cc:59 ctor face");
    assert!(cc_s.contains("DnsModule::DnsModule()"), "cc:59 ctor name");
}

#[test]
fn dns_stats_fourteen_fields()
{
    use snort3::service_inspectors::dns::dns_module::DnsStats;
    let h_bytes = ground(H_REL);
    let h_s = std::str::from_utf8(&h_bytes).unwrap();
    // h:44-:60 struct DnsStats with FOURTEEN PegCount fields
    assert!(h_s.contains("struct DnsStats"), "h:44 struct face");
    for needle in ["packets;", "requests;", "responses;", "dns_over_udp;", "dns_over_tcp;",
                   "dns_over_http1;", "dns_over_http2;", "dns_over_http3;", "dns_over_quic;",
                   "concurrent_sessions;", "max_concurrent_sessions;", "aborted_sessions;",
                   "name_len_exceeded;", "malformed_name_dropped;"]
    {
        assert!(h_s.contains(needle), "h:44-:60 field {}", needle);
    }
    let s = DnsStats::default();
    assert_eq!(s.flatten().len(), 14);
    assert!(s.flatten().iter().all(|x| *x == 0), "default zeros");
}

#[test]
fn dns_pegs_fourteen_rows()
{
    use snort3::framework::counts::CountType;
    use snort3::service_inspectors::dns::dns_module::DNS_PEGS;
    // dns.cc:51-:68 — FOURTEEN rows; the C END terminator stays outside
    assert_eq!(DNS_PEGS.len(), 14, "dns_peg_names row count");
    assert_eq!(DNS_PEGS[0].name, "packets");
    assert_eq!(DNS_PEGS[9].name, "concurrent_sessions");
    assert_eq!(DNS_PEGS[9].peg_type, CountType::Now);
    assert_eq!(DNS_PEGS[10].name, "max_concurrent_sessions");
    assert_eq!(DNS_PEGS[10].peg_type, CountType::Max);
    assert_eq!(DNS_PEGS[13].name, "malformed_name_dropped");
    let dnscc = ground("service_inspectors/dns/dns.cc");
    let cc_s = std::str::from_utf8(&dnscc).unwrap();
    assert!(cc_s.contains("{ CountType::END, nullptr, nullptr }"), "dns.cc:67 terminator");
}

#[test]
fn dns_params_and_rules()
{
    use snort3::service_inspectors::dns::dns_module::{DNS_PARAMS, DNS_RULES};
    let cc_b = ground(CC_REL);
    let cc_s = std::str::from_utf8(&cc_b).unwrap();
    // cc:39-:44 ONE real param + terminator
    assert!(cc_s.contains("{ \"publish_response\", Parameter::PT_BOOL, nullptr, \"false\", \"parse and publish dns responses\" }"), "cc:41 param row");
    assert_eq!(DNS_PARAMS.len(), 2);
    assert_eq!(DNS_PARAMS[0].name, Some("publish_response"));
    assert_eq!(DNS_PARAMS[1].name, None); // the terminator
    // cc:46-:53 THREE rules + { 0, nullptr }
    assert_eq!(DNS_RULES.len(), 4);
    assert_eq!(DNS_RULES[0].sid, 1);
    assert_eq!(DNS_RULES[3].sid, 0);
    assert!(DNS_RULES[3].msg.is_none());
}

#[test]
fn module_faces()
{
    use snort3::service_inspectors::dns::dns_module::DnsModule;
    let m = DnsModule::new();
    assert_eq!(m.get_gid(), 131);
    assert_eq!(m.get_usage(), snort3::codecs::codec_module::C_USAGE_INSPECT);
    assert!(m.is_bindable());
    assert_eq!(m.get_rules().len(), 4);
    assert_eq!(m.get_pegs().len(), 14);
    assert_eq!(m.get_counts().len(), 14);
    // cc:96-:101 get_config move-out: the seat starts None (h:91 config = nullptr)
    assert!(m.get_config().is_none(), "h:91 config starts null");
}

#[test]
fn config_lifecycle()
{
    use snort3::framework::value::Value;
    use snort3::service_inspectors::dns::dns_module::DnsModule;
    let m = DnsModule::new();
    // cc:72-:78 begin lazily news a DnsConfig
    assert!(m.begin("", 0), "cc:72-:78 begin");
    // cc:80-:88 set assigns publish_response
    let mut v = Value::from_bool(true);
    v.set_param(&snort3::service_inspectors::dns::dns_module::DNS_PARAMS[0]); // the cc:82 is("publish_response") gate seat (the file_trace_logger.rs:130 precedent)
    assert!(m.set("publish_response", &v), "cc:80-:88 set");
    let c = m.get_config().expect("config present after begin+set");
    assert!(c.publish_response, "cc:82-:85 publish_response assigned");
    // cc:96-:101 get_config moves out
    assert!(m.get_config().is_none(), "cc:96-:101 move-out");
}

#[test]
fn thread_local_stats_seat()
{
    use snort3::service_inspectors::dns::dns_module::dns_stats;
    let s = dns_stats();
    assert_eq!(s.flatten().len(), 14);
    assert!(s.flatten().iter().all(|x| *x == 0), "fresh seat zeros");
}
