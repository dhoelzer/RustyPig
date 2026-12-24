//! Row 121 twin — network_inspectors/extractor/extractor_enums.h (168 L
//! / 3813 B / md5 64a2a7c11055a8ad4eaba17afaf44df0) parity: the ground
//! identity + the three default NSDMI faces + every c_str mapping + the
//! value() conversion faces + the row-86 placeholder consolidation.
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

use std::fs;
use std::path::Path;

const GROUND_REL: &str = "network_inspectors/extractor/extractor_enums.h";
const LANDING_REL: &str =
    "src/network_inspectors/extractor/extractor_enums.rs";
const GROUND_MD5: &str = "64a2a7c11055a8ad4eaba17afaf44df0";
const LANDING_MD5: &str = "950c01eac9b6f7a6ff730a6b4a748237";

#[test]
fn ground_identity() {
    let b = read(&Path::new(ground_lit_1()).join(GROUND_REL));
    // ground re-measured 2026-12-08 @ fe29cbe7403a:
    //   168 L / 3813 B / md5 64a2a7c11055a8ad4eaba17afaf44df0 (nl-terminated)
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 168);
    assert_eq!(b.len(), 3813);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_MD5, "ground extractor_enums.h md5");
    let s = String::from_utf8_lossy(&b);
    assert!(s.contains("class ServiceType"), "ServiceType class");
    assert!(s.contains("class FormatType"), "FormatType class");
    assert!(s.contains("class TimeType"), "TimeType class");
    // the NSDMI defaults ride verbatim in the ground
    assert!(s.contains("Value v = ANY;"), "ServiceType default ANY");
    assert!(s.contains("Value v = CSV;"), "FormatType default CSV");
    assert!(s.contains("Value v = UNIX;"), "TimeType default UNIX");
}

#[test]
fn landing_identity() {
    let b = read(&Path::new("/opt/data/snort3-rust").join(LANDING_REL));
    // landing measured 2026-12-08 post newline-fix:
    //   217 L / 7314 B / md5 950c01eac9b6f7a6ff730a6b4a748237 (A3.3c-iv added Hash to ServiceValue)
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 217);
    assert_eq!(b.len(), 7314);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), LANDING_MD5, "landing extractor_enums.rs md5");
}

#[test]
fn service_type_faces() {
    use snort3::network_inspectors::extractor::extractor_enums::{
        ServiceType, ServiceValue,
    };
    // h :44 default ctor -> NSDMI ANY (h :83)
    assert_eq!(ServiceType::new().value(), ServiceValue::Any);
    assert_eq!(ServiceType::default().value(), ServiceValue::Any);
    // h :48 operator Value() rides value()
    // h :51-:80 c_str() — every mapping
    let st = ServiceType::from_value(ServiceValue::Http);
    assert_eq!(st.c_str(), "http");
    assert_eq!(ServiceType::from_value(ServiceValue::Ssh).c_str(), "ssh");
    assert_eq!(ServiceType::from_value(ServiceValue::Ftp).c_str(), "ftp");
    assert_eq!(ServiceType::from_value(ServiceValue::Ssl).c_str(), "ssl");
    assert_eq!(ServiceType::from_value(ServiceValue::Conn).c_str(), "conn");
    assert_eq!(ServiceType::from_value(ServiceValue::Dns).c_str(), "dns");
    assert_eq!(ServiceType::from_value(ServiceValue::Quic).c_str(), "quic");
    assert_eq!(ServiceType::from_value(ServiceValue::File).c_str(), "file");
    assert_eq!(
        ServiceType::from_value(ServiceValue::IpsBuiltin).c_str(),
        "weird"
    );
    assert_eq!(
        ServiceType::from_value(ServiceValue::IpsUser).c_str(),
        "notice"
    );
    // h :75-:76 ANY/MAX fallthrough -> h :78 default
    assert_eq!(ServiceType::from_value(ServiceValue::Any).c_str(), "(not set)");
    assert_eq!(ServiceType::from_value(ServiceValue::Max).c_str(), "(not set)");
}

#[test]
fn format_and_time_type_faces() {
    use snort3::network_inspectors::extractor::extractor_enums::{
        FormatType, FormatValue, TimeType, TimeValue,
    };
    // h :97 default -> NSDMI CSV (h :121)
    assert_eq!(FormatType::new().value(), FormatValue::Csv);
    assert_eq!(FormatType::default().value(), FormatValue::Csv);
    assert_eq!(FormatType::from_value(FormatValue::Csv).c_str(), "csv");
    assert_eq!(FormatType::from_value(FormatValue::Tsv).c_str(), "tsv");
    assert_eq!(FormatType::from_value(FormatValue::Json).c_str(), "json");
    // h :114-:115 MAX fallthrough
    assert_eq!(FormatType::from_value(FormatValue::Max).c_str(), "(not set)");
    // h :137 default -> NSDMI UNIX (h :165)
    assert_eq!(TimeType::new().value(), TimeValue::Unix);
    assert_eq!(TimeType::default().value(), TimeValue::Unix);
    assert_eq!(TimeType::from_value(TimeValue::Snort).c_str(), "snort");
    assert_eq!(TimeType::from_value(TimeValue::SnortYy).c_str(), "snort_yy");
    assert_eq!(TimeType::from_value(TimeValue::Unix).c_str(), "unix");
    assert_eq!(TimeType::from_value(TimeValue::UnixS).c_str(), "unix_s");
    assert_eq!(TimeType::from_value(TimeValue::UnixUs).c_str(), "unix_us");
    assert_eq!(TimeType::from_value(TimeValue::Max).c_str(), "(not set)");
}

#[test]
fn row86_placeholder_consolidated() {
    // row 86's LOCAL ServiceType shim was REMOVED; the face is re-exported
    // from the canonical home (the UNLANDED-HOME SEAT LAW closure).
    use snort3::network_inspectors::extractor::extractor_flow_data::ExtractorFlowData;
    let e = ExtractorFlowData::new(
        std::ptr::null(),
        snort3::network_inspectors::extractor::extractor_enums::ServiceType::from_value(
            snort3::network_inspectors::extractor::extractor_enums::ServiceValue::Http,
        ),
    );
    assert_eq!(
        e.get_type().value(),
        snort3::network_inspectors::extractor::extractor_enums::ServiceValue::Http
    );
    // the ground identity of the extractor_flow_data pair is UNCHANGED
    // (27 L / 1210 B / 5251f75c61b97466da38d0eb83932150 cc;
    //  58 L / 1873 B / 4f0dd0552bbaa59bfdece30b2934a75d h) — asserted
    // by the row-86 twin itself.
}
