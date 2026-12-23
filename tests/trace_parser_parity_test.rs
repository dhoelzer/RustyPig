// trace_parser_parity_test.rs — Unit 24 twin.
// Ground: trace_parser.h 63 L / 1953 B / md5 a6fef59666632163417c8e1bd23a3cd2;
//         trace_parser.cc 365 L / 11303 B / md5 d3e6d0718aff1f7737d893e6e9756aef.
//
// Ports ground's TEST_CASE("packet constraints", "[TraceParser]") (trace_parser.cc
// :232-:364, under #ifdef UNIT_TEST): ip_proto / src_ip / invalid src_ip /
// src_port / dst_ip / invalid dst_ip / dst_port / invalid option / tenants /
// invalid tenants.

use std::fs;
use std::path::Path;

use snort3::framework::parameter::{Parameter, Type as PtType};
use snort3::framework::value::Value;
use snort3::trace::trace_config::TraceConfig;
use snort3::trace::trace_parser::TraceParser;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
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

#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/trace", ground_base())).as_str()
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/trace_parser.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "a6fef59666632163417c8e1bd23a3cd2", "trace_parser.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 63, "trace_parser.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/trace_parser.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "d3e6d0718aff1f7737d893e6e9756aef", "trace_parser.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 365, "trace_parser.cc line count");
}

// ---------------------------------------------------------------------------
// ground TEST_CASE("packet constraints", "[TraceParser]") (trace_parser.cc
// :232-:364). The ground CONFIG_OPTION macro builds a Value with a Parameter
// attached then sets it; the Rust twin is Value::from_* + set_param.
// ---------------------------------------------------------------------------

static IP_PROTO_PARAM: Parameter =
    Parameter { name: Some("ip_proto"), ptype: PtType::PtInt, deflt: None };
static SRC_IP_PARAM: Parameter =
    Parameter { name: Some("src_ip"), ptype: PtType::PtString, deflt: None };
static SRC_PORT_PARAM: Parameter =
    Parameter { name: Some("src_port"), ptype: PtType::PtInt, deflt: None };
static DST_IP_PARAM: Parameter =
    Parameter { name: Some("dst_ip"), ptype: PtType::PtString, deflt: None };
static DST_PORT_PARAM: Parameter =
    Parameter { name: Some("dst_port"), ptype: PtType::PtInt, deflt: None };
static TENANTS_PARAM: Parameter =
    Parameter { name: Some("tenants"), ptype: PtType::PtString, deflt: None };
static INVALID_PARAM: Parameter =
    Parameter { name: Some("invalid_option"), ptype: PtType::PtInt, deflt: None };

fn proto_value(n: u64) -> Value {
    let mut v = Value::from_u64(n);
    v.set_param(&IP_PROTO_PARAM);
    v
}

fn str_value(p: &'static Parameter, s: &str) -> Value {
    let mut v = Value::from_str(s);
    v.set_param(p);
    v
}

/// SECTION("ip_proto") (cc:236-:250): ip_proto=6 => set_bits IP_PROTO,
/// finalize allocates constraints, member-equal to the expected face.
#[test]
fn constraints_ip_proto() {
    use snort3::framework::codec::ip_protocol;
    use snort3::packet_io::packet_constraints::{new as pc_new, set_bits};

    let tc = TraceConfig::default();
    let mut tp = TraceParser::new(tc);

    assert!(tp.set_constraints(&proto_value(6)));
    tp.finalize_constraints();

    let tc = tp.get_trace_config().expect("config owned");
    let constraints = tc.constraints.as_ref().expect("cc:245 REQUIRE non-null");
    assert_eq!(constraints.set_bits, set_bits::IP_PROTO);
    assert_eq!(constraints.ip_proto, ip_protocol::TCP);
    // *tc.constraints == exp (cc:248): the full ctor member face.
    let exp = pc_new(ip_protocol::TCP, 0, 0, Default::default(), Default::default(), set_bits::IP_PROTO, true);
    assert_eq!(constraints.ip_proto, exp.ip_proto);
    assert_eq!(constraints.src_port, exp.src_port);
    assert_eq!(constraints.dst_port, exp.dst_port);
    assert_eq!(constraints.set_bits, exp.set_bits);
    assert_eq!(constraints.r#match, exp.r#match);
    assert_eq!(constraints.tenants, exp.tenants);
}

/// SECTION("src_ip") (cc:252-:267): "10.1.2.3" => SRC_IP bit, ip4 value.
#[test]
fn constraints_src_ip() {
    use snort3::packet_io::packet_constraints::set_bits;

    let tc = TraceConfig::default();
    let mut tp = TraceParser::new(tc);

    assert!(tp.set_constraints(&str_value(&SRC_IP_PARAM, "10.1.2.3")));
    tp.finalize_constraints();

    let tc = tp.get_trace_config().expect("config owned");
    let constraints = tc.constraints.as_ref().expect("cc:262 REQUIRE non-null");
    assert_eq!(constraints.set_bits, set_bits::SRC_IP);
    // cc:254: exp_ip = 0x0302010a (host-order read of 10.1.2.3 bytes)
    assert_eq!(constraints.src_ip.get_ip4_value(), 0x0302010a);
}

/// SECTION("invalid src_ip") (cc:269-:273): "10.1.2.300" => false.
#[test]
fn constraints_invalid_src_ip() {
    let tc = TraceConfig::default();
    let mut tp = TraceParser::new(tc);
    assert!(!tp.set_constraints(&str_value(&SRC_IP_PARAM, "10.1.2.300")));
}

/// SECTION("src_port") (cc:275-:288): 100 => SRC_PORT bit.
#[test]
fn constraints_src_port() {
    use snort3::packet_io::packet_constraints::set_bits;

    let mut v = Value::from_u64(100);
    v.set_param(&SRC_PORT_PARAM);
    let mut tp = TraceParser::new(TraceConfig::default());
    assert!(tp.set_constraints(&v));
    tp.finalize_constraints();
    let tc = tp.get_trace_config().expect("config owned");
    let constraints = tc.constraints.as_ref().expect("cc:283 REQUIRE non-null");
    assert_eq!(constraints.set_bits, set_bits::SRC_PORT);
    assert_eq!(constraints.src_port, 100);
}

/// SECTION("dst_ip") (cc:290-:305): "10.3.2.1" => DST_IP bit.
#[test]
fn constraints_dst_ip() {
    use snort3::packet_io::packet_constraints::set_bits;

    let tc = TraceConfig::default();
    let mut tp = TraceParser::new(tc);

    assert!(tp.set_constraints(&str_value(&DST_IP_PARAM, "10.3.2.1")));
    tp.finalize_constraints();

    let tc = tp.get_trace_config().expect("config owned");
    let constraints = tc.constraints.as_ref().expect("cc:300 REQUIRE non-null");
    assert_eq!(constraints.set_bits, set_bits::DST_IP);
    // cc:293: exp_ip = 0x0102030a
    assert_eq!(constraints.dst_ip.get_ip4_value(), 0x0102030a);
}

/// SECTION("invalid dst_ip") (cc:307-:311): "10.300.2.1" => false.
#[test]
fn constraints_invalid_dst_ip() {
    let tc = TraceConfig::default();
    let mut tp = TraceParser::new(tc);
    assert!(!tp.set_constraints(&str_value(&DST_IP_PARAM, "10.300.2.1")));
}

/// SECTION("dst_port") (cc:313-:326): 200 => DST_PORT bit.
#[test]
fn constraints_dst_port() {
    use snort3::packet_io::packet_constraints::set_bits;

    let mut v = Value::from_u64(200);
    v.set_param(&DST_PORT_PARAM);
    let mut tp = TraceParser::new(TraceConfig::default());
    assert!(tp.set_constraints(&v));
    tp.finalize_constraints();
    let tc = tp.get_trace_config().expect("config owned");
    let constraints = tc.constraints.as_ref().expect("cc:321 REQUIRE non-null");
    assert_eq!(constraints.set_bits, set_bits::DST_PORT);
    assert_eq!(constraints.dst_port, 200);
}

/// SECTION("invalid option") (cc:328-:332): unknown name => false.
#[test]
fn constraints_invalid_option() {
    let mut v = Value::from_u64(5);
    v.set_param(&INVALID_PARAM);
    let mut tp = TraceParser::new(TraceConfig::default());
    assert!(!tp.set_constraints(&v));
}

/// SECTION("tenants") (cc:334-:347): "11, 12" => TENANT bit + [11, 12].
#[test]
fn constraints_tenants() {
    use snort3::packet_io::packet_constraints::set_bits;

    let tc = TraceConfig::default();
    let mut tp = TraceParser::new(tc);

    assert!(tp.set_constraints(&str_value(&TENANTS_PARAM, "11, 12")));
    tp.finalize_constraints();

    let tc = tp.get_trace_config().expect("config owned");
    let constraints = tc.constraints.as_ref().expect("cc:341 REQUIRE non-null");
    assert_eq!(constraints.set_bits, set_bits::TENANT);
    assert_eq!(constraints.tenants, vec![11u32, 12]);
    assert!(constraints.r#match, "cc:344 default match true rides");
}

/// SECTION("invalid tenants") (cc:349-:362): "", ",11", "11,", "11,,12",
/// "invalid", "11x,12", "4294967296" all => false.
#[test]
fn constraints_invalid_tenants() {
    let mut tp = TraceParser::new(TraceConfig::default());
    for bad in ["", ",11", "11,", "11,,12", "invalid", "11x,12", "4294967296"] {
        let v = str_value(&TENANTS_PARAM, bad);
        assert!(!tp.set_constraints(&v), "cc:359 CHECK(false) for {bad:?}");
    }
}

/// finalize_constraints guard (cc:166-170): match=true AND set_bits==0 =>
/// NO allocation (constraints stay None).
#[test]
fn constraints_finalize_no_alloc() {
    let tc = TraceConfig::default();
    let mut tp = TraceParser::new(tc);
    // no set_constraints call => parsed_constraints default (match true,
    // set_bits 0) => the cc:167 guard is false => no allocation.
    tp.finalize_constraints();
    let tc = tp.get_trace_config().expect("config owned");
    assert!(tc.constraints.is_none(), "cc:167 guard: no alloc when !match||set_bits both false");
}

/// clear_constraints (cc:175-179): constraints back to None.
#[test]
fn constraints_clear() {
    let mut v = Value::from_u64(6);
    v.set_param(&IP_PROTO_PARAM);
    let mut tp = TraceParser::new(TraceConfig::default());
    assert!(tp.set_constraints(&v));
    tp.finalize_constraints();
    assert!(tp.get_trace_config().unwrap().constraints.is_some());
    tp.clear_constraints();
    assert!(tp.get_trace_config().unwrap().constraints.is_none());
}

/// set_traces DEFER seam (cc:50-90): returns false (no module-options registry).
#[test]
fn set_traces_seam() {
    let tc = TraceConfig::default();
    let tp = TraceParser::new(tc);
    let v = Value::from_u64(1);
    assert!(!tp.set_traces("module", &v));
}