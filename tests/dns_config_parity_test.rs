// Row 72 parity twin: service_inspectors/dns/dns_config.cc (34 L, md5
// 4ec5809455fbf4e24538ca35e3da51e1) + dns_config.h (35 L, md5
// 015f02bae24f37b2cca29caac74c2c2a) -> src/service_inspectors/dns/dns_config.rs.
// Zero-harness row (NO_TEST_FILES); the twin is the sole verification.
use snort3::log::messages::*;
use snort3::service_inspectors::dns::dns_config::*;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    // the era twin's std-only m-d-5 (the h-l-p/a-c-m-d pre-c-e-d-e-n-t face)
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the 24-era twins' sh-ape re-r-idd-en)
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f
                .wrapping_add(a)
                .wrapping_add(kk[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}


/// Test 1: the ground pair identity — md5s pinned at measurement time.
#[test]
fn ground_pair_identity() {
    let cc = ground("service_inspectors/dns/dns_config.cc");
    let h = ground("service_inspectors/dns/dns_config.h");
    assert_eq!(md5_hex(cc.as_bytes()), "4ec5809455fbf4e24538ca35e3da51e1");
    assert_eq!(md5_hex(h.as_bytes()), "015f02bae24f37b2cca29caac74c2c2a");
    assert_eq!(cc.lines().count(), 34);
    assert_eq!(h.lines().count(), 35);
}

/// Test 2: the ground face census — DnsConfig with show() + the
/// publish_response bool field (dns_config.h:24-:33).
#[test]
fn ground_face_census() {
    let h = ground("service_inspectors/dns/dns_config.h");
    assert!(h.contains("class DnsConfig"), "h:24 class face");
    assert!(h.contains("DnsConfig() = default;"), "h:27 default ctor");
    assert!(h.contains("~DnsConfig() = default;"), "h:28 default dtor");
    assert!(h.contains("void show() const;"), "h:30 show");
    assert!(
        h.contains("bool publish_response = false;"),
        "h:32 publish_response field"
    );
    let cc = ground("service_inspectors/dns/dns_config.cc");
    assert!(
        cc.contains("ConfigLogger::log_value(\"publish_response\", publish_response);"),
        "cc:33 the sole log_value call"
    );
}

/// Test 3: the module face — DnsConfig default + field + show() exist.
#[test]
fn module_face_exists() {
    let c = DnsConfig::default();
    assert!(!c.publish_response, "h:32 default false");
    let mut e = LogEngine::default();
    c.show(&mut e);
}

/// Test 4: show() with publish_response=false renders the ground's
/// log_value int-overload line: CAPTION "%d\n" with indention 25.
#[test]
fn show_false_renders_zero() {
    let c = DnsConfig::default();
    let mut e = LogEngine::default();
    c.show(&mut e);
    let text: String = e.out.iter().map(|ev| ev.text.as_str()).collect();
    // ground messages.cc:529-:535: fmt = CAPTION "%" PRId32 "\n", ind = 25
    assert!(
        text.contains("publish_response"),
        "caption must ride: {text:?}"
    );
    assert!(
        text.contains(": 0\n") || text.ends_with(": 0"),
        "false -> 0 (as i64 cast): {text:?}"
    );
}

/// Test 5: show() with publish_response=true renders 1 (the ground's
/// bool-as-int overload, messages.h:88 -> messages.cc:529-:535).
#[test]
fn show_true_renders_one() {
    let c = DnsConfig { publish_response: true };
    let mut e = LogEngine::default();
    c.show(&mut e);
    let text: String = e.out.iter().map(|ev| ev.text.as_str()).collect();
    assert!(
        text.contains(": 1") || text.ends_with(": 1"),
        "true -> 1 (as i64 cast): {text:?}"
    );
    assert!(
        !text.contains(": 0"),
        "true must NOT render 0: {text:?}"
    );
}

/// Test 6: the ground's int overload shape — PRId32 signed decimal. The
/// landed log_value_int rides %lld (i64); for bool-as-int (0/1) the
/// rendered digits are identical. This test pins the digit equivalence.
#[test]
fn bool_as_int_digit_equivalence() {
    for (b, digit) in [(false, "0"), (true, "1")] {
        let c = DnsConfig { publish_response: b };
        let mut e = LogEngine::default();
        c.show(&mut e);
        let text: String = e.out.iter().map(|ev| ev.text.as_str()).collect();
        assert!(
            text.contains(digit),
            "bool {b} must render digit {digit}: {text:?}"
        );
    }
}
