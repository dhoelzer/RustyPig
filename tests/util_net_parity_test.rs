//! Row 69 parity twin: `utils/util_net.{h,cc}` -> `utils/util_net.rs`.
//!
//! Verifies the FORMAT-FACE CONTRACT of `obfuscate_ip_to_text` (cc:29-:64):
//! the four render paths (NULL ip, un-set obfunet v4/v6, homenet-hit,
//! homenet-miss) against the ground source text, plus the `ab[0] = 0`
//! NUL-initialisation (cc:31), the `return ab` shared-buffer semantics
//! (cc:63) and the `INET6_ADDRSTRLEN = 46` buffer width (h:30).
//!
//! The ground file is read at runtime (row-61 law: never `include_str!`).

use snort3::sfip::sf_cidr::SfCidr;
use snort3::sfip::sf_ip::{SfIp, INET6_ADDRSTRLEN};
use snort3::utils::util_net::{obfuscate_ip_to_text, InetBuf};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/utils/util_net.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/utils/util_net.h", ground_base())).as_str()
}

fn ground(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("ground read {path}: {e}"))
}

fn v4(s: &str) -> SfIp {
    let mut ip = SfIp::new();
    ip.set_addr_str(s);
    ip
}

fn v6(s: &str) -> SfIp {
    let mut ip = SfIp::new();
    ip.set_addr_str(s);
    ip
}

fn cidr(s: &str, bits: u16) -> SfCidr {
    let mut c = SfCidr::new();
    c.set_str(s);
    c.set_bits(bits);
    c
}

/// A CIDR parsed from its string WITH the "/bits" seat (the ground posture:
/// `SfCidr::set("2001:db8::/32")` -> bits=32). The bare `cidr()` helper above
/// forces set_bits() on a v4-mapped address, which lands bits=128 -- the
/// row-69 probe law.
fn v6cidr(s: &str) -> SfCidr {
    let mut c = SfCidr::new();
    let ret = c.set_str(s);
    assert_eq!(ret, snort3::sfip::sf_returns::SfIpRet::Success, "v6cidr fixture {s}");
    c
}

fn buf() -> InetBuf {
    [0u8; INET6_ADDRSTRLEN]
}

fn cstr(ab: &InetBuf) -> String {
    let n = ab.iter().position(|&b| b == 0).unwrap_or(ab.len());
    String::from_utf8_lossy(&ab[..n]).into_owned()
}

/// cc:31 + cc:33-:34 — the NULL-ip path NUL-initialises the buffer and
/// returns it untouched.
#[test]
fn null_ip_returns_zeroed_buffer() {
    let homo = cidr("10.0.0.0", 8);
    let obf = cidr("192.168.0.0", 16);
    let mut ab = buf();
    let out = obfuscate_ip_to_text(None, &homo, &obf, &mut ab);
    assert!(out.iter().all(|&b| b == 0), "cc:31 ab[0]=0 then early return");
    assert_eq!(out.len(), INET6_ADDRSTRLEN);
}

/// cc:36-:42 — the un-set obfuscation net renders the masked skeleton; the
/// skeleton text is VERBATIM from cc:39/:41.
#[test]
fn unset_obfunet_renders_skeletons() {
    let empty = SfCidr::new();
    let homo = cidr("10.0.0.0", 8);

    let ip = v4("203.0.113.7");
    let mut ab = buf();
    obfuscate_ip_to_text(Some(&ip), &homo, &empty, &mut ab);
    assert_eq!(cstr(&ab), "xxx.xxx.xxx.xxx", "cc:41 skeleton VERBATIM");

    let ip = v6("2001:db8::1");
    let mut ab = buf();
    obfuscate_ip_to_text(Some(&ip), &homo, &empty, &mut ab);
    assert_eq!(cstr(&ab), "x:x:x:x::x:x:x:x", "cc:39 skeleton VERBATIM");
}

/// cc:44-:52 — homenet-set + contains-hit obfuscates through obfunet.
/// FIXTURE LAW (row 69 probe-verified): a v4 CIDR string lands v4-mapped
/// (set_str("10.0.0.0") -> bits=128, bytes at ip8[12..16]), so a /8 v4 homenet
/// never contains() a v4 ip and the hit path needs a true v6 CIDR pair:
/// homenet 2001:db8::/32, obfunet 2001:db8:1::/48, ip 2001:db8:abcd::1.
/// The ground obfuscate (sf_ip.cc:340-:373) is DESTRUCTIVE: mask ip32[index],
/// zero the words below it, OR ob_p[0..3] in -- 2001:db8:abcd::1 over /48 ->
/// 2001:db8:1::1 (probe-verified).
#[test]
fn homenet_hit_obfuscates() {
    let homo = v6cidr("2001:db8::/32");
    let obf = v6cidr("2001:db8:1::/48");
    let ip = v6("2001:db8:abcd::1");
    assert_eq!(homo.contains(Some(&ip)), snort3::sfip::sf_returns::SfIpRet::Contains, "fixture gate");
    let mut ab = buf();
    let out = obfuscate_ip_to_text(Some(&ip), &homo, &obf, &mut ab);
    assert!(!out.iter().all(|&b| b == 0), "cc:63 returns the filled buffer");
    assert_eq!(cstr(&ab), "2001:db8:1::1", "obfuscated through obfunet");
}

/// cc:44-:52 — homenet-set but contains-MISS leaves the ip UN-obfuscated
/// (the `== SFIP_CONTAINS` gate at cc:46 fails -> obfuscate is never called).
/// v6 fixture (the v4-mapping law above): homenet 2001:db8::/32 misses
/// 2001:dead::1, so the render is the plain ntop.
#[test]
fn homenet_miss_leaves_ip_plain() {
    let homo = v6cidr("2001:db8::/32");
    let obf = v6cidr("2001:db8:1::/48");
    let ip = v6("2001:dead::1");
    assert_eq!(homo.contains(Some(&ip)), snort3::sfip::sf_returns::SfIpRet::NotContains, "fixture gate");
    let mut ab = buf();
    obfuscate_ip_to_text(Some(&ip), &homo, &obf, &mut ab);
    assert_eq!(cstr(&ab), "2001:dead::1", "cc:46 gate fails -> plain ntop");
}

/// cc:49 — homenet UN-set obfuscates unconditionally (the else arm).
/// v6 fixture (the v4-mapping law above).
#[test]
fn unset_homenet_obfuscates_unconditionally() {
    let empty = SfCidr::new();
    let obf = v6cidr("2001:db8:1::/48");
    let ip = v6("2001:db8:abcd::1");
    let mut ab = buf();
    obfuscate_ip_to_text(Some(&ip), &empty, &obf, &mut ab);
    assert_eq!(cstr(&ab), "2001:db8:1::1", "cc:49 cc:52 obfuscate seat");
}

/// cc:63 — `return ab;` hands back the SAME buffer the caller passed.
#[test]
fn returns_same_buffer_identity() {
    let homo = cidr("10.0.0.0", 8);
    let obf = cidr("192.168.0.0", 16);
    let ip = v4("10.1.2.3");
    let mut ab = buf();
    let ptr_in: *mut InetBuf = &mut ab;
    let out = obfuscate_ip_to_text(Some(&ip), &homo, &obf, &mut ab);
    let ptr_out: *mut InetBuf = out;
    assert_eq!(ptr_in, ptr_out, "cc:63 return ab; identity");
}

/// h:30 — `typedef char InetBuf[INET6_ADDRSTRLEN]` width pin.
#[test]
fn inetbuf_width_pin() {
    assert_eq!(std::mem::size_of::<InetBuf>(), INET6_ADDRSTRLEN);
    assert_eq!(INET6_ADDRSTRLEN, 46, "sf_ip.rs:17 landed const");
}

/// Ground identity pins: the ground source text carries the contract faces,
/// and the `.h` md5 recorded at authoring time (row 69, 2026-12-08).
#[test]
fn ground_source_pins() {
    let cc = ground(GROUND_CC());
    let h = ground(GROUND_H());

    // h:30 typedef + h:32-:33 signature.
    assert!(h.contains("typedef char InetBuf[INET6_ADDRSTRLEN]"), "h:30");
    assert!(h.contains("ObfuscateIpToText"), "h:32");

    // cc:31 NUL-init + cc:33 NULL gate.
    assert!(cc.contains("ab[0] = 0"), "cc:31");
    assert!(cc.contains("if ( !ip )"), "cc:33");

    // cc:36/:39/:41/:42 skeleton faces VERBATIM.
    assert!(cc.contains("if ( !obfunet.is_set() )"), "cc:36");
    assert!(cc.contains("\"x:x:x:x::x:x:x:x\""), "cc:39");
    assert!(cc.contains("\"xxx.xxx.xxx.xxx\""), "cc:41");

    // cc:44 copy-construct + cc:46 homenet gate + cc:49/:52 obfuscate.
    assert!(cc.contains("SfIp tmp(*ip)"), "cc:44");
    assert!(cc.contains("homenet.contains(ip) == SFIP_CONTAINS"), "cc:46");
    assert!(cc.contains("tmp.obfuscate(&obfunet)"), "cc:49");

    // cc:57 the "%s" render + cc:63 return ab.
    assert!(cc.contains("SnortSnprintf(ab, sizeof(ab), \"%s\", tmp.ntop(ip_str))"), "cc:57");
    assert!(cc.contains("return ab;"), "cc:63");

    // md5 re-pin of the ground `.h` (the row-69 authoring-time measurement:
    // util_net.h 35 L, md5 b8f6ce87f9e996c40dbd3bf9fbfa0be3). If the ground
    // moves, this twin is stale and the pin fails.
    let h_md5 = md5_hex(h.as_bytes());
    assert_eq!(h_md5, "b8f6ce87f9e996c40dbd3bf9fbfa0be3", "util_net.h md5 re-pin");
    let cc_md5 = md5_hex(cc.as_bytes());
    assert_eq!(cc_md5, "e6e17ce609a23fc871e45284af975890", "util_net.cc md5 re-pin");
}

/// The house std-only md5 (the era twin's sh-ape re-r-idd-en face, copied
/// from tests/nwmod_parity_test.rs -- the 24-era twins' pre-c-e-d-e-n-t).
fn md5_hex(input: &[u8]) -> String {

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
