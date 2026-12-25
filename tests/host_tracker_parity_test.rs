// host_tracker_parity_test.rs — host_tracker data-struct twin (U1 of the
// host_tracker substrate campaign) + U2 class core + U3 service/application
// tracking methods + HostTrackerStats counters.
// Ground: host_tracker/host_tracker.h   524 L /
//         md5 559a68565f43275b79b17cf10366971c
//         host_tracker/host_tracker.cc 1405 L /
//         md5 ce10485e6188da6f2df6c8ad72aed4a3
//         host_tracker/host_tracker_stats.h 37 L /
//         md5 6d6c14b2dd6a9ecbbd26821aa10580cb
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in this
// file — assertions ride assert_eq!/assert! and the ground reads ride
// unwrap_or_default (the house twin style, rna_mac_cache_parity_test.rs).
// std-only MD5 (the house-md5 law; no md5 crate).
//
// FACES COVERED (src/host_tracker/host_tracker.rs):
//   (a) HostMac default zeroes ttl/mac/primary/last_seen   (h:55-56)
//   (b) HostMac ctor sets fields in ORDER ttl/mac/primary/last_seen (h:58-59)
//   (c) HostApplicationInfo ctor NUL-terminates + null guard (cc:1196-1209)
//   (d) HostClient operator== compares ONLY id+service      (h:147-150)
//   (e) DeviceFingerprint ctor strncpy+NUL-term+null guard  (cc:1036-1043)
//   (f) HostType discriminants HOST=0/ROUTER=1/BRIDGE=2/NAT=3/LB=4 (h:167-174)
//   (g) ground md5/line identity pin for host_tracker.{h,cc}
//   + consts (INFO_SIZE/MAC_SIZE/ZERO_MAC), HostApplication default+ctor,
//     HostClient::new null guard, HostMac_t ctor+operator= fold, and the
//     MAC_SIZE/HostType SINGLE-HOME re-export check (dev 3).

use std::fs;
use std::path::Path;

use snort3::host_tracker::host_tracker::{
    set_info_str, DeviceFingerprint, HostApplication, HostApplicationInfo, HostClient, HostMac,
    HostMac_t, HostTracker, HostType, PayloadVector, INFO_SIZE, MAC_SIZE, ZERO_MAC,
};
use snort3::host_tracker::host_tracker_stats::{
    host_tracker_stats_snapshot, with_host_tracker_stats,
};
use snort3::network_inspectors::appid::appid_session_api::APP_ID_NONE;
use snort3::network_inspectors::appid::application_ids::AppId;

// ---------------------------------------------------------------------------
// house MD5 block (std-only, the house-md5 law; spliced from
// tests/rna_fingerprint_tcp_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_h() -> String {
    format!("{}/src/host_tracker/host_tracker.h", ground_base())
}

fn ground_lit_cc() -> String {
    format!("{}/src/host_tracker/host_tracker.cc", ground_base())
}

fn read(p: &str) -> Vec<u8> {
    // Read the ground file; an unreadable ground yields empty bytes and
    // the identity test then fails loudly on the md5/line asserts.
    fs::read(Path::new(p)).unwrap_or_default()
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

// ---------------------------------------------------------------------------
// (g) ground identity pins (house twin style)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_ground_identity() {
    let h_bytes = read(&ground_lit_h());
    assert_eq!(
        md5_hex(&h_bytes),
        "559a68565f43275b79b17cf10366971c",
        "host_tracker.h md5"
    );
    assert_eq!(
        h_bytes.iter().filter(|&&b| b == b'\n').count(),
        524,
        "host_tracker.h line count"
    );

    let cc_bytes = read(&ground_lit_cc());
    assert_eq!(
        md5_hex(&cc_bytes),
        "ce10485e6188da6f2df6c8ad72aed4a3",
        "host_tracker.cc md5"
    );
    assert_eq!(
        cc_bytes.iter().filter(|&&b| b == b'\n').count(),
        1405,
        "host_tracker.cc line count"
    );
}

// ---------------------------------------------------------------------------
// (A) consts
// ---------------------------------------------------------------------------
#[test]
fn consts_info_mac_zero() {
    // h:49 `#define INFO_SIZE 32`
    assert_eq!(INFO_SIZE, 32, "INFO_SIZE == 32 (host_tracker.h:49)");
    // h:50 `#define MAC_SIZE 6` (reused via the C47 rna_mac_cache seat, dev 3)
    assert_eq!(MAC_SIZE, 6, "MAC_SIZE == 6 (host_tracker.h:50)");
    // h:51 decl + cc:46 def `const uint8_t snort::zero_mac[MAC_SIZE] =
    // {0, 0, 0, 0, 0, 0};`
    assert_eq!(ZERO_MAC, [0u8; 6], "zero_mac == six zero bytes (cc:46)");
}

// ---------------------------------------------------------------------------
// (a) HostMac default zeroes ttl/mac/primary/last_seen (h:55-56)
// ---------------------------------------------------------------------------
#[test]
fn host_mac_default_zeroes() {
    let hm = HostMac::default();
    assert_eq!(hm.ttl, 0, "default ttl == 0 (h:55)");
    assert_eq!(hm.mac, [0u8; MAC_SIZE], "default mac memset 0 (h:56)");
    assert_eq!(hm.primary, 0, "default primary == 0 (h:55)");
    assert_eq!(hm.last_seen, 0, "default last_seen == 0 (h:55)");
}

// ---------------------------------------------------------------------------
// (b) HostMac ctor sets fields in ORDER ttl/mac/primary/last_seen (h:58-59)
// ---------------------------------------------------------------------------
#[test]
fn host_mac_ctor_sets_fields_in_order() {
    // h:62 comment: "the type and order below should match logger's
    // serialization" — the Rust struct preserves the ground field order
    // (ttl, mac, primary, last_seen); this test pins the ctor mapping.
    let mac = [0xAAu8, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let hm = HostMac::new(7, &mac, 1, 0xDEAD_BEEF);
    assert_eq!(hm.ttl, 7, "ctor ttl (h:58 : ttl(p_ttl))");
    assert_eq!(hm.mac, mac, "ctor mac memcpy (h:59 memcpy(mac, p_mac, MAC_SIZE))");
    assert_eq!(hm.primary, 1, "ctor primary (h:58 : primary(p_primary))");
    assert_eq!(hm.last_seen, 0xDEAD_BEEF, "ctor last_seen (h:58 : last_seen(p_last_seen))");
    // the field ORDER itself (serialization parity): declaration order is
    // ttl, mac, primary, last_seen — verified structurally by the ctor
    // above mapping each arg to its named seat, and by HostMac being
    // field-order-stable under Copy/Clone (no reordering face exists).
}

// ---------------------------------------------------------------------------
// (c) HostApplicationInfo ctor NUL-terminates + guards null (cc:1196-1209)
// ---------------------------------------------------------------------------
#[test]
fn host_application_info_ctor_nul_term_and_null_guard() {
    // cc:1196-1209: `if (ver) { strncpy(version, ver, INFO_SIZE);
    // version[INFO_SIZE-1] = '\0'; } if (ven) { strncpy(vendor, ven,
    // INFO_SIZE); vendor[INFO_SIZE-1] = '\0'; }` — NOTE arg order
    // (ver, ven) maps version/vendor respectively.
    let ai = HostApplicationInfo::new(Some("2.0.1"), Some("Acme"));
    assert_eq!(&ai.version[..5], b"2.0.1", "ver -> version (cc:1199)");
    assert_eq!(ai.version[5], 0, "version NUL after content");
    assert_eq!(&ai.vendor[..4], b"Acme", "ven -> vendor (cc:1204)");
    assert_eq!(ai.vendor[4], 0, "vendor NUL after content");
    // the NSDMI face: untouched tail bytes stay zeroed
    assert!(ai.version[6..].iter().all(|&b| b == 0), "version tail zeroed");
    assert!(ai.vendor[5..].iter().all(|&b| b == 0), "vendor tail zeroed");
    // visibility NSDMI (h:77 `bool visibility = true;`)
    assert!(ai.visibility, "visibility default true (h:77)");

    // NUL-termination at the buffer edge: a 40-byte string truncates to 31
    // visible bytes + NUL at INFO_SIZE-1 (ground strncpy + explicit term).
    let long = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"; // 36 chars > INFO_SIZE
    let ai2 = HostApplicationInfo::new(Some(long), None);
    assert_eq!(&ai2.version[..INFO_SIZE - 1], &long.as_bytes()[..INFO_SIZE - 1], "truncated to INFO_SIZE-1 bytes");
    assert_eq!(ai2.version[INFO_SIZE - 1], 0, "version[INFO_SIZE-1] == 0 (cc:1200)");

    // null guards: None leaves the buffers untouched (zeroed NSDMI)
    let ai3 = HostApplicationInfo::new(None, None);
    assert!(ai3.version.iter().all(|&b| b == 0), "null ver -> version zeroed (cc:1198 guard)");
    assert!(ai3.vendor.iter().all(|&b| b == 0), "null ven -> vendor zeroed (cc:1203 guard)");
    assert!(ai3.visibility, "visibility still true");

    // default ctor face (h:70 `= default`): all zeroed + visibility true
    let d = HostApplicationInfo::default();
    assert!(d.vendor.iter().all(|&b| b == 0) && d.version.iter().all(|&b| b == 0));
    assert!(d.visibility);
}

// ---------------------------------------------------------------------------
// (d) HostClient operator== compares ONLY id+service (h:147-150 QUIRK)
// ---------------------------------------------------------------------------
#[test]
fn host_client_eq_compares_only_id_and_service() {
    // h:147-150 `bool operator==(const HostClient& c) const
    // { return id == c.id and service == c.service; }` — version/payloads/
    // num_visible_payloads/visibility are NOT compared.
    let a = HostClient::new(100, Some("1.0"), 200);
    let mut b = a.clone();
    // differ in EVERY non-compared field:
    b.version = [0xFF; INFO_SIZE];
    b.payloads = vec![(9, true), (8, false)];
    b.num_visible_payloads = 42;
    b.visibility = false;
    assert!(a == b, "id+service equal -> == true EVEN THOUGH version/payloads/num_visible/visibility differ (h:147-150)");
    assert!(b == a, "symmetry");

    // id differs -> not equal
    let mut c = a.clone();
    c.id = 101;
    assert!(a != c, "id differs -> != (h:149 id == c.id)");
    // service differs -> not equal
    let mut d = a.clone();
    d.service = 201;
    assert!(a != d, "service differs -> != (h:149 service == c.service)");
    // both differ -> not equal
    let mut e = a.clone();
    e.id = 1;
    e.service = 2;
    assert!(a != e);

    // the null-guard ctor face (cc:1074-1081): id/service set, ver NUL-term,
    // None guard leaves version zeroed.
    let f = HostClient::new(APP_ID_NONE, None, APP_ID_NONE);
    assert_eq!(f.id, APP_ID_NONE, "id = APP_ID_NONE (h:141 NSDMI)");
    assert_eq!(f.service, APP_ID_NONE, "service = APP_ID_NONE (h:143 NSDMI)");
    assert!(f.version.iter().all(|&b| b == 0), "null ver -> version zeroed (cc:1076 guard)");
    assert!(f.payloads.is_empty() && f.num_visible_payloads == 0 && f.visibility, "NSDMI faces (h:144-145,155)");
    let g = HostClient::new(5, Some("9.9"), 6);
    assert_eq!(&g.version[..3], b"9.9");
    assert_eq!(g.version[3], 0);
    assert_eq!(g.id, 5);
    assert_eq!(g.service, 6);
}

// ---------------------------------------------------------------------------
// (e) DeviceFingerprint ctor strncpy+NUL-term+null guard (cc:1036-1043)
// ---------------------------------------------------------------------------
#[test]
fn device_fingerprint_ctor_nul_term_and_null_guard() {
    // cc:1036-1043: `DeviceFingerprint(uint32_t id, uint32_t type, bool jb,
    // const char* dev) : fpid(id), fp_type(type), jail_broken(jb)
    // { if (dev) { strncpy(device, dev, INFO_SIZE);
    // device[INFO_SIZE-1] = '\0'; } }`
    let fp = DeviceFingerprint::new(42, 7, true, Some("Pixel 9"));
    assert_eq!(fp.fpid, 42, "fpid(id) (cc:1037)");
    assert_eq!(fp.fp_type, 7, "fp_type(type) (cc:1037)");
    assert!(fp.jail_broken, "jail_broken(jb) (cc:1037)");
    assert_eq!(&fp.device[..7], b"Pixel 9", "dev -> device (cc:1040)");
    assert_eq!(fp.device[7], 0, "device NUL after content");
    assert!(fp.device[8..].iter().all(|&b| b == 0), "device tail zeroed");

    // edge truncation: 40 chars -> 31 visible + NUL at INFO_SIZE-1
    let long = "aaaaaaaaaabbbbbbbbbccccccccC12345"; // 35 chars
    let fp2 = DeviceFingerprint::new(1, 2, false, Some(long));
    assert_eq!(&fp2.device[..INFO_SIZE - 1], &long.as_bytes()[..INFO_SIZE - 1]);
    assert_eq!(fp2.device[INFO_SIZE - 1], 0, "device[INFO_SIZE-1] == 0 (cc:1041)");

    // null guard: None leaves device zeroed (h:164 NSDMI {'\0'})
    let fp3 = DeviceFingerprint::new(3, 4, false, None);
    assert!(fp3.device.iter().all(|&b| b == 0), "null dev -> device zeroed (cc:1039 guard)");
    assert_eq!((fp3.fpid, fp3.fp_type, fp3.jail_broken), (3, 4, false));
}

// ---------------------------------------------------------------------------
// (f) HostType discriminants (h:167-174) + the SINGLE-HOME re-export (dev 3)
// ---------------------------------------------------------------------------
#[test]
fn host_type_discriminants_and_single_home() {
    // h:167-174 `enum HostType : std::uint32_t { HOST_TYPE_HOST = 0,
    // HOST_TYPE_ROUTER, HOST_TYPE_BRIDGE, HOST_TYPE_NAT, HOST_TYPE_LB }`
    assert_eq!(HostType::Host as u32, 0, "HOST_TYPE_HOST = 0 (h:169)");
    assert_eq!(HostType::Router as u32, 1, "HOST_TYPE_ROUTER = 1 (h:170)");
    assert_eq!(HostType::Bridge as u32, 2, "HOST_TYPE_BRIDGE = 2 (h:171)");
    assert_eq!(HostType::Nat as u32, 3, "HOST_TYPE_NAT = 3 (h:172)");
    assert_eq!(HostType::Lb as u32, 4, "HOST_TYPE_LB = 4 (h:173)");
    // the underlying type is u32 (h:167 `: std::uint32_t`)
    let ht: HostType = HostType::Lb;
    let as_u32: u32 = ht as u32;
    assert_eq!(as_u32, 4);

    // dev 3 SINGLE-HOME check: the re-exported name IS the rna_mac_cache
    // seat (compile-time proof — the binding below type-checks only if
    // host_tracker::HostType and rna_mac_cache::HostType are the SAME type).
    let via_rna: snort3::network_inspectors::rna::rna_mac_cache::HostType =
        snort3::host_tracker::host_tracker::HostType::Nat;
    assert_eq!(via_rna as u32, 3, "re-export IS the rna_mac_cache seat (dev 3)");
    let via_rna_mac: usize = snort3::network_inspectors::rna::rna_mac_cache::MAC_SIZE;
    assert_eq!(via_rna_mac as usize, MAC_SIZE, "MAC_SIZE re-export IS the rna seat (dev 3)");
}

// ---------------------------------------------------------------------------
// HostApplication: default (h:86) + ctor (h:87-89) + Clone/operator= face
// ---------------------------------------------------------------------------
#[test]
fn host_application_default_and_ctor() {
    // h:86 `HostApplication() = default;` — the NSDMI face (h:113-132).
    let d = HostApplication::default();
    assert_eq!(d.port, 0, "port = 0 (h:113)");
    assert_eq!(d.proto, 255, "proto = PROTO_NOT_SET = 255 (h:114, codec.rs:122)");
    assert_eq!(d.appid, APP_ID_NONE, "appid = APP_ID_NONE (h:115)");
    assert!(!d.inferred_appid, "inferred_appid = false (h:116)");
    assert_eq!(d.hits, 0, "hits = 0 (h:117)");
    assert_eq!(d.last_seen, 0, "last_seen = 0 (h:118)");
    assert!(d.user.iter().all(|&b| b == 0), "user all-zero bytes (h:119 NSDMI)");
    assert_eq!(d.user_login, 0, "user_login = 0 (h:120)");
    assert!(!d.banner_updated, "banner_updated = false (h:121)");
    assert_eq!(d.num_visible_payloads, 0, "num_visible_payloads = 0 (h:122)");
    assert!(d.info.is_empty() && d.payloads.is_empty(), "info/payloads empty (h:124-125)");
    assert!(d.visibility, "visibility = true (h:132)");

    // h:87-89 ctor (Port, IpProtocol, AppId, bool inferred [, ht=0, ls=0,
    // banner=false]) — the defaulted args ride the NSDMI defaults.
    let a = HostApplication::new(443, 6, 12, true);
    assert_eq!(a.port, 443);
    assert_eq!(a.proto, 6);
    assert_eq!(a.appid, 12);
    assert!(a.inferred_appid, "the `in` param rides inferred_appid (h:87)");
    // defaulted args -> NSDMI defaults
    assert_eq!(a.hits, 0, "ht default 0 (h:87)");
    assert_eq!(a.last_seen, 0, "ls default 0 (h:88)");
    assert!(!a.banner_updated, "banner default false (h:88)");
    assert_eq!(a.proto, 6);

    // Clone == ground operator= (h:95-111, dev 5): ALL fields copy,
    // including user/user_login/banner_updated (the operator= face).
    let mut src = HostApplication::new(80, 6, 3, false);
    src.user = [b'u'; INFO_SIZE];
    src.user_login = 1;
    src.banner_updated = true;
    src.num_visible_payloads = 2;
    src.payloads = vec![(7, true)];
    src.info = vec![HostApplicationInfo::new(Some("1"), Some("V"))];
    src.visibility = false;
    let cp = src.clone();
    assert_eq!(cp.port, src.port);
    assert_eq!(cp.proto, src.proto);
    assert_eq!(cp.appid, src.appid);
    assert_eq!(cp.inferred_appid, src.inferred_appid);
    assert_eq!(cp.hits, src.hits);
    assert_eq!(cp.last_seen, src.last_seen);
    assert_eq!(cp.user, src.user, "operator= memcpy(user) (h:108)");
    assert_eq!(cp.user_login, src.user_login, "operator= user_login (h:109)");
    assert_eq!(cp.banner_updated, src.banner_updated, "operator= banner_updated (h:106)");
    assert_eq!(cp.num_visible_payloads, src.num_visible_payloads);
    assert_eq!(cp.payloads, src.payloads);
    assert_eq!(cp.info.len(), 1);
    assert_eq!(&cp.info[0].version[..1], b"1");
    assert!(!cp.visibility, "operator= visibility (h:105)");

    // in-place assignment face (operator= on an existing value)
    let mut dst = HostApplication::default();
    assert_eq!(dst.port, 0, "dst starts default (pre-assignment read)");
    dst = src.clone();
    assert_eq!(dst.user, src.user);
    assert_eq!(dst.payloads.len(), 1);
}

// ---------------------------------------------------------------------------
// HostMac_t: ctor (h:179-180) + operator= fold (h:182-189, dev 4)
// ---------------------------------------------------------------------------
#[test]
fn host_mac_t_ctor_and_assignment_fold() {
    let mac = [1u8, 2, 3, 4, 5, 6];
    let hm = HostMac_t::new(9, &mac, 1, 12345);
    // the base slice (composition fold, dev 4): .inner maps HostMac
    assert_eq!(hm.inner.ttl, 9, "inner.ttl (h:179 delegate)");
    assert_eq!(hm.inner.mac, mac, "inner.mac (h:179 delegate)");
    assert_eq!(hm.inner.primary, 1, "inner.primary (h:179 delegate)");
    assert_eq!(hm.inner.last_seen, 12345, "inner.last_seen (h:179 delegate)");
    assert!(hm.visibility, "visibility NSDMI true (h:192)");

    // h:182-189 operator=: copies ttl/primary/last_seen/visibility/mac —
    // exactly the composed fields; the derived assignment face copies the
    // same five (inner = HostMac copy + visibility).
    let mut dst = HostMac_t::new(0, &[0; MAC_SIZE], 0, 0);
    assert_eq!(dst.inner.ttl, 0, "dst starts zeroed (pre-assignment read)");
    dst = hm.clone();
    assert_eq!(dst.inner.ttl, 9);
    assert_eq!(dst.inner.mac, mac);
    assert_eq!(dst.inner.primary, 1);
    assert_eq!(dst.inner.last_seen, 12345);
    assert!(dst.visibility);
    // the ground operator= face with visibility false rides the same fold
    let mut src2 = hm.clone();
    src2.visibility = false; // cc:894 `mac_t.visibility = false;`
    let mut dst2 = HostMac_t::new(0, &[0; MAC_SIZE], 0, 0);
    assert!(dst2.visibility, "dst2 starts visible (pre-assignment read)");
    dst2 = src2.clone();
    assert!(!dst2.visibility, "operator= copies visibility (h:186)");
}

// ---------------------------------------------------------------------------
// set_info_str helper (dev 7): the ground strncpy idiom face
// ---------------------------------------------------------------------------
#[test]
fn set_info_str_helper_faces() {
    let mut buf = [0u8; INFO_SIZE];
    set_info_str(&mut buf, Some("hello"));
    assert_eq!(&buf[..5], b"hello");
    assert_eq!(buf[5], 0);
    // null guard: None leaves the buffer untouched
    let mut buf2 = [0u8; INFO_SIZE];
    set_info_str(&mut buf2, None);
    assert!(buf2.iter().all(|&b| b == 0));
    // exact-fit: INFO_SIZE-1 chars + NUL
    let fit = "x".repeat(INFO_SIZE - 1);
    set_info_str(&mut buf, Some(&fit));
    assert_eq!(buf[INFO_SIZE - 1], 0, "NUL at INFO_SIZE-1 (cc idiom)");
    assert!(buf[..INFO_SIZE - 1].iter().all(|&b| b == b'x'));
}

// ---------------------------------------------------------------------------
// type aliases resolve (Payload_t/PayloadVector typedefs, h:81-82)
// ---------------------------------------------------------------------------
#[test]
fn payload_typedef_faces() {
    let pv: PayloadVector = vec![(APP_ID_NONE, false), (3, true)];
    assert_eq!(pv.len(), 2);
    assert_eq!(pv[0], (APP_ID_NONE, false));
    let _appid: AppId = 0; // AppId = i32 (application_ids.rs:16)
    assert_eq!(APP_ID_NONE, 0, "APP_ID_NONE == 0 (application_ids.h:42 NONE=0)");
}

// ===========================================================================
// U2 — the `HostTracker` CLASS twin (src/host_tracker/host_tracker.rs U2
// landing; ground h:202-519 + the cc bodies). Clock driving follows the
// rna_mac_cache_parity_test.rs:181-214 face (packet_time_update). All
// clock values ride `packet_time() + offset` (NOT absolute constants) so
// the tests hold under ANY libtest thread/order arrangement: the
// packet_time_update forward-clamp (packet_time.rs:96-106, only moves
// forward) then never bites. NOTE the cc bodies stamp the HOST's
// `last_seen` member (cc:127/132/155/285), not the clock — advancing the
// clock alone does NOT move a mac timestamp; `update_last_seen()` does.
// ===========================================================================

// ---------------------------------------------------------------------------
// (a) ctor: last_seen/nat_count_start from packet_time + NSDMI faces +
// visibility default (cc:49-54)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_ctor_seeds_from_packet_time() {
    use snort3::time::packet_time::packet_time;

    let ht = HostTracker::new();
    // cc:52 `last_seen = nat_count_start = (uint32_t) packet_time();` —
    // read the clock right after construction (thread-local, no update in
    // between) so the assert holds on ANY harness thread.
    let t = packet_time() as u32;
    assert_eq!(ht.get_last_seen(), t, "ctor last_seen = packet_time() (cc:52)");
    // the NSDMI faces (h:450-488):
    assert_eq!(ht.get_hops(), 255, "hops NSDMI ~0 = 255 (h:450)");
    assert_eq!(ht.get_last_event(), u32::MAX, "last_event NSDMI ~0 = u32::MAX (h:452)");
    assert_eq!(ht.get_host_type(), HostType::Host, "host_type NSDMI HOST (h:476)");
    // cc:53 `visibility = host_cache.get_valid_id(0);` — host_cache is a
    // LATER unit; the landing substitutes visibility=0 with cite (dev-10).
    // (No public reader in U2; pinned structurally: the landing compiles
    // with the seat seeded 0.)
}

// ---------------------------------------------------------------------------
// (b) update_last_seen advances last_seen from packet_time (cc:56-61)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_update_last_seen_follows_clock() {
    use snort3::file_api::file_lib::TimeVal;
    use snort3::time::packet_time::{packet_time, packet_time_update};

    let base = packet_time();
    packet_time_update(&TimeVal { tv_sec: base + 1, tv_usec: 0 });
    let ht = HostTracker::new();
    let t0 = packet_time() as u32;
    assert_eq!(ht.get_last_seen(), t0, "ctor seeds from clock (cc:52)");

    // cc:58-60 `lock_guard; last_seen = (uint32_t) packet_time();`
    packet_time_update(&TimeVal { tv_sec: base + 2, tv_usec: 0 });
    ht.update_last_seen();
    let t1 = packet_time() as u32;
    assert!(t1 > t0, "clock moved forward");
    assert_eq!(ht.get_last_seen(), t1, "update_last_seen = packet_time() (cc:60)");
}

// ---------------------------------------------------------------------------
// (c) update_last_event: 0 falls back to last_seen; nonzero takes `time`
// (cc:63-67)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_update_last_event_faces() {
    use snort3::file_api::file_lib::TimeVal;
    use snort3::time::packet_time::{packet_time, packet_time_update};

    let base = packet_time();
    packet_time_update(&TimeVal { tv_sec: base + 1, tv_usec: 0 });
    let ht = HostTracker::new();

    // h:218 default arg `time = 0` (Rust face: pass 0 explicitly).
    // cc:66 `last_event = time ? time : last_seen;` — 0 -> last_seen.
    ht.update_last_event(0);
    assert_eq!(ht.get_last_event(), ht.get_last_seen(), "time=0 -> last_seen (cc:66)");

    // nonzero time -> last_event = time (cc:66)
    ht.update_last_event(999);
    assert_eq!(ht.get_last_event(), 999, "time=999 -> last_event (cc:66)");

    // the fallback tracks a NEW last_seen: advance clock + re-apply 0
    packet_time_update(&TimeVal { tv_sec: base + 2, tv_usec: 0 });
    ht.update_last_seen();
    assert!(ht.get_last_seen() > (base + 1) as u32, "clock advanced past ctor time");
    ht.update_last_event(0);
    assert_eq!(ht.get_last_event(), ht.get_last_seen(), "fallback follows updated last_seen (cc:66)");
}

// ---------------------------------------------------------------------------
// (d) get_network_protos / get_xport_protos filter on `.second` (h:225-244)
// + add_network_proto / add_xport_proto set logic (cc:69-111)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_proto_sets() {
    let ht = HostTracker::new();

    // cc:87-88 new proto -> push (type, true), return true
    assert!(ht.add_network_proto(6), "add_network_proto(6) new -> true (cc:88)");
    assert!(ht.add_network_proto(17), "add_network_proto(17) new -> true (cc:88)");
    // cc:77-78 already visible -> false
    assert!(!ht.add_network_proto(6), "add_network_proto(6) visible -> false (cc:78)");
    // h:227-232 filter: only visible protos (all three are visible here)
    assert_eq!(ht.get_network_protos(), vec![6u16, 17u16], "get_network_protos (h:232)");

    // xport face (u8 keys; the h:242 emplace_back widens to u16 in the
    // vector<uint16_t> return)
    assert!(ht.add_xport_proto(17), "add_xport_proto(17) new -> true (cc:110)");
    assert!(!ht.add_xport_proto(17), "add_xport_proto(17) visible -> false (cc:100)");
    assert!(ht.add_xport_proto(6), "add_xport_proto(6) new -> true (cc:110)");
    assert_eq!(ht.get_xport_protos(), vec![17u16, 6u16], "get_xport_protos (h:243)");

    // NOTE: the cc:80-81 invisible branch (proto.second false -> set true,
    // true) is UNREACHABLE in U2 — the only setter that could flip
    // second=false is set_network_proto_visibility cc:936 (deferred, U3).
}

// ---------------------------------------------------------------------------
// (e) add_mac / get_hostmac / get_last_seen_mac round-trip
// (cc:113-159 / cc:202-220 / cc:222-239)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_mac_round_trip() {
    use snort3::file_api::file_lib::TimeVal;
    use snort3::time::packet_time::{packet_time, packet_time_update};

    let base = packet_time();
    packet_time_update(&TimeVal { tv_sec: base + 1, tv_usec: 0 });
    let ht = HostTracker::new();
    let mac_a = [0xAAu8, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let mac_b = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66];
    let ctor_ls = ht.get_last_seen();

    // cc:115 zero guard: add_mac(zero_mac, ...) -> false
    assert!(!ht.add_mac(&ZERO_MAC, 5, 0), "add_mac zero_mac -> false (cc:115)");
    // cc:155-158 new mac -> push + num_visible_macs++, true
    assert!(ht.add_mac(&mac_a, 5, 0), "add_mac new -> true (cc:158)");

    // cc:202-220 get_hostmac round-trip (base-class slice face, dev 4)
    let mut hm = HostMac::default();
    assert!(ht.get_hostmac(&mac_a, &mut hm), "get_hostmac visible match -> true (cc:216)");
    assert_eq!(hm.ttl, 5, "round-trip ttl (cc:215)");
    assert_eq!(hm.mac, mac_a, "round-trip mac (cc:215)");
    assert_eq!(hm.primary, 0, "round-trip primary (cc:215)");
    assert_eq!(hm.last_seen, ctor_ls, "round-trip last_seen == ctor time (cc:155)");

    // cc:219 no match -> false
    assert!(!ht.get_hostmac(&mac_b, &mut hm), "get_hostmac no match -> false (cc:219)");
    // cc:204 zero guard -> false
    assert!(!ht.get_hostmac(&ZERO_MAC, &mut hm), "get_hostmac zero_mac -> false (cc:204)");

    // cc:125-128: re-add a VISIBLE mac -> false, but last_seen REFRESHES.
    // NOTE: the stamp rides the HOST's last_seen member, so advance the
    // clock AND call update_last_seen() (cc:60) to move it.
    packet_time_update(&TimeVal { tv_sec: base + 2, tv_usec: 0 });
    ht.update_last_seen();
    assert!(!ht.add_mac(&mac_a, 9, 1), "re-add visible -> false (cc:128)");
    let mut hm2 = HostMac::default();
    assert!(ht.get_hostmac(&mac_a, &mut hm2));
    assert_eq!(hm2.ttl, 5, "visible re-add does NOT change ttl (cc:127 touches last_seen only)");
    assert_eq!(hm2.last_seen, ht.get_last_seen(), "visible re-add refreshes last_seen (cc:127)");
    assert!(hm2.last_seen > ctor_ls, "the refresh actually moved the stamp");

    // cc:222-239 get_last_seen_mac: max last_seen over VISIBLE macs.
    // mac_a holds the newest stamp now (the only mac) -> it wins.
    let mut out = [0u8; MAC_SIZE];
    let r = ht.get_last_seen_mac(&mut out);
    assert_eq!(r, mac_a, "get_last_seen_mac -> mac_a (newest visible, cc:228)");
    assert_eq!(out, mac_a, "out-param copied (cc:234)");

    // add mac_b stamped with a NEWER host last_seen -> mac_b wins
    packet_time_update(&TimeVal { tv_sec: base + 3, tv_usec: 0 });
    ht.update_last_seen();
    assert!(ht.add_mac(&mac_b, 3, 0), "add_mac mac_b -> true");
    let mut out2 = [0u8; MAC_SIZE];
    assert_eq!(ht.get_last_seen_mac(&mut out2), mac_b, "mac_b stamped newer -> wins (cc:228)");

    // cc:238: an EMPTY tracker returns zero_mac (max_hm == nullptr)
    let empty = HostTracker::new();
    let mut out3 = [0u8; MAC_SIZE];
    assert_eq!(empty.get_last_seen_mac(&mut out3), ZERO_MAC, "empty -> zero_mac (cc:238)");
    assert_eq!(out3, ZERO_MAC, "zero_mac copied to out-param");
}

// ---------------------------------------------------------------------------
// (f) make_primary flips primary false->true; cc:285 refreshes last_seen
// BEFORE the primary check; second call returns false (cc:263-293)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_make_primary() {
    use snort3::file_api::file_lib::TimeVal;
    use snort3::time::packet_time::{packet_time, packet_time_update};

    let base = packet_time();
    packet_time_update(&TimeVal { tv_sec: base + 1, tv_usec: 0 });
    let ht = HostTracker::new();
    let mac = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06];
    let ctor_ls = ht.get_last_seen();

    assert!(!ht.make_primary(&ZERO_MAC), "make_primary zero_mac -> false (cc:265)");
    assert!(!ht.make_primary(&mac), "make_primary no match -> false (cc:283)");
    assert!(ht.add_mac(&mac, 4, 0), "add_mac primary=0");

    // cc:285 refreshes last_seen FIRST (to the HOST member — advance the
    // clock + update_last_seen so the refresh is observable), then
    // cc:286-289 flips primary
    packet_time_update(&TimeVal { tv_sec: base + 2, tv_usec: 0 });
    ht.update_last_seen();
    assert!(ht.make_primary(&mac), "make_primary false->true -> true (cc:289)");
    let mut hm = HostMac::default();
    assert!(ht.get_hostmac(&mac, &mut hm));
    assert_eq!(hm.primary, 1, "primary flipped to 1 (cc:288)");
    assert_eq!(hm.last_seen, ht.get_last_seen(), "cc:285 refreshed last_seen");
    assert!(hm.last_seen > ctor_ls, "the cc:285 refresh actually moved the stamp");

    // cc:286-292: already primary -> false (even though last_seen refreshes)
    packet_time_update(&TimeVal { tv_sec: base + 3, tv_usec: 0 });
    ht.update_last_seen();
    assert!(!ht.make_primary(&mac), "already primary -> false (cc:292)");
    let mut hm2 = HostMac::default();
    assert!(ht.get_hostmac(&mac, &mut hm2));
    assert_eq!(hm2.last_seen, ht.get_last_seen(), "cc:285 refresh happens even on the false face");
}

// ---------------------------------------------------------------------------
// (g) update_mac_ttl — THE CODE FACE IS A RAISE (cc:251 `hm.ttl < new_ttl`),
// NOT the "decreased" the stale h:275 comment claims. This test PINS THE
// CODE: raise allowed, lower/none/equal rejected (cc:251-257).
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_update_mac_ttl_raises_not_decreases() {
    let ht = HostTracker::new();
    let mac = [0xDEu8, 0xAD, 0xBE, 0xEF, 0x00, 0x01];
    assert!(ht.add_mac(&mac, 5, 0), "add_mac ttl=5");

    // cc:243 zero guard -> false
    assert!(!ht.update_mac_ttl(&ZERO_MAC, 9), "update_mac_ttl zero_mac -> false (cc:243)");
    // cc:260 no match -> false
    assert!(!ht.update_mac_ttl(&[9u8; MAC_SIZE], 9), "update_mac_ttl no match -> false (cc:260)");

    // RAISE face: ttl 5 -> 9 (cc:251 `hm.ttl < new_ttl`) -> true
    assert!(ht.update_mac_ttl(&mac, 9), "raise 5->9 -> true (cc:251-254)");
    let mut hm = HostMac::default();
    assert!(ht.get_hostmac(&mac, &mut hm));
    assert_eq!(hm.ttl, 9, "ttl raised to 9 (cc:253)");

    // the stale-comment face the h:275 comment would imply: LOWERING is
    // REJECTED by the code (cc:251 `<` is false, cc:257 -> false)
    assert!(!ht.update_mac_ttl(&mac, 3), "lower 9->3 rejected (cc:251/257 — h:275 comment is stale)");
    let mut hm2 = HostMac::default();
    assert!(ht.get_hostmac(&mac, &mut hm2));
    assert_eq!(hm2.ttl, 9, "ttl unchanged after rejected lower");

    // equal ttl -> false (strict `<`)
    assert!(!ht.update_mac_ttl(&mac, 9), "equal ttl -> false (strict <, cc:251)");
}

// ---------------------------------------------------------------------------
// (h) set_host_type / get_host_type round-trip (h:246-256)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_host_type_round_trip() {
    let ht = HostTracker::new();
    assert_eq!(ht.get_host_type(), HostType::Host, "default HOST (h:476)");
    ht.set_host_type(HostType::Router);
    assert_eq!(ht.get_host_type(), HostType::Router, "round-trip Router (h:249/255)");
    ht.set_host_type(HostType::Lb);
    assert_eq!(ht.get_host_type(), HostType::Lb, "round-trip Lb");
}

// ---------------------------------------------------------------------------
// hops face: update_hops / reset_hops_if_primary (h:264-268 / cc:295-309)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_hops_face() {
    let ht = HostTracker::new();
    assert_eq!(ht.get_hops(), 255, "hops NSDMI ~0 (h:450)");

    // cc:299-308: no primary mac -> false, hops untouched
    assert!(!ht.reset_hops_if_primary(), "no primary -> false (cc:308)");
    assert_eq!(ht.get_hops(), 255, "hops untouched");

    // cc:299-305: primary+visible mac present, hops != 0 -> hops = 0, true
    let mac = [0xC0u8, 0xFF, 0xEE, 0x00, 0x00, 0x01];
    assert!(ht.add_mac(&mac, 1, 0));
    assert!(ht.make_primary(&mac), "make mac primary");
    assert!(ht.reset_hops_if_primary(), "primary + hops!=0 -> true (cc:305)");
    assert_eq!(ht.get_hops(), 0, "hops reset to 0 (cc:304)");
    // cc:302-303: hops already 0 -> false
    assert!(!ht.reset_hops_if_primary(), "hops already 0 -> false (cc:303)");

    // update_hops (h:267) then reset again -> true
    ht.update_hops(3);
    assert_eq!(ht.get_hops(), 3, "update_hops (h:267)");
    assert!(ht.reset_hops_if_primary(), "primary still present -> true (cc:305)");
    assert_eq!(ht.get_hops(), 0, "hops reset again");
}

// ---------------------------------------------------------------------------
// (i) ground md5/line identity pin — already covered by
// host_tracker_ground_identity() above (h 524 L / cc 1405 L, both md5s),
// unchanged by U2; re-pinned there.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// U3 — SERVICE / APPLICATION tracking methods + HostTrackerStats counters
// (src/host_tracker/host_tracker.rs :1007-1499 + host_tracker_stats.rs).
// The module-private _no_lock helpers (h:493-501) are exercised by the
// in-source tests in src/host_tracker/host_tracker.rs (#[cfg(test)] mod
// tests, the h:520-521 friend face); the twin covers the PUBLIC faces.
// Stats assertions ride SNAPSHOT DELTAS (the thread-local seat has no reset
// face; the extractor_config_parity_test.rs:313 precedent).
// ---------------------------------------------------------------------------
fn ground_lit_stats_h() -> String {
    format!("{}/src/host_tracker/host_tracker_stats.h", ground_base())
}

/// (h) ground identity pin for host_tracker_stats.h — 37 L /
/// md5 6d6c14b2dd6a9ecbbd26821aa10580cb (stats.h:26-36: PegCount fields
/// service_adds/service_finds :28-32, extern THREAD_LOCAL seat :34).
#[test]
fn u3_host_tracker_stats_ground_identity() {
    let b = read(&ground_lit_stats_h());
    assert_eq!(
        md5_hex(&b),
        "6d6c14b2dd6a9ecbbd26821aa10580cb",
        "host_tracker_stats.h md5"
    );
    assert_eq!(
        b.iter().filter(|&&x| x == b'\n').count(),
        37,
        "host_tracker_stats.h line count"
    );
}

/// (A) the thread-local seat shape: with_host_tracker_stats mutates,
/// host_tracker_stats_snapshot reads (stats.h:34 extern THREAD_LOCAL fold).
#[test]
fn u3_host_tracker_stats_seat_shape() {
    let before = host_tracker_stats_snapshot();
    with_host_tracker_stats(|s| {
        s.service_adds += 1;
        s.service_finds += 5;
    });
    let after = host_tracker_stats_snapshot();
    assert_eq!(after.service_adds - before.service_adds, 1, "seat add face");
    assert_eq!(after.service_finds - before.service_finds, 5, "seat add face");
}

/// (a) add_service: emplace + num_visible_services++ (cc:376-377);
/// add_service_from_app emplace (cc:480-481); found-visible no-op leaves
/// the count.
#[test]
fn u3_add_service_emplace_and_count() {
    let ht = HostTracker::new();
    assert_eq!(ht.get_service_count(), 0, "cc:510 empty");

    let mut added = false;
    assert!(ht.add_service(80, 6, 42, false, Some(&mut added)), "cc:381");
    assert!(added, "cc:378-379");
    assert_eq!(ht.get_service_count(), 1, "cc:377 num_visible_services++");
    assert_eq!(ht.get_appid(80, 6, false, false), 42);

    // found + visible + same appid -> no-op (no second count)
    assert!(ht.add_service(80, 6, 42, false, None), "cc:373");
    assert_eq!(ht.get_service_count(), 1);

    // second overload (cc:450-488) emplace face
    let app = HostApplication::new(81, 17, 43, false);
    assert!(ht.add_service_from_app(&app, None), "cc:485");
    assert_eq!(ht.get_service_count(), 2, "cc:481");
    assert_eq!(ht.get_appid(81, 17, false, false), 43);
    assert_eq!(ht.get_client_count(), 0, "cc:1071 clients untouched");
}

/// (b) add_service appid-change path (cc:355-361): changed appid (and !=
/// APP_ID_NONE) -> update + reset + *added=true. The cc:355 guard:
/// appid == APP_ID_NONE NEVER changes the row.
#[test]
fn u3_add_service_appid_change() {
    let ht = HostTracker::new();
    assert!(ht.add_service(80, 6, 42, false, None));

    let mut added = false;
    assert!(ht.add_service(80, 6, 43, true, Some(&mut added)), "cc:373");
    assert!(added, "cc:360-361 appid change -> *added = true");
    assert_eq!(ht.get_appid(80, 6, false, false), 43, "cc:357 appid updated");

    // cc:355 guard: APP_ID_NONE never triggers the change branch
    let mut added2 = false;
    assert!(ht.add_service(80, 6, APP_ID_NONE, false, Some(&mut added2)));
    assert!(!added2, "cc:355 guard: APP_ID_NONE leaves the row");
    assert_eq!(ht.get_appid(80, 6, false, false), 43);
    assert_eq!(ht.get_service_count(), 1, "no count change on found face");
}

/// (c) clear_service quirk (cc:385-397, dev U3-4): zeroes
/// port/proto/appid/inferred/hits/last_seen + clears payloads/info +
/// banner_updated — but does NOT touch user/user_login. proto is 0
/// (cc:389 `(IpProtocol) 0`), NOT PROTO_NOT_SET (255).
#[test]
fn u3_clear_service_user_preservation_quirk() {
    let ht = HostTracker::new();
    let mut ha = HostApplication::new(80, 6, 42, true);
    ha.hits = 5;
    ha.last_seen = 777;
    ha.banner_updated = true;
    ha.payloads.push((7, true));
    ha.info.push(HostApplicationInfo::new(Some("v"), Some("ven")));
    ha.user[0] = b'x';
    ha.user_login = 1;

    ht.clear_service(&mut ha);

    assert_eq!(ha.port, 0, "cc:388");
    assert_eq!(ha.proto, 0, "cc:389 (IpProtocol) 0 — NOT PROTO_NOT_SET");
    assert_eq!(ha.appid, 0, "cc:390 (AppId) 0");
    assert!(!ha.inferred_appid, "cc:391");
    assert_eq!(ha.hits, 0, "cc:392");
    assert_eq!(ha.last_seen, 0, "cc:393");
    assert!(ha.payloads.is_empty(), "cc:394");
    assert!(ha.info.is_empty(), "cc:395");
    assert!(!ha.banner_updated, "cc:396");
    // THE QUIRK: user/user_login survive the clear (no write in cc:388-396)
    assert_eq!(ha.user[0], b'x', "cc:388-396 has no user write — quirk");
    assert_eq!(ha.user_login, 1, "cc:388-396 has no user_login write — quirk");
}

/// (e, public face) add_service_seen (cc:617-623): the emplace/match/
/// appid-change paths of find_and_add_service_no_lock, returned BY VALUE
/// (cc:622 `return *ha`). The cc:565 hits=1 then cc:571-572 hits=0 quirk
/// on the visible appid-change path. max_services=0 (h:501 default) makes
/// the cap branch unreachable here — the cap itself is covered by the
/// in-source test.
#[test]
fn u3_add_service_seen_faces() {
    let ht = HostTracker::new();

    // emplace path (cc:590-612)
    let mut is_new = false;
    let row = ht.add_service_seen(80, 6, 100, &mut is_new, 42);
    assert!(is_new, "cc:590");
    assert_eq!(row.appid, 42);
    assert_eq!(row.hits, 1, "cc:611 hits arg = 1");
    assert_eq!(row.last_seen, 100, "cc:611 lseen arg");

    // match path (cc:579-582): hits++, last_seen refresh, is_new untouched
    let mut is_new2 = false;
    let row2 = ht.add_service_seen(80, 6, 200, &mut is_new2, 42);
    assert!(!is_new2, "visible match leaves is_new");
    assert_eq!(row2.hits, 2, "cc:580 ++s.hits");
    assert_eq!(row2.last_seen, 200, "cc:582");

    // appid change on a VISIBLE row: cc:560-565 sets hits=1, then the
    // cc:566 `if (!s.visibility)` else (cc:571-572) resets hits=0 — quirk
    let mut is_new3 = false;
    let row3 = ht.add_service_seen(80, 6, 300, &mut is_new3, 7);
    assert!(is_new3, "cc:564");
    assert_eq!(row3.appid, 7, "cc:562");
    assert_eq!(row3.hits, 0, "cc:565 hits=1 then cc:571-572 hits=0");
    assert_eq!(row3.last_seen, 300, "cc:582");
    assert_eq!(ht.get_service_count(), 1, "no new row on the change path");
}

/// (f) the service_adds-on-EVERY-call quirk (cc:346 scalar overload,
/// cc:452 second overload, cc:591 the find_and_add add branch) — snapshot
/// deltas. service_finds: cc:493 get_appid, cc:553 find_and_add, cc:627
/// update_service, cc:677 update_service_info.
#[test]
fn u3_service_stats_quirks() {
    let ht = HostTracker::new();
    let before = host_tracker_stats_snapshot();

    // cc:346: EVERY add_service call bumps service_adds — even the found
    // visible no-op (cc:352-373 adds nothing)
    ht.add_service(80, 6, 42, false, None);
    ht.add_service(80, 6, 42, false, None);
    let mid = host_tracker_stats_snapshot();
    assert_eq!(
        mid.service_adds - before.service_adds,
        2,
        "cc:346 quirk: adds on EVERY call, not just adds"
    );

    // cc:452: the second overload bumps too
    let app = HostApplication::new(81, 17, 43, false);
    ht.add_service_from_app(&app, None);
    let mid2 = host_tracker_stats_snapshot();
    assert_eq!(mid2.service_adds - before.service_adds, 3, "cc:452");

    // cc:591: add_service_seen on a NEW row bumps adds (the add branch);
    // on an EXISTING row it does not
    let mut n1 = false;
    ht.add_service_seen(82, 6, 100, &mut n1, 44);
    let mid3 = host_tracker_stats_snapshot();
    assert_eq!(mid3.service_adds - before.service_adds, 4, "cc:591 add branch");
    let mut n2 = false;
    ht.add_service_seen(82, 6, 200, &mut n2, 44);
    let mid4 = host_tracker_stats_snapshot();
    assert_eq!(mid4.service_adds - before.service_adds, 4, "match path: no cc:591 bump");

    // service_finds faces
    let finds_before = mid4.service_finds;
    ht.get_appid(80, 6, false, false); // cc:493
    let mut ha = HostApplication::new(80, 6, 42, false);
    ht.update_service(&ha); // cc:627
    ht.update_service_info(&mut ha, None, None, 4); // cc:677
    let mut n3 = false;
    ht.add_service_seen(83, 6, 100, &mut n3, 45); // cc:553
    let after = host_tracker_stats_snapshot();
    assert_eq!(
        after.service_finds - finds_before,
        4,
        "cc:493 + cc:627 + cc:677 + cc:553"
    );
}

/// (g) find_or_add_client (cc:1084-1125): emplace face (cc:1108-1109,
/// cc:1123), visible-match face (cc:1095-1102, is_new untouched), version
/// mismatch -> new row, null-version face (cc:1092).
#[test]
fn u3_find_or_add_client_faces() {
    let ht = HostTracker::new();

    let mut is_new = false;
    let c = ht.find_or_add_client(1, Some("1.0"), 2, &mut is_new);
    assert!(is_new, "cc:1108");
    assert_eq!(ht.get_client_count(), 1, "cc:1109");
    assert_eq!(c.id, 1, "cc:1123");
    assert_eq!(c.service, 2);

    // visible match: is_new untouched, no count change (cc:1095-1102)
    let mut is_new2 = false;
    let c2 = ht.find_or_add_client(1, Some("1.0"), 2, &mut is_new2);
    assert!(!is_new2, "cc:1095-1100 visible match leaves is_new");
    assert_eq!(ht.get_client_count(), 1);
    assert_eq!(c2.id, 1);

    // version mismatch -> new row
    let mut is_new3 = false;
    let c3 = ht.find_or_add_client(1, Some("2.0"), 2, &mut is_new3);
    assert!(is_new3);
    assert_eq!(ht.get_client_count(), 2);
    assert_eq!(c3.id, 1);

    // null version face: no empty-version row exists -> new row (cc:1092)
    let mut is_new4 = false;
    ht.find_or_add_client(1, None, 2, &mut is_new4);
    assert!(is_new4);
    assert_eq!(ht.get_client_count(), 3);
}

/// add_client_payload (cc:399-448): emplace + copy-backs (cc:440-444),
/// already-visible -> false (cc:413-414), cap -> false (cc:437-438),
/// unknown client -> false (cc:445). NO stats bumps (measured: no
/// host_tracker_stats reference in cc:399-448).
#[test]
fn u3_add_client_payload_faces() {
    let ht = HostTracker::new();
    let before = host_tracker_stats_snapshot();

    let mut is_new = false;
    let mut hc = ht.find_or_add_client(1, Some("1.0"), 2, &mut is_new);

    assert!(ht.add_client_payload(&mut hc, 7, 4), "cc:444");
    assert_eq!(hc.payloads, vec![(7, true)], "cc:441 copy-back");

    // already visible -> false
    assert!(!ht.add_client_payload(&mut hc, 7, 4), "cc:413-414");

    // different payload -> emplace
    assert!(ht.add_client_payload(&mut hc, 8, 4), "cc:444");
    assert_eq!(hc.payloads.len(), 2, "cc:441");

    // cap: len 2 >= max 2 -> false
    assert!(!ht.add_client_payload(&mut hc, 9, 2), "cc:437-438");
    assert_eq!(hc.payloads.len(), 2);

    // unknown client -> false (cc:445)
    let mut ghost = HostClient::new(99, None, 98);
    assert!(!ht.add_client_payload(&mut ghost, 7, 4), "cc:445");

    // NO stats bumps from add_client_payload (cc:399-448 measured)
    let after = host_tracker_stats_snapshot();
    assert_eq!(after.service_adds, before.service_adds, "no cc: adds in cc:399-448");
    assert_eq!(after.service_finds, before.service_finds, "no cc: finds in cc:399-448");
}

/// add_payload (cc:531-548): find + add + the cc:542-543 copy-back
/// (including the redundant payloads re-copy). APP_ID_NONE service -> the
/// cc:524-525 face never satisfies -> cc:547 false.
#[test]
fn u3_add_payload_faces() {
    let ht = HostTracker::new();
    ht.add_service(80, 6, 42, false, None);

    let mut local = HostApplication::default();
    assert!(ht.add_payload(&mut local, 80, 6, 7, 42, 4), "cc:544");
    assert_eq!(local.port, 80, "cc:542 copy-back");
    assert_eq!(local.appid, 42);
    assert_eq!(local.payloads, vec![(7, true)]);
    assert_eq!(local.num_visible_payloads, 1);

    // already visible -> false, but the copy-back still runs (cc:542-543)
    assert!(!ht.add_payload(&mut local, 80, 6, 7, 42, 4), "cc:169-171");
    assert_eq!(local.payloads.len(), 1);

    // APP_ID_NONE service -> find_service_no_lock None -> cc:547
    let mut local2 = HostApplication::default();
    assert!(!ht.add_payload(&mut local2, 80, 6, 7, APP_ID_NONE, 4), "cc:547");
}

/// update_service (cc:625-639): copies hits+last_seen into the tracked row
/// (verified through add_service_seen's hits++ chain); no-row = no-op.
/// update_service_port/proto (cc:641-652) mutate the CALLER's row.
#[test]
fn u3_update_service_faces() {
    let ht = HostTracker::new();
    ht.add_service(80, 6, 42, false, None);

    let mut ha = HostApplication::new(80, 6, 42, false);
    ha.hits = 9;
    ha.last_seen = 777;
    ht.update_service(&ha); // cc:635-636

    // the tracked row now carries hits=9; the match path ++s to 10
    let mut n = false;
    let row = ht.add_service_seen(80, 6, 800, &mut n, 42);
    assert!(!n);
    assert_eq!(row.hits, 10, "cc:635 hits=9 then cc:580 ++");
    assert_eq!(row.last_seen, 800, "cc:636 then cc:582");

    // no-row face: no panic, no effect
    let ghost = HostApplication::new(999, 6, 42, false);
    ht.update_service(&ghost);
    let mut n2 = false;
    let row2 = ht.add_service_seen(999, 6, 100, &mut n2, 42);
    assert!(n2, "cc:590");
    assert_eq!(row2.hits, 1, "cc:611 — ghost never touched the row");

    // update_service_port/proto: the CALLER's row (cc:644 / cc:651)
    let mut app = HostApplication::new(80, 6, 42, false);
    ht.update_service_port(&mut app, 81);
    assert_eq!(app.port, 81, "cc:644");
    ht.update_service_proto(&mut app, 17);
    assert_eq!(app.proto, 17, "cc:651");
}

/// update_service_info (cc:674-734): no-row -> false (cc:733); both-null
/// -> true (cc:687-688); emplace + update_ha copy-back (cc:724-729);
/// matched-visible -> false (cc:702); cap -> false (cc:726-727).
#[test]
fn u3_update_service_info_faces() {
    let ht = HostTracker::new();
    let mut ha = HostApplication::new(80, 6, 42, false);

    // no service row -> false (cc:733)
    assert!(!ht.update_service_info(&mut ha, Some("ven"), Some("ver"), 4), "cc:733");

    ht.add_service(80, 6, 42, false, None);

    // both null -> true no-op (cc:687-688)
    assert!(ht.update_service_info(&mut ha, None, None, 4), "cc:688");
    assert!(ha.info.is_empty(), "no row added on the null face");

    // emplace face (cc:724-725) + update_ha_no_lock copy-back (cc:729)
    assert!(ht.update_service_info(&mut ha, Some("ven"), Some("ver"), 4), "cc:730");
    assert_eq!(ha.info.len(), 1, "cc:729 copy-back");
    assert_eq!(ha.info[0].visibility, true);

    // matched + visible -> false (cc:702)
    assert!(!ht.update_service_info(&mut ha, Some("ven"), Some("ver"), 4), "cc:702");

    // cap: info.len() 1 >= max_info 1 -> false (cc:726-727)
    assert!(!ht.update_service_info(&mut ha, Some("ven2"), Some("ver2"), 1), "cc:726-727");
    assert_eq!(ha.info.len(), 1);
}

/// get_appid (cc:490-505): the cc:500 allow_port_wildcard quirk — with
/// wildcard on, ANY inferred row returns its appid REGARDLESS of
/// port/proto; the cc:497-498 inferred_only face.
#[test]
fn u3_get_appid_wildcard_quirk() {
    let ht = HostTracker::new();
    ht.add_service(80, 6, 42, true, None); // inferred row

    assert_eq!(ht.get_appid(80, 6, false, false), 42, "cc:501 direct match");
    assert_eq!(ht.get_appid(80, 6, true, false), 42, "cc:497-498 inferred_only match");

    // THE QUIRK (cc:500): wildcard ignores port/proto entirely
    assert_eq!(ht.get_appid(999, 17, false, true), 42, "cc:500 wildcard");
    assert_eq!(ht.get_appid(999, 17, false, false), APP_ID_NONE, "cc:504 no wildcard");
}
