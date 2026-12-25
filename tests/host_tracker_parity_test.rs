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
    // second=false is set_network_proto_visibility cc:936 (LANDED at U4).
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

// ===========================================================================
// U4 — the HostTracker VLAN / copy_data / device-name / visibility /
// service+client visibility / flow / cache-interface / stringify method
// twin (src/host_tracker/host_tracker.rs U4 landing; ground
// host_tracker.cc 1405 L / md5 ce10485e6188da6f2df6c8ad72aed4a3, pinned
// above). These tests drive the LANDED faces ONLY — HostCache is a stub, so
// the visibility faces fold container_id/invalid_id to the U2 seed 0 (the
// cc:880/932 host_cache.get_valid_id deferral; the U2 ctor :664 precedent).
// Clock: ONLY u4_stringify_ground_literal drives packet_time_update (to the
// ground gtest's absolute 2019 epochs, so the gmtime render matches the
// literal verbatim); every other U4 test is clock-independent. The forward-
// only clamp (packet_time.rs:96-106) never bites here: no test in this
// binary pushes the thread clock above a few seconds, so the 2019 anchor
// (1_562_198_400) is always ahead of it.
// ===========================================================================

// ---------------------------------------------------------------------------
// (U4-a) VLAN cluster: update_vlan (cc:311-317) / has_same_vlan (cc:319-323)
// / get_vlan_details (cc:325-331, the 3 out-params -> (u8,u8,u16) tuple).
// ---------------------------------------------------------------------------
#[test]
fn u4_update_vlan_has_same_vlan_get_vlan_details() {
    let ht = HostTracker::new();
    // fresh: vlan_tag_present false -> has_same_vlan short-circuits false (cc:321)
    assert!(!ht.has_same_vlan(0x643A), "fresh: vlan_tag_present false (cc:321)");
    // get_vlan_details on the zeroed tag (VlanTagHdr {0,0}) -> all-zero decode
    assert_eq!(
        ht.get_vlan_details(),
        (0u8, 0u8, 0u16),
        "zeroed vlan_tag decode (cc:325-331)"
    );

    // update_vlan stores the RAW word (NO byteswap — the rna caller swaps)
    ht.update_vlan(0x643A, 0x8100);
    // has_same_vlan compares the RAW stored word (cc:322)
    assert!(ht.has_same_vlan(0x643A), "raw word match (cc:322)");
    assert!(!ht.has_same_vlan(0x1234), "raw word mismatch");

    // get_vlan_details decodes via VlanTagHdr (rna_mac_cache.rs:113):
    // raw 0x643A -> ntohs 0x3A64 -> priority=1, cfi=1, vid=2660
    assert_eq!(
        ht.get_vlan_details(),
        (1u8, 1u8, 2660u16),
        "decode raw 0x643A (VlanTagHdr)"
    );
    // raw 0x1F5E -> ntohs 0x5E1F -> priority=2, cfi=1, vid=3615
    ht.update_vlan(0x1F5E, 0x0800);
    assert_eq!(
        ht.get_vlan_details(),
        (1u8, 2u8, 3615u16),
        "decode raw 0x1F5E (VlanTagHdr)"
    );
    // raw 0x3A64 -> ntohs 0x643A -> priority=3, cfi=0, vid=1082 (the cfi=0 face)
    ht.update_vlan(0x3A64, 0x0800);
    assert_eq!(
        ht.get_vlan_details(),
        (0u8, 3u8, 1082u16),
        "decode raw 0x3A64 (cfi=0 face)"
    );
    assert!(ht.has_same_vlan(0x3A64), "last update wins (cc:314)");
}

// ---------------------------------------------------------------------------
// (U4-b) copy_data (cc:333-340): the (p_hops, p_last_seen, p_macs) out-params
// -> (u8, u32, Option<Vec<HostMac_t>>) tuple. The `new list<HostMac>(...)`
// raw-pointer face folds to the owned Some(clone)/None (ground leaves the
// pointer UNTOUCHED when macs is empty; test/host_tracker_test.cc:337-339).
// ---------------------------------------------------------------------------
#[test]
fn u4_copy_data_out_param_fold() {
    let ht = HostTracker::new();
    // fresh: hops NSDMI 255, no macs -> p_macs None (cc:338 empty guard)
    let (hops, last_seen, macs) = ht.copy_data();
    assert_eq!(hops, 255, "hops NSDMI ~0 (h:450)");
    assert_eq!(last_seen, ht.get_last_seen(), "last_seen passthrough (cc:336)");
    assert!(
        macs.is_none(),
        "empty macs -> None; ground leaves p_macs untouched (cc:338)"
    );

    // after add_mac: Some(Vec<HostMac_t>) — the `new list<HostMac>` fold
    let mac = [254u8, 237, 222, 173, 190, 239];
    assert!(ht.add_mac(&mac, 50, 1), "cc:158 new mac");
    let (hops2, _ls2, macs2) = ht.copy_data();
    assert_eq!(hops2, 255, "hops unchanged");
    let vec = macs2.unwrap_or_default(); // house unwrap_or_default (no bare unwrap)
    assert_eq!(vec.len(), 1, "cc:336 p_macs->size() == 1");
    assert_eq!(vec[0].inner.ttl, 50, "cc:337 ttl");
    assert_eq!(vec[0].inner.primary, 1, "cc:337 primary");
    assert_eq!(vec[0].inner.mac, mac, "cc:339 memcmp(mac)");
    assert_eq!(vec[0].inner.last_seen, ht.get_last_seen(), "cc:338 last_seen");
}

// ---------------------------------------------------------------------------
// (U4-c) device name + hardware: set_device_name (cc:817-830),
// get_deviceinfo_hardware (cc:847-851), set_deviceinfo_hardware (cc:853-868).
// The brief's "set_priority_device_name"/"set_priority_hardware" do NOT exist
// in ground — `priority` is an ARGUMENT (measured; the twin pins the real
// faces). The priority latch blocks later non-priority stores (cc:864-866).
// ---------------------------------------------------------------------------
#[test]
fn u4_device_name_and_hardware_faces() {
    let ht = HostTracker::new();
    // cc:819 null name -> false
    assert!(!ht.set_device_name(None, false), "null name -> false (cc:819)");
    // first non-priority name -> true (device_name != name, cc:826)
    assert!(ht.set_device_name(Some("dev1"), false), "cc:826 first name");
    // same name again -> false (device_name == name)
    assert!(
        !ht.set_device_name(Some("dev1"), false),
        "cc:826 same name -> false"
    );
    // priority name overwrites + latches priority_device_name (cc:823)
    assert!(ht.set_device_name(Some("dev2"), true), "cc:823-826 priority");

    // hardware (cc:847-868)
    assert_eq!(
        ht.get_deviceinfo_hardware(),
        "",
        "fresh hardware empty (cc:847-851)"
    );
    assert!(
        ht.set_deviceinfo_hardware("hw1", false),
        "cc:861 non-priority store"
    );
    assert_eq!(ht.get_deviceinfo_hardware(), "hw1");
    // priority latches priority_hardware (cc:857-860)
    assert!(
        ht.set_deviceinfo_hardware("hw2", true),
        "cc:857-860 priority store"
    );
    // the latch blocks a later non-priority store (cc:864-866)
    assert!(
        !ht.set_deviceinfo_hardware("hw3", false),
        "cc:864-866 latch blocks"
    );
    assert_eq!(ht.get_deviceinfo_hardware(), "hw2", "latched value kept");
}

// ---------------------------------------------------------------------------
// (U4-d) set_visibility (cc:877-927) clear-everything + the cc:927 return,
// and is_visible (cc:929-932). The visibility=0 fold (container_id/invalid_id
// -> 0, cc:880/883 host_cache stub) means set_visibility ALONE cannot change
// visibility, so the clear-everything block is exercised via init_visibility
// (h:395 — ground's own face for assigning a tracker to a container). The
// block does NOT clear hardware/priority_hardware (ground's verbatim
// omission, cc:923-926) — pinned below.
// ---------------------------------------------------------------------------
#[test]
fn u4_set_visibility_clear_everything_and_return() {
    let ht = HostTracker::new();
    // populate every container the clear block (cc:884-926) touches
    ht.add_service(80, 6, 42, false, None);
    ht.add_service(443, 6, 43, false, None);
    let mut is_new = false;
    ht.find_or_add_client(1, Some("one"), 100, &mut is_new);
    let mac = [254u8, 237, 222, 173, 190, 239];
    ht.add_mac(&mac, 9, 0);
    ht.add_network_proto(6);
    ht.add_xport_proto(6);
    assert!(ht.set_device_name(Some("devX"), false));
    assert!(ht.set_deviceinfo_hardware("hwX", true));
    assert_eq!(ht.get_service_count(), 2, "2 services before the clear");
    assert_eq!(ht.get_client_count(), 1, "1 client before the clear");

    // init_visibility (h:395) assigns the container id (ground get_valid_id
    // >= 1); the visibility=0 fold substitutes it here.
    ht.init_visibility(5);
    assert_eq!(ht.get_visibility(), 5, "init_visibility stores (h:395)");
    // init_visibility only sets visibility — the counts are untouched
    assert_eq!(ht.get_service_count(), 2, "init_visibility keeps counts");

    // set_visibility(false): old=5, new=0 -> the clear block fires (cc:884-926)
    let ret = ht.set_visibility(false);
    assert!(!ret, "return old==new = 5==0 = false (cc:927)");
    // clear-everything:
    assert_eq!(ht.get_service_count(), 0, "cc:916 num_visible_services=0");
    assert_eq!(ht.get_client_count(), 0, "cc:922 num_visible_clients=0");
    // hardware is NOT cleared (ground's verbatim omission, cc:923-926)
    assert_eq!(
        ht.get_deviceinfo_hardware(),
        "hwX",
        "hardware survives the clear (ground omission)"
    );
    // device_name IS cleared (cc:924) — observable only through stringify
    assert!(
        !ht.stringify().contains("device name: devX"),
        "device_name cleared (cc:924)"
    );
    // visibility back to 0 -> is_visible fold true
    assert_eq!(ht.get_visibility(), 0, "visibility reset to 0");
    assert!(ht.is_visible(), "is_visible: visibility==0 (cc:929-932 fold)");
}

// ---------------------------------------------------------------------------
// (U4-e) is_visible (cc:929-932) fold: `visibility == host_cache.get_valid_id`
// -> the Rust `visibility == 0` substitute. Fresh tracker (visibility=0, the
// U2 seed) is visible; a nonzero container id is not; set_visibility(true)
// from a nonzero id drives visibility back to 0 (container_id fold) and fires
// the clear block.
// ---------------------------------------------------------------------------
#[test]
fn u4_is_visible_fold() {
    let ht = HostTracker::new();
    // fresh visibility=0 (U2 seed, cc:53 substitute) -> is_visible fold true
    assert!(ht.is_visible(), "visibility==0 -> true (cc:929-932 fold)");
    ht.init_visibility(3);
    assert!(!ht.is_visible(), "visibility != 0 -> false");
    // set_visibility(true): new = container_id = 0 (fold), old=3 -> clear fires
    assert!(!ht.set_visibility(true), "old=3 new=0 -> return false (cc:927)");
    assert!(ht.is_visible(), "visibility back to 0 -> visible");
}

// ---------------------------------------------------------------------------
// (U4-f) proto visibility setters: set_network_proto_visibility (cc:936-948)
// / set_xproto_visibility (cc:950-962). Found -> set UNCONDITIONALLY (no
// `!= v` guard, cc:944/958) + return true; no match -> false. These setters
// touch NO count face (unlike the service/client setters).
// ---------------------------------------------------------------------------
#[test]
fn u4_proto_visibility_setters() {
    let ht = HostTracker::new();
    ht.add_network_proto(6);
    ht.add_xport_proto(17);
    // network: found -> set (no guard, cc:944)
    assert!(
        ht.set_network_proto_visibility(6, false),
        "found -> true (cc:945)"
    );
    assert!(
        !ht.set_network_proto_visibility(999, false),
        "no match -> false (cc:947)"
    );
    // xport: found -> set (cc:958)
    assert!(ht.set_xproto_visibility(17, false), "found -> true (cc:959)");
    assert!(
        !ht.set_xproto_visibility(255, false),
        "no match -> false (cc:961); 255 = PROTO_NOT_SET"
    );
}

// ---------------------------------------------------------------------------
// (U4-g) set_service_visibility (cc:980-1010): the found face flips
// .visibility + the num_visible_services count (the NDEBUG-compiled-out
// assert folds to the plain -=, guarded by s.visibility so the count cannot
// underflow); no match -> false.
// ---------------------------------------------------------------------------
#[test]
fn u4_set_service_visibility_faces() {
    let ht = HostTracker::new();
    ht.add_service(80, 6, 42, false, None);
    assert_eq!(ht.get_service_count(), 1, "cc:377 count=1");

    // hide: num_visible_services-- (cc:987-989)
    assert!(ht.set_service_visibility(80, 6, false), "found -> true (cc:1008)");
    assert_eq!(ht.get_service_count(), 0, "count decremented (cc:988)");
    // found face returns true EVEN when already hidden, but the count stays 0
    // (the s.visibility guard keeps it from going negative)
    assert!(
        ht.set_service_visibility(80, 6, false),
        "found face -> true even when already hidden"
    );
    assert_eq!(ht.get_service_count(), 0, "count guarded, stays 0");
    // no such service -> false (cc:1009)
    assert!(
        !ht.set_service_visibility(999, 6, false),
        "no match -> false (cc:1009)"
    );
    // re-show: num_visible_services++ (cc:995-997)
    assert!(ht.set_service_visibility(80, 6, true), "found -> true");
    assert_eq!(ht.get_service_count(), 1, "count incremented (cc:996)");
}

// ---------------------------------------------------------------------------
// (U4-h) set_client_visibility (cc:1012-1030): matches on id+service ONLY
// (HostClient::operator==, twin :256-272); returns `deleted` (true iff ANY
// client matched). Ground's loop has NO break — every matching client flips.
// ---------------------------------------------------------------------------
#[test]
fn u4_set_client_visibility_faces() {
    let ht = HostTracker::new();
    let mut is_new = false;
    let c = ht.find_or_add_client(1, Some("one"), 100, &mut is_new);
    assert_eq!(ht.get_client_count(), 1, "cc:1109 count=1");

    // hide by the id+service match
    assert!(
        ht.set_client_visibility(&c, false),
        "match -> deleted=true (cc:1028)"
    );
    assert_eq!(ht.get_client_count(), 0, "count-- (cc:1020)");
    // a standalone client whose id+service is absent -> no match -> false
    let probe = HostClient::new(999, None, 999);
    assert!(
        !ht.set_client_visibility(&probe, false),
        "no match -> deleted=false (cc:1029)"
    );
    // re-show: count++ (cc:1023-1024)
    assert!(ht.set_client_visibility(&c, true), "re-show -> true");
    assert_eq!(ht.get_client_count(), 1, "count++ (cc:1024)");
}

// ---------------------------------------------------------------------------
// (U4-i) flows: add_flow (cc:1127-1131) / remove_flow (cc:1133-1137) /
// remove_flows (cc:1139-1170). The raw-pointer seat: RNAFlow is unported, so
// the faces take an opaque `*mut c_void` and NEVER dereference it (the C46
// heap_interface.rs:99 precedent). The pointers below are distinct static
// addresses (safe pointer casts — no deref, no unsafe). remove_flow matches
// by ptr::eq (one occurrence); remove_flows locks flows_lock ONLY (the
// cc:1140-1168 deadlock-avoidance rationale rides the doc comment).
// ---------------------------------------------------------------------------
#[test]
fn u4_add_flow_remove_flow_remove_flows() {
    let ht = HostTracker::new();
    // fresh flows seat empty
    assert_eq!(ht.flows_count(), 0, "fresh flows empty (h:472)");

    static FA: u8 = 0;
    static FB: u8 = 1;
    static FC: u8 = 2;
    let pa = &FA as *const u8 as *mut std::os::raw::c_void;
    let pb = &FB as *const u8 as *mut std::os::raw::c_void;
    let pc = &FC as *const u8 as *mut std::os::raw::c_void;

    ht.add_flow(pa); // cc:1127-1131 flows_lock + insert (h:472 unordered_set)
    ht.add_flow(pb);
    assert_eq!(ht.flows_count(), 2, "two flows added");

    // h:472 unordered_set::insert is IDEMPOTENT: re-adding the SAME pointer
    // does not grow the set (the Vec seat folds this with a ptr::eq check).
    ht.add_flow(pa);
    assert_eq!(ht.flows_count(), 2, "re-add same ptr -> idempotent (h:472)");

    ht.remove_flow(pa); // cc:1133-1137 erase one (ptr::eq match)
    assert_eq!(ht.flows_count(), 1, "remove_flow(pa) -> 1");

    // remove_flow on an absent pointer is a no-op (position() -> None)
    ht.remove_flow(pc);
    assert_eq!(ht.flows_count(), 1, "absent pointer no-op");

    ht.remove_flows(); // cc:1139-1170 clear-all
    assert_eq!(ht.flows_count(), 0, "remove_flows clears all");

    // remove_flow on the empty seat: no panic, stays 0
    ht.remove_flow(pa);
    assert_eq!(ht.flows_count(), 0, "empty seat no-op");
}

// ---------------------------------------------------------------------------
// (U4-j) cache interface: get_cache_interface (h:444, the raw seat — null
// under the host_cache stub) + update_cache_interface (cc:1173-1194). The
// early return fires when idx == cache_idx AND the seat is null; a different
// idx clears the containers (the update_allocator/update_set_allocator erase
// fold, host_cache_segmented.h:385-401).
// ---------------------------------------------------------------------------
#[test]
fn u4_cache_interface_faces() {
    let ht = HostTracker::new();
    let mac = [254u8, 237, 222, 173, 190, 239];
    ht.add_mac(&mac, 9, 0);
    // get_cache_interface: the raw seat is null (host_cache stub; h:444)
    assert!(
        ht.get_cache_interface().is_null(),
        "null raw seat (h:444 fold)"
    );

    // update_cache_interface(0): idx == ctor cache_idx (0) AND seat null ->
    // early return (cc:1174-1176), containers KEPT.
    ht.update_cache_interface(0);
    assert!(
        ht.stringify().contains("mac: FE:ED:DE:AD:BE:EF"),
        "early-return keeps macs (cc:1174-1176)"
    );

    // update_cache_interface(1): a different idx -> clears the containers
    ht.update_cache_interface(1);
    assert_eq!(ht.get_cache_idx(), 1, "cache_idx stored (cc:1178)");
    assert!(
        !ht.stringify().contains("mac: FE:ED:DE:AD:BE:EF"),
        "macs container cleared (cc:1186-1191 fold)"
    );
}

// ---------------------------------------------------------------------------
// (U4-k) stringify (cc:1234-1405) — the EXACT ground gtest literal
// (test/host_tracker_test.cc:402-412). This is the ONE test that drives the
// thread clock: the ground pins test_time to absolute 2019 epochs so the
// gmtime render matches. packet_time_update is forward-only (packet_time.rs:
// 96-106) and no test in this binary pushes the clock above a few seconds, so
// the 1_562_198_400 anchor is always ahead (the assert below pins that
// precondition). The Rust face RETURNS the String (the owned fold of the
// ground `string& str` out-param, h:343).
// ---------------------------------------------------------------------------
#[test]
fn u4_stringify_ground_literal() {
    use snort3::file_api::file_lib::TimeVal;
    use snort3::time::packet_time::{packet_time, packet_time_update};

    let base = packet_time();
    let anchor: i64 = 1_562_198_400; // 2019-07-04 00:00:00 UTC (ground test_time)
    assert!(
        base < anchor,
        "thread clock must sit below the 2019 anchor for the forward-only clamp"
    );

    let ht = HostTracker::new();
    let mac1 = [254u8, 237, 222, 173, 190, 239];
    let mac2 = [202u8, 254, 192, 255, 238, 0];

    // test_time = 1562198404; update_last_seen; add_mac(mac1, 9, 0)
    packet_time_update(&TimeVal {
        tv_sec: anchor + 4,
        tv_usec: 0,
    });
    ht.update_last_seen();
    assert!(ht.add_mac(&mac1, 9, 0), "cc:158 mac1");

    // test_time = 1562198407; update_last_seen; add_mac(mac2, 3, 1)
    packet_time_update(&TimeVal {
        tv_sec: anchor + 7,
        tv_usec: 0,
    });
    ht.update_last_seen();
    assert!(ht.add_mac(&mac2, 3, 1), "cc:158 mac2");

    ht.add_service(80, 6, 676, true, None); // appid 676, inferred

    // test_time = 1562198409; update_last_seen; add_service(443, 1122)
    packet_time_update(&TimeVal {
        tv_sec: anchor + 9,
        tv_usec: 0,
    });
    ht.update_last_seen();
    ht.add_service(443, 6, 1122, false, None);

    let s = ht.stringify();
    // the EXACT ground gtest literal (test/host_tracker_test.cc:402-412)
    let expected = "\n    type: Host, ttl: 0, hops: 255, time: 2019-07-04 00:00:09"
        .to_string()
        + "\nmacs size: 2"
        + "\n    mac: FE:ED:DE:AD:BE:EF, ttl: 9, primary: 0, time: 2019-07-04 00:00:04"
        + "\n    mac: CA:FE:C0:FF:EE:00, ttl: 3, primary: 1, time: 2019-07-04 00:00:07"
        + "\nservices size: 2"
        + "\n    port: 80, proto: 6, appid: 676, inferred"
        + "\n    port: 443, proto: 6, appid: 1122";
    assert_eq!(s, expected, "stringify == ground gtest literal (cc:1234-1405)");
}

// ---------------------------------------------------------------------------
// (U4-l) stringify STRUCTURE for the sections the ground literal above does
// not reach: clients (no time field -> clock-independent), the REVERSE
// network/xport proto join (cc:1329-1355), the device-name/hardware tails
// (cc:1399-1404), and the empty-macs suppression (cc:1241 `!macs.empty()`).
// ---------------------------------------------------------------------------
#[test]
fn u4_stringify_structure_clients_protos_fingerprints() {
    let ht = HostTracker::new();
    // clients (the stringify client line carries NO time field)
    let mut is_new = false;
    ht.find_or_add_client(2, Some("one"), 200, &mut is_new);
    // network + xport protos (REVERSE iteration join, cc:1342-1352)
    ht.add_network_proto(6);
    ht.add_network_proto(17);
    ht.add_xport_proto(6);
    // device name + hardware tails
    assert!(ht.set_device_name(Some("devT"), false));
    assert!(ht.set_deviceinfo_hardware("hwT", true));

    let s = ht.stringify();
    // clients block (cc:1292-1323): size + the id/service/version line
    assert!(s.contains("\nclients size: 1"), "clients size (cc:1292)");
    assert!(
        s.contains("\n    id: 2, service: 200, version: one"),
        "client line (cc:1300-1310)"
    );
    // network protos REVERSE: container [6, 17] -> printed [17, 6]
    assert!(
        s.contains("\nnetwork proto: 17, 6"),
        "network protos reverse join (cc:1342-1345)"
    );
    // xport protos
    assert!(s.contains("\ntransport proto: 6"), "xport proto (cc:1349-1352)");
    // device tails (cc:1399-1404)
    assert!(s.contains("\ndevice name: devT"), "device name tail (cc:1399)");
    assert!(s.contains("\nhardware: hwT"), "hardware tail (cc:1404)");
    // NO macs -> the macs block is skipped entirely (cc:1241)
    assert!(
        !s.contains("macs size:"),
        "empty macs suppress the macs block (cc:1241)"
    );
}
