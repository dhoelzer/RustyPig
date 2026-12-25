// rna_mac_cache_parity_test.rs — rna_mac_cache twin (C47).
// Ground: network_inspectors/rna/rna_mac_cache.h 153 L /
//         md5 c54f3bce366f58e4c3947b0fd60ed326
//         network_inspectors/rna/rna_mac_cache.cc 174 L /
//         md5 1144d05868d876e0922470ea15ae2fc7
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in
// this file — assertions ride assert_eq!/assert!/matches! and the ground
// reads ride unwrap_or_default.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/rna_config_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_mac_cache.h",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_mac_cache.cc",
            ground_base()
        )
    })
    .as_str()
}

fn read(p: &Path) -> Vec<u8> {
    // Read the ground file; an unreadable ground yields empty bytes and
    // the identity test then fails loudly on the md5/line asserts.
    fs::read(p).unwrap_or_default()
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
// Ground identity pins (house twin style)
// ---------------------------------------------------------------------------
#[test]
fn rna_mac_cache_ground_identity() {
    let h_bytes = read(Path::new(ground_lit_1()));
    assert_eq!(
        md5_hex(&h_bytes),
        "c54f3bce366f58e4c3947b0fd60ed326",
        "rna_mac_cache.h md5"
    );
    assert_eq!(
        h_bytes.iter().filter(|&&b| b == b'\n').count(),
        153,
        "rna_mac_cache.h line count"
    );

    let cc_bytes = read(Path::new(ground_lit_2()));
    assert_eq!(
        md5_hex(&cc_bytes),
        "1144d05868d876e0922470ea15ae2fc7",
        "rna_mac_cache.cc md5"
    );
    assert_eq!(
        cc_bytes.iter().filter(|&&b| b == b'\n').count(),
        174,
        "rna_mac_cache.cc line count"
    );
}

// ---------------------------------------------------------------------------
// MAC_SIZE + MAC_CACHE_INITIAL_SIZE + HostType value pins
// ---------------------------------------------------------------------------
#[test]
fn consts_and_host_type_pins() {
    use snort3::network_inspectors::rna::rna_mac_cache::*;

    // host_tracker.h :50 `#define MAC_SIZE 6`
    assert_eq!(MAC_SIZE, 6, "MAC_SIZE == 6 (host_tracker.h:50)");
    // h :29 `#define MAC_CACHE_INITIAL_SIZE 1024 * 1024`
    assert_eq!(
        MAC_CACHE_INITIAL_SIZE,
        1024 * 1024,
        "MAC_CACHE_INITIAL_SIZE (h:29)"
    );
    // host_tracker.h :167-:174 enum values VERBATIM
    assert_eq!(HostType::Host as u32, 0, "HOST_TYPE_HOST = 0 (ht.h:169)");
    assert_eq!(HostType::Router as u32, 1, "HOST_TYPE_ROUTER = 1 (ht.h:170)");
    assert_eq!(HostType::Bridge as u32, 2, "HOST_TYPE_BRIDGE = 2 (ht.h:171)");
    assert_eq!(HostType::Nat as u32, 3, "HOST_TYPE_NAT = 3 (ht.h:172)");
    assert_eq!(HostType::Lb as u32, 4, "HOST_TYPE_LB = 4 (ht.h:173)");
}

// ---------------------------------------------------------------------------
// HostTrackerMac ctor + last_seen family (h :49-:53, h :70-:80, h :98-:108)
// ---------------------------------------------------------------------------
#[test]
fn host_tracker_ctor_and_last_seen() {
    use snort3::file_api::file_lib::TimeVal;
    use snort3::network_inspectors::rna::rna_mac_cache::HostTrackerMac;
    use snort3::time::packet_time::packet_time_update;

    // Fresh test thread: the packet clock starts at {0,0}
    // (tests/packet_time_parity_test.rs :184-:187 precedent).
    let ht = HostTrackerMac::new();

    // h :113 default host_type = HOST_TYPE_HOST
    assert_eq!(
        ht.host_type,
        snort3::network_inspectors::rna::rna_mac_cache::HostType::Host,
        "host_type default HOST (h:113)"
    );

    // h :49-:53 ctor: last_seen = (uint32_t) packet_time() == 0 fresh.
    assert_eq!(ht.get_last_seen(), 0, "ctor last_seen = packet_time() (h:52)");
    // h :118 last_event NSDMI 0
    assert_eq!(ht.get_last_event(), 0, "last_event default 0 (h:118)");

    // cc :45-:49 update_last_seen(p)
    ht.update_last_seen(12345);
    assert_eq!(ht.get_last_seen(), 12345, "update_last_seen(p) (cc:45-49)");

    // h :98-:102 update_last_seen() — packet-time overload face
    packet_time_update(&TimeVal {
        tv_sec: 1700000000,
        tv_usec: 0,
    });
    ht.update_last_seen_packet_time();
    assert_eq!(
        ht.get_last_seen(),
        1700000000,
        "update_last_seen() = packet_time (h:98-102)"
    );

    // h :104-:108 update_last_event: zero falls back to last_seen
    ht.update_last_event(0);
    assert_eq!(
        ht.get_last_event(),
        1700000000,
        "update_last_event(0) -> last_seen (h:107)"
    );
    ht.update_last_event(555);
    assert_eq!(ht.get_last_event(), 555, "update_last_event(555) (h:107)");
}

// ---------------------------------------------------------------------------
// network_protos face: add/delete/get (cc :33-:43, h :62-:66, h :82-:96)
// ---------------------------------------------------------------------------
#[test]
fn network_protos_dedup_and_delete() {
    use snort3::network_inspectors::rna::rna_mac_cache::HostTrackerMac;

    let ht = HostTrackerMac::new();

    // cc :33-:43: first add true, duplicate false
    assert!(ht.add_network_proto(80), "add 80 -> true (cc:41-42)");
    assert!(!ht.add_network_proto(80), "dup 80 -> false (cc:37-39)");
    assert!(ht.add_network_proto(443), "add 443 -> true");
    assert!(ht.add_network_proto(123), "add 123 -> true");
    assert!(!ht.add_network_proto(123), "dup 123 -> false");

    // h :62-:66 get_network_protos — insertion order copy
    assert_eq!(
        ht.get_network_protos(),
        vec![80u16, 443, 123],
        "protos in insertion order (h:65)"
    );

    // h :82-:96 delete_proto: first-match erase, true; miss -> false
    assert!(ht.delete_proto(80), "delete 80 -> true (h:91)");
    assert_eq!(ht.get_network_protos(), vec![443u16, 123]);
    assert!(!ht.delete_proto(999), "delete miss -> false (h:95)");
    assert!(ht.delete_proto(123), "delete 123 -> true");
    assert!(ht.delete_proto(443), "delete 443 -> true");
    assert!(ht.get_network_protos().is_empty(), "all deleted");

    // re-add after delete works (the ground list is empty again)
    assert!(ht.add_network_proto(80), "re-add after delete");
}

#[test]
fn network_protos_dedup_is_linear_not_set() {
    use snort3::network_inspectors::rna::rna_mac_cache::HostTrackerMac;

    let ht = HostTrackerMac::new();
    // Duplicates are REJECTED (any_of, cc :37-:39) — the list never holds
    // two of the same proto, and order is FIRST-insertion order.
    let mut seen: Vec<u16> = Vec::new();
    for p in [1u16, 2, 3, 2, 1, 4, 3] {
        let added = ht.add_network_proto(p);
        if seen.contains(&p) {
            assert!(!added, "dup {p} rejected");
        } else {
            assert!(added, "first {p} added");
            seen.push(p);
        }
    }
    assert_eq!(ht.get_network_protos(), vec![1u16, 2, 3, 4]);
}

// ---------------------------------------------------------------------------
// VLAN face: update_vlan/has_vlan/has_same_vlan/get_vlan/get_vlan_details
// (cc :51-:85) with the ground cc :159-:169 bit math pins.
// ---------------------------------------------------------------------------
#[test]
fn vlan_face_and_bit_math() {
    use snort3::network_inspectors::rna::rna_mac_cache::HostTrackerMac;

    let ht = HostTrackerMac::new();

    // cc :60-:64: no vlan yet
    assert!(!ht.has_vlan(), "has_vlan false before update (cc:63)");
    // cc :66-:70: has_same_vlan false when no tag (even matching the zero word)
    assert!(!ht.has_same_vlan(0), "has_same_vlan false, no tag (cc:69)");
    // cc :72-:76: raw zero word before any update
    assert_eq!(ht.get_vlan(), 0, "get_vlan zero before update (cc:75)");

    // Ground cc :159-:169 pins: update_vlan(12345, 54321), then
    //   cfi == (ntohs(v) & 0x1000) >> 12
    //   priority == ntohs(v) >> 13
    //   vid == ntohs(v) & 0x0FFF
    // v = 12345 (0x3039 stored LE); ntohs(12345) = 0x3930 = 14640:
    //   cfi = (0x3930 & 0x1000) >> 12 = 1
    //   priority = 0x3930 >> 13 = 1
    //   vid = 0x3930 & 0x0FFF = 0x930 = 2352
    ht.update_vlan(12345, 54321);

    assert!(ht.has_vlan(), "has_vlan true after update (cc:55)");
    assert!(ht.has_same_vlan(12345), "has_same_vlan(12345) (cc:69)");
    assert!(!ht.has_same_vlan(54321), "has_same_vlan(54321) false");
    // cc :75 — get_vlan returns the RAW stored word, NOT the ntohs'd value
    assert_eq!(ht.get_vlan(), 12345, "get_vlan raw stored word (cc:75)");

    let (cfi, priority, vid) = ht.get_vlan_details();
    assert_eq!(cfi, 1, "cfi bit math (cc:167)");
    assert_eq!(priority, 1, "priority bit math (cc:168)");
    assert_eq!(vid, 2352, "vid bit math (cc:169)");

    // Second bit-math spot check: v = 0x1234 stored -> ntohs = 0x3412:
    //   cfi = (0x3412 & 0x1000) >> 12 = 1; priority = 0x3412 >> 13 = 1;
    //   vid = 0x3412 & 0x0FFF = 0x412 = 1042
    let ht2 = HostTrackerMac::new();
    ht2.update_vlan(0x1234, 0x5678);
    let (cfi2, prio2, vid2) = ht2.get_vlan_details();
    assert_eq!((cfi2, prio2, vid2), (1, 1, 1042), "second bit-math spot");

    // A word with the CFI bit clear in the ntohs'd word: stored 0x1220 ->
    // ntohs = 0x2012: cfi = (0x2012 & 0x1000) >> 12 = 0; priority =
    // 0x2012 >> 13 = 1; vid = 0x2012 & 0x0FFF = 0x012 = 18
    let ht3 = HostTrackerMac::new();
    ht3.update_vlan(0x1220, 0);
    let (cfi3, prio3, vid3) = ht3.get_vlan_details();
    assert_eq!((cfi3, prio3, vid3), (0, 1, 18), "cfi-clear spot");

    // update_vlan overwrites (cc :55-:57 assign, not merge)
    ht.update_vlan(999, 888);
    assert_eq!(ht.get_vlan(), 999, "update_vlan overwrites");
    assert!(ht.has_same_vlan(999), "same vlan after overwrite");
}

// ---------------------------------------------------------------------------
// VlanTagHdr accessors standalone (protocols/vlan.h :34-:44)
// ---------------------------------------------------------------------------
#[test]
fn vlan_tag_hdr_accessors() {
    use snort3::network_inspectors::rna::rna_mac_cache::VlanTagHdr;

    let vt = VlanTagHdr::default();
    assert_eq!(
        (vt.vth_pri_cfi_vlan, vt.vth_proto),
        (0, 0),
        "zero-init (h:120 `= {{ }}`)"
    );
    assert_eq!(vt.priority(), 0);
    assert_eq!(vt.cfi(), 0);
    assert_eq!(vt.vid(), 0);
    assert_eq!(vt.proto(), 0);

    // vlan.h :43-:44 proto() = ntohs(vth_proto)
    let vt2 = VlanTagHdr {
        vth_pri_cfi_vlan: 0x0000,
        vth_proto: 0x0008, // stored LE; ntohs -> 0x0800 = 2048
    };
    assert_eq!(vt2.proto(), 2048, "proto() = ntohs (vlan.h:43-44)");
}

// ---------------------------------------------------------------------------
// stringify (cc :87-:98): empty -> untouched; reverse order; ", " between,
// nothing trailing.
// ---------------------------------------------------------------------------
#[test]
fn stringify_format() {
    use snort3::network_inspectors::rna::rna_mac_cache::HostTrackerMac;

    // cc :91-:92: empty list -> NOTHING appended
    let ht = HostTrackerMac::new();
    let mut s = String::new();
    ht.stringify(&mut s);
    assert_eq!(s, "", "empty protos -> no output (cc:92)");

    // Single proto: "\n Network proto: 80" (no separator)
    ht.add_network_proto(80);
    ht.stringify(&mut s);
    assert_eq!(s, "\n Network proto: 80", "single proto (cc:94-96)");

    // Three protos [80, 443, 123] -> REVERSE with ", " between, none after:
    // "\n Network proto: 123, 443, 80"
    let ht2 = HostTrackerMac::new();
    ht2.add_network_proto(80);
    ht2.add_network_proto(443);
    ht2.add_network_proto(123);
    let mut s2 = String::new();
    ht2.stringify(&mut s2);
    assert_eq!(s2, "\n Network proto: 123, 443, 80", "reverse + separators");

    // Append-into-caller shape: a second call APPENDS (ground str += face,
    // host_cache_module.cc :452 accumulates across elements)
    ht2.stringify(&mut s2);
    assert_eq!(
        s2,
        "\n Network proto: 123, 443, 80\n Network proto: 123, 443, 80",
        "append semantics (cc:94 str +=)"
    );

    // After deleting all protos, stringify appends nothing more
    let ht3 = HostTrackerMac::new();
    ht3.add_network_proto(1);
    ht3.delete_proto(1);
    let mut s3 = String::new();
    ht3.stringify(&mut s3);
    assert_eq!(s3, "", "empty again after delete");
}

// ---------------------------------------------------------------------------
// MacKey: ctor memcpy face, memcmp equality, HashMac functor, std Hash fold
// (h :124-:142; ground hash pin cc :150-:151)
// ---------------------------------------------------------------------------
#[test]
fn mac_key_equality_and_hash() {
    use snort3::network_inspectors::rna::rna_mac_cache::{HashMac, MacKey, MAC_SIZE};

    // Ground cc :103 test mac
    let a_mac = [0xA1u8, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
    let b_mac = [0xB1u8, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6];
    let a2_mac = [0xA1u8, 0xA2, 0xA3, 0xA4, 0xA5, 0xA7]; // last byte differs

    assert_eq!(MAC_SIZE, 6, "key width (h:135)");

    // h :127-:128 ctor: memcpy from the 6-byte source
    let a = MacKey::new(&a_mac);
    let a2 = MacKey::new(&a2_mac);
    let b = MacKey::new(&b_mac);
    assert_eq!(a.mac_addr, a_mac, "ctor copies all MAC_SIZE bytes (h:128)");

    // h :130-:133 operator== : memcmp semantics
    assert_eq!(a, MacKey::new(&a_mac), "equal macs == (h:132)");
    assert_ne!(a, b, "different macs != ");
    assert_ne!(a, a2, "one-byte-different macs != (memcmp face)");

    // h :138-:142 + ground pin cc :150-:151:
    //   hash_mac({A1..A6}) == 0xA1A2A3A4A5A6
    let hm = HashMac;
    assert_eq!(
        hm.hash(&a),
        0xA1A2A3A4A5A6,
        "HashMac == ground pin (cc:150-151)"
    );

    // The std Hash fold streams the SAME u64 (DedupKey / MpseBatchKey
    // precedent) — verified via HashMap bucket placement consistency:
    use std::collections::HashMap;
    let mut map: HashMap<MacKey, u32> = HashMap::new();
    map.insert(MacKey::new(&a_mac), 1);
    map.insert(MacKey::new(&b_mac), 2);
    map.insert(MacKey::new(&a2_mac), 3);
    assert_eq!(map.len(), 3, "3 distinct keys");
    assert_eq!(map.get(&MacKey::new(&a_mac)), Some(&1), "lookup a");
    assert_eq!(map.get(&MacKey::new(&b_mac)), Some(&2), "lookup b");
    assert_eq!(map.get(&MacKey::new(&a2_mac)), Some(&3), "lookup a2");
    // Re-inserting the equal key overwrites (Eq+Hash consistency)
    map.insert(MacKey::new(&a_mac), 11);
    assert_eq!(map.len(), 3, "equal key overwrites, no growth");
    assert_eq!(map.get(&MacKey::new(&a_mac)), Some(&11));
}

// ---------------------------------------------------------------------------
// HostCacheMac alias over the real LruCacheShared substrate (h :144) +
// get/set_host_cache_mac seats (h :146, rna_pnd.cc :62-:73).
// ---------------------------------------------------------------------------
#[test]
fn host_cache_mac_alias_and_seats() {
    use snort3::network_inspectors::rna::rna_mac_cache::{
        get_host_cache_mac, set_host_cache_mac, HostCacheMac, HostTrackerMac, MAC_CACHE_INITIAL_SIZE,
        MacKey,
    };

    // h :146 seat defaults to nullptr (rna_pnd.cc :62)
    assert!(
        get_host_cache_mac().is_null(),
        "cache seat default null (rna_pnd.cc:62)"
    );

    // set/get round-trip (rna_pnd.cc :70-:73)
    let cache: &mut HostCacheMac =
        Box::leak(Box::new(HostCacheMac::new(MAC_CACHE_INITIAL_SIZE)));
    set_host_cache_mac(cache);
    assert!(
        !get_host_cache_mac().is_null(),
        "seat set (rna_pnd.cc:72)"
    );
    assert!(
        std::ptr::eq(get_host_cache_mac(), cache),
        "seat returns the set pointer"
    );
    set_host_cache_mac(std::ptr::null_mut());
    assert!(get_host_cache_mac().is_null(), "seat cleared");

    // The alias works over the real substrate — ground cc :104-:145 face:
    // find_else_create new -> true; existing -> false; MRU-first order.
    let a_mac = [0xA1u8, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
    let b_mac = [0xB1u8, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6];
    let c_mac = [0xC1u8, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6];
    let mut new_host = false;

    let a_ptr = cache.find_else_create(MacKey::new(&a_mac), Some(&mut new_host));
    assert!(new_host, "a is new (cc:121)");
    new_host = false;
    let b_ptr = cache.find_else_create(MacKey::new(&b_mac), Some(&mut new_host));
    assert!(new_host, "b is new (cc:126)");
    new_host = false;
    let _c_ptr = cache.find_else_create(MacKey::new(&c_mac), Some(&mut new_host));
    assert!(new_host, "c is new (cc:131)");
    // b again == the b entry (cc :136-:138: test mac is b)
    new_host = false;
    let test_ptr = cache.find_else_create(MacKey::new(&b_mac), Some(&mut new_host));
    assert!(!new_host, "b again not new (cc:137)");
    assert!(std::ptr::eq(
        std::rc::Rc::as_ptr(&test_ptr),
        std::rc::Rc::as_ptr(&b_ptr)
    ));

    // The values are live HostTrackerMac faces (cc :159 update_vlan leg)
    a_ptr.borrow_mut().update_vlan(12345, 54321);
    assert!(a_ptr.borrow().has_vlan(), "vlan set through the cache value");
    let (cfi, prio, vid) = a_ptr.borrow().get_vlan_details();
    assert_eq!((cfi, prio, vid), (1, 1, 2352), "through-cache bit math");

    // cc :141-:145: get_all_data MRU-first — [b(test), c, a]
    let all = cache.get_all_data();
    assert_eq!(all.len(), 3, "3 entries (cc:142)");
    assert_eq!(all[0].0, MacKey::new(&b_mac), "MRU first = b (cc:145)");
    assert_eq!(all[1].0, MacKey::new(&c_mac), "middle = c (cc:144)");
    assert_eq!(all[2].0, MacKey::new(&a_mac), "LRU last = a (cc:143)");
    // Default-constructed tracker values ride the Default face (ctor h:49)
    let _ = HostTrackerMac::default();
}