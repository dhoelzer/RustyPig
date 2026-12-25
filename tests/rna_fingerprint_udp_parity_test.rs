// rna_fingerprint_udp_parity_test.rs — rna_fingerprint_udp twin (C49).
// Ground: network_inspectors/rna/rna_fingerprint_udp.h  66 L /
//         md5 775437f68d4f6ad5a373ee3d2b0c7265
//         network_inspectors/rna/rna_fingerprint_udp.cc 151 L /
//         md5 8256d34c5c3082eeabc8fbcdf1d8cba8
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in
// this file — assertions ride assert_eq!/assert!/matches! and the ground
// reads ride unwrap_or_default. The seat test's single `unsafe` deref
// rides the C48 seat-test precedent (SAFETY-commented, borrowed local
// alive for the whole body).

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/rna_fingerprint_smb_parity_test.rs, C48)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_udp.h",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_udp.cc",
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
fn rna_fingerprint_udp_ground_identity() {
    let h_bytes = read(Path::new(ground_lit_1()));
    assert_eq!(
        md5_hex(&h_bytes),
        "775437f68d4f6ad5a373ee3d2b0c7265",
        "rna_fingerprint_udp.h md5"
    );
    assert_eq!(
        h_bytes.iter().filter(|&&b| b == b'\n').count(),
        66,
        "rna_fingerprint_udp.h line count"
    );

    let cc_bytes = read(Path::new(ground_lit_2()));
    assert_eq!(
        md5_hex(&cc_bytes),
        "8256d34c5c3082eeabc8fbcdf1d8cba8",
        "rna_fingerprint_udp.cc md5"
    );
    assert_eq!(
        cc_bytes.iter().filter(|&&b| b == b'\n').count(),
        151,
        "rna_fingerprint_udp.cc line count"
    );
}

// ---------------------------------------------------------------------------
// (a) both ctors (h:34 default; cc:59-68 from_raw)
// ---------------------------------------------------------------------------
#[test]
fn dhcp_fingerprint_ctors() {
    use snort3::network_inspectors::rna::rna_fingerprint::{FpElementType, RawFingerprint};
    use snort3::network_inspectors::rna::rna_fingerprint_udp::{DHCPFingerprint, FP_TYPE_DHCP};

    // h:34 `DHCPFingerprint() = default;` — every field at its NSDMI
    // default (base fpid/fp_type = 0, fpuuid = ""; h:36 dhcp55 = [];
    // h:37 dhcp60 = ""). The ground has NO operator== on this class (the
    // base FpFingerprint defines none either), so the port carries no
    // PartialEq — field-wise asserts below (no invented comparison face).
    let d = DHCPFingerprint::new();
    assert_eq!(d.fpid, 0, "default fpid (base NSDMI)");
    assert_eq!(d.fp_type, 0, "default fp_type (base NSDMI)");
    assert_eq!(d.fpuuid, "", "default fpuuid (base NSDMI)");
    assert!(d.dhcp55.is_empty(), "default dhcp55 (h:36)");
    assert!(d.dhcp60.is_empty(), "default dhcp60 (h:37)");

    // cc:59-68 ctor(const RawFingerprint&): copies fpid/fpuuid/fp_type
    // (cc:61-63), parses dhcp55 whitespace-split (cc:64-65), copies
    // dhcp60 (cc:66-67).
    let mut rfp = RawFingerprint::default();
    rfp.fpid = 111;
    rfp.fp_type = FP_TYPE_DHCP; // 4 (rna_fingerprint.h:50)
    rfp.fpuuid = "12345678-1234-1234-1234-123456789111".to_string();
    rfp.dhcp55 = "1 3 15 28 225".to_string();
    rfp.dhcp60 = "dhcp 5.1.2".to_string();
    let fp = DHCPFingerprint::from_raw(&rfp);
    assert_eq!(fp.fpid, 111, "from_raw fpid (cc:61)");
    assert_eq!(fp.fpuuid, rfp.fpuuid, "from_raw fpuuid (cc:62)");
    assert_eq!(fp.fp_type, 4, "from_raw fp_type (cc:63)");
    assert_eq!(fp.fp_type, FP_TYPE_DHCP, "fp_type const == 4 (h:50)");
    // cc:64-65: parse_fp_element whitespace-splits; each token rides the
    // FpElement(const std::string&) ctor (rna_fingerprint.cc:36-40).
    assert_eq!(fp.dhcp55.len(), 5, "dhcp55 parsed element count (cc:65)");
    let vals: Vec<i32> = fp.dhcp55.iter().map(|e| e.value).collect();
    assert_eq!(vals, vec![1, 3, 15, 28, 225], "dhcp55 token values (cc:65)");
    assert!(
        fp.dhcp55.iter().all(|e| e.r#type == FpElementType::RANGE),
        "plain decimal tokens parse as RANGE (parse_value cc:130-135)"
    );
    assert_eq!(fp.dhcp60, "dhcp 5.1.2", "from_raw dhcp60 (cc:67)");

    // cc:64/cc:66 empty-leg guards: empty rfp.dhcp55/dhcp60 leave the
    // fields at their defaults (no parse, no copy).
    let mut rfp2 = RawFingerprint::default();
    rfp2.fpid = 5;
    let fp2 = DHCPFingerprint::from_raw(&rfp2);
    assert!(fp2.dhcp55.is_empty(), "empty rfp.dhcp55 leg (cc:64)");
    assert!(fp2.dhcp60.is_empty(), "empty rfp.dhcp60 leg (cc:66)");
    assert_eq!(fp2.fpid, 5, "from_raw fpid on empty legs (cc:61)");

    // parse_fp_element whitespace semantics: multiple spaces + tabs split
    // the same way (C++ `in >> tok` skips leading ws per std::ws).
    let mut rfp3 = RawFingerprint::default();
    rfp3.dhcp55 = "  10\t20   30  ".to_string();
    let fp3 = DHCPFingerprint::from_raw(&rfp3);
    let vals3: Vec<i32> = fp3.dhcp55.iter().map(|e| e.value).collect();
    assert_eq!(vals3, vec![10, 20, 30], "ws-split collapse (cc:53-56)");
}

// ---------------------------------------------------------------------------
// (b) push: fp_type gate (cc:72) + DHCP_OP55_MAX_SIZE cap (cc:75)
// ---------------------------------------------------------------------------
#[test]
fn udp_fp_processor_push_gate_and_cap() {
    use snort3::network_inspectors::rna::rna_fingerprint::RawFingerprint;
    use snort3::network_inspectors::rna::rna_fingerprint_udp::{
        DHCPFingerprint, FpDHCPKey, UdpFpProcessor, FP_TYPE_DHCP,
    };

    let mut proc = UdpFpProcessor::default();

    // cc:72 gate: a non-DHCP fp_type is dropped with no side effect.
    let mut rfp = RawFingerprint::default();
    rfp.fpid = 1;
    rfp.fp_type = 3; // FP_TYPE_SMB — NOT 4
    rfp.dhcp55 = "1 3 15".to_string();
    proc.push(&rfp);
    assert!(
        proc.match_dhcp_fingerprint(&FpDHCPKey {
            dhcp55: Some(&[1, 3, 15]),
            dhcp60: None,
        })
        .is_none(),
        "non-DHCP fp_type gate (cc:72)"
    );

    // fp_type == FP_TYPE_DHCP: pushed and matchable.
    rfp.fp_type = FP_TYPE_DHCP;
    rfp.fpid = 2;
    rfp.dhcp55 = "1 3 15".to_string();
    proc.push(&rfp);
    assert!(
        proc.match_dhcp_fingerprint(&FpDHCPKey {
            dhcp55: Some(&[1, 3, 15]),
            dhcp60: None,
        })
        .is_some(),
        "DHCP fp_type passes the gate (cc:72-77)"
    );

    // cc:75 cap: exactly DHCP_OP55_MAX_SIZE (64) options -> kept (`>` not
    // `>=`); 65 options -> dropped.
    let mut proc2 = UdpFpProcessor::default();
    let ok55: Vec<String> = (0..64).map(|i| format!("{}", i + 1)).collect();
    let mut rfp64 = RawFingerprint::default();
    rfp64.fp_type = FP_TYPE_DHCP;
    rfp64.dhcp55 = ok55.join(" ");
    proc2.push(&rfp64);
    let key64: Vec<u8> = (1u8..=64u8).collect();
    assert!(
        proc2
            .match_dhcp_fingerprint(&FpDHCPKey {
                dhcp55: Some(&key64),
                dhcp60: None,
            })
            .is_some(),
        "64 == DHCP_OP55_MAX_SIZE kept (cc:75 `>`) "
    );

    let mut proc3 = UdpFpProcessor::default();
    let over55: Vec<String> = (0..65).map(|i| format!("{}", i + 1)).collect();
    let mut rfp65 = RawFingerprint::default();
    rfp65.fp_type = FP_TYPE_DHCP;
    rfp65.dhcp55 = over55.join(" ");
    proc3.push(&rfp65);
    let key65 = [9u8; 65]; // content irrelevant: the fp was dropped at cc:75
    assert!(
        proc3
            .match_dhcp_fingerprint(&FpDHCPKey {
                dhcp55: Some(&key65),
                dhcp60: None,
            })
            .is_none(),
        "65 > DHCP_OP55_MAX_SIZE dropped (cc:75)"
    );

    // push_dhcp_fp (h:54-57) appends directly, bypassing the push gate —
    // used by the match tests below to seat fp_type-mismatch entries.
    let mut proc4 = UdpFpProcessor::default();
    proc4.push_dhcp_fp(DHCPFingerprint {
        fpid: 9,
        fpuuid: String::new(),
        fp_type: 3, // NOT FP_TYPE_DHCP -> cc:98 fptype leg skips it
        dhcp55: vec![snort3::network_inspectors::rna::rna_fingerprint::FpElement::from_str("7")],
        dhcp60: String::new(),
    });
    assert!(
        proc4
            .match_dhcp_fingerprint(&FpDHCPKey {
                dhcp55: Some(&[7]),
                dhcp60: None,
            })
            .is_none(),
        "fptype mismatch leg (cc:98)"
    );
}

// ---------------------------------------------------------------------------
// (c) match_dhcp_fingerprint hit/miss across the dhcp60 branches (cc:91-112)
// ---------------------------------------------------------------------------
#[test]
fn match_dhcp_fingerprint_branches() {
    use snort3::network_inspectors::rna::rna_fingerprint::RawFingerprint;
    use snort3::network_inspectors::rna::rna_fingerprint_udp::{FpDHCPKey, UdpFpProcessor};

    // The ground UNIT_TEST flow (cc:116-149), leg by leg.
    let mut proc = UdpFpProcessor::default();
    let mut rawfp = RawFingerprint::default();
    rawfp.fpid = 111;
    rawfp.fp_type = 4;
    rawfp.fpuuid = "12345678-1234-1234-1234-123456789111".to_string();
    rawfp.dhcp55 = "1 3 15 28 225".to_string();
    rawfp.dhcp60 = "dhcp 5.1.2".to_string();
    proc.push(&rawfp);

    // cc:129-134: dhcp55_len == 0 (folded: None) -> nullptr even with a
    // valid dhcp60 key leg (the cc:93 guard fires before any pointer use).
    let key = FpDHCPKey {
        dhcp55: None,
        dhcp60: Some(b"dhcp 5.1.2"),
    };
    assert!(
        proc.match_dhcp_fingerprint(&key).is_none(),
        "dhcp55_len==0 -> None (cc:93, UNIT_TEST cc:134)"
    );

    // cc:136-149: second fp; key op55 {1,2,45,121} matches fp2's options
    // but its dhcp60 ("dhcp 5.0", len 8) differs from fp2's ("dhcp 5.1.3",
    // len 9) -> the strict compare leg (cc:103-104) misses -> None.
    rawfp.fpid = 222;
    rawfp.fp_type = 4;
    rawfp.fpuuid = "12345678-1234-1234-1234-123456789222".to_string();
    rawfp.dhcp55 = "1 2 45 121".to_string();
    rawfp.dhcp60 = "dhcp 5.1.3".to_string();
    proc.push(&rawfp);
    let op55 = [1u8, 2, 45, 121];
    let key = FpDHCPKey {
        dhcp55: Some(&op55),
        dhcp60: Some(b"dhcp 5.0"),
    };
    assert!(
        proc.match_dhcp_fingerprint(&key).is_none(),
        "dhcp60 mismatch -> None (cc:103-104, UNIT_TEST cc:149)"
    );

    // Same key, dhcp60 corrected -> HIT on fp2 (strict compare leg,
    // cc:103-105) — and it is fp2 (fpid 222), not fp1.
    let key = FpDHCPKey {
        dhcp55: Some(&op55),
        dhcp60: Some(b"dhcp 5.1.3"),
    };
    let hit = proc.match_dhcp_fingerprint(&key);
    assert!(hit.is_some(), "dhcp60 strict-compare hit (cc:105)");
    if let Some(found) = hit {
        assert_eq!(found.fpid, 222, "hit is fp2 (first match wins, cc:96)");
        assert_eq!(found.dhcp60, "dhcp 5.1.3", "hit dhcp60 (cc:104)");
    }

    // cc:93 leg 2: dhcp55_len > DHCP_OP55_MAX_SIZE (65 bytes) -> None.
    let big = [7u8; 65];
    let key = FpDHCPKey {
        dhcp55: Some(&big),
        dhcp60: None,
    };
    assert!(
        proc.match_dhcp_fingerprint(&key).is_none(),
        "dhcp55_len>64 -> None (cc:93)"
    );

    // Length-mismatch leg (cc:98): key of 4 bytes vs fp1's 5 options.
    let key = FpDHCPKey {
        dhcp55: Some(&[1, 3, 15, 28]),
        dhcp60: None,
    };
    assert!(
        proc.match_dhcp_fingerprint(&key).is_none(),
        "dhcp55 size != key len -> None (cc:98)"
    );

    // Option-value mismatch leg (cc:99): right length, wrong byte.
    let key = FpDHCPKey {
        dhcp55: Some(&[9, 9, 9, 9, 9]),
        dhcp60: None,
    };
    assert!(
        proc.match_dhcp_fingerprint(&key).is_none(),
        "option byte mismatch -> None (cc:99)"
    );

    // The empty-fp dhcp60 leg (cc:107-108): fp with EMPTY dhcp60 matches
    // regardless of the key's dhcp60 (key set or null — the cc:101 if is
    // false in both shapes and the cc:107 else-if fires).
    let mut proc5 = UdpFpProcessor::default();
    let mut rfp5 = RawFingerprint::default();
    rfp5.fp_type = 4;
    rfp5.dhcp55 = "1 3".to_string();
    // dhcp60 left empty
    proc5.push(&rfp5);
    let k_null = FpDHCPKey {
        dhcp55: Some(&[1, 3]),
        dhcp60: None,
    };
    assert!(
        proc5.match_dhcp_fingerprint(&k_null).is_some(),
        "key dhcp60 null + fp empty -> match (cc:107-108)"
    );
    let k_set = FpDHCPKey {
        dhcp55: Some(&[1, 3]),
        dhcp60: Some(b"whatever"),
    };
    assert!(
        proc5.match_dhcp_fingerprint(&k_set).is_some(),
        "key dhcp60 set + fp empty -> cc:107 else-if match"
    );

    // key dhcp60 set + fp dhcp60 NON-empty but length-mismatch -> miss
    // (cc:103 length leg); bytes equal but length differs is impossible,
    // so only the length leg fires.
    let mut proc6 = UdpFpProcessor::default();
    let mut rfp6 = RawFingerprint::default();
    rfp6.fp_type = 4;
    rfp6.dhcp55 = "1 3".to_string();
    rfp6.dhcp60 = "abc".to_string();
    proc6.push(&rfp6);
    let key = FpDHCPKey {
        dhcp55: Some(&[1, 3]),
        dhcp60: Some(b"abcd"),
    };
    assert!(
        proc6.match_dhcp_fingerprint(&key).is_none(),
        "dhcp60 length mismatch -> miss (cc:103)"
    );

    // key dhcp60 NULL + fp dhcp60 NON-empty -> the cc:101 if is false and
    // the cc:107 else-if guard (fp empty) is false -> no return -> None.
    let key = FpDHCPKey {
        dhcp55: Some(&[1, 3]),
        dhcp60: None,
    };
    assert!(
        proc6.match_dhcp_fingerprint(&key).is_none(),
        "key dhcp60 null + fp non-empty -> None (cc:101/107)"
    );
}

// ---------------------------------------------------------------------------
// (d) match_dhcp_options byte walk (cc:81-89)
// ---------------------------------------------------------------------------
#[test]
fn match_dhcp_options_byte_walk() {
    use snort3::network_inspectors::rna::rna_fingerprint::FpElement;
    use snort3::network_inspectors::rna::rna_fingerprint_udp::match_dhcp_options;

    let opts = |vals: &[i32]| -> Vec<FpElement> {
        vals.iter()
            .map(|v| FpElement {
                r#type: snort3::network_inspectors::rna::rna_fingerprint::FpElementType::RANGE,
                value: *v,
                range_min: *v,
                range_max: *v,
            })
            .collect()
    };

    // Exact walk: every option value equals the next key byte.
    assert!(
        match_dhcp_options(&opts(&[1, 3, 15, 28, 225]), &[1, 3, 15, 28, 225]),
        "exact walk (cc:83-88)"
    );
    // First differing byte -> false (cc:85-86).
    assert!(
        !match_dhcp_options(&opts(&[1, 3, 15]), &[1, 9, 15]),
        "mid-walk mismatch -> false (cc:85-86)"
    );
    // Empty options -> true (the cc:83 loop never runs).
    assert!(
        match_dhcp_options(&opts(&[]), &[42]),
        "empty options -> true (cc:83-88)"
    );
    // Empty key with non-empty options -> false (bounds-checked leg; the
    // ground's unbounded pointer walk is UB here — SAFE divergence).
    assert!(
        !match_dhcp_options(&opts(&[1]), &[]),
        "key overrun -> false (safe leg, cc:85)"
    );
    // int-vs-uint8 promotion: value 256 must NOT equal key byte 0 (the
    // ground promotes the uint8_t byte to int; a truncating fold would
    // wrongly match).
    assert!(
        !match_dhcp_options(&opts(&[256]), &[0]),
        "value 256 != byte 0 (int promotion, cc:85)"
    );
    // value 225 vs byte 225 matches (full u8 range leg).
    assert!(
        match_dhcp_options(&opts(&[225]), &[225]),
        "225 == 225 (cc:85)"
    );
    // Walk stops at the FIRST mismatch (early return, cc:86) — later
    // bytes are never consulted; only the first difference is observable.
    assert!(
        !match_dhcp_options(&opts(&[5, 6, 7]), &[5, 6, 8, 9, 10]),
        "third-byte mismatch wins (cc:85-86)"
    );
}

// ---------------------------------------------------------------------------
// (e) the thread-local processor seat (cc:39 THREAD_LOCAL; cc:41-49 get/set)
// ---------------------------------------------------------------------------
#[test]
fn udp_fp_processor_seat_round_trip() {
    use snort3::network_inspectors::rna::rna_fingerprint::RawFingerprint;
    use snort3::network_inspectors::rna::rna_fingerprint_udp::{
        get_udp_fp_processor, set_udp_fp_processor, FpDHCPKey, UdpFpProcessor,
    };

    // Fresh-thread default: the seat reads null (cc:39 nullptr init).
    let p0 = get_udp_fp_processor();
    assert!(p0.is_null(), "seat starts null (cc:39)");

    let mut udp_processor = UdpFpProcessor::default();
    set_udp_fp_processor(&mut udp_processor as *mut UdpFpProcessor);

    // cc:46-49: get returns the seated processor.
    let processor = get_udp_fp_processor();
    assert!(!processor.is_null());
    // The seat holds the SAME object (pointer identity).
    assert_eq!(processor, &mut udp_processor as *mut UdpFpProcessor);

    // Push + match THROUGH the seat (mirrors UNIT_TEST cc:118-127).
    // SAFETY: the seat was just written with &mut udp_processor which is
    // alive for the whole test body; the same-thread borrow is exclusive.
    let proc: &mut UdpFpProcessor = unsafe { &mut *processor };
    let mut rawfp = RawFingerprint::default();
    rawfp.fpid = 111;
    rawfp.fp_type = 4;
    rawfp.fpuuid = "12345678-1234-1234-1234-123456789111".to_string();
    rawfp.dhcp55 = "1 3 15 28 225".to_string();
    rawfp.dhcp60 = "dhcp 5.1.2".to_string();
    proc.push(&rawfp);

    let hit = proc.match_dhcp_fingerprint(&FpDHCPKey {
        dhcp55: Some(&[1, 3, 15, 28, 225]),
        dhcp60: Some(b"dhcp 5.1.2"),
    });
    assert!(hit.is_some(), "match through the seat");
    if let Some(found) = hit {
        assert_eq!(found.fpid, 111, "seated fp fpid");
        assert_eq!(found.dhcp60, "dhcp 5.1.2", "seated fp dhcp60");
    }

    // Per-thread law (cc:39 THREAD_LOCAL == thread_local,
    // main/snort_types.h:70-71): a fresh thread starts with a null seat.
    let joined = std::thread::spawn(|| get_udp_fp_processor().is_null()).join();
    assert!(
        matches!(joined, Ok(true)),
        "fresh thread seat is null (THREAD_LOCAL)"
    );

    // set(null) clears the seat (the ground's set accepts any pointer).
    set_udp_fp_processor(std::ptr::null_mut());
    assert!(get_udp_fp_processor().is_null(), "seat cleared");
}