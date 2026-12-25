//! rna_fingerprint twin — the FpElement parsing body + plain fingerprint
//! structs for the network_inspectors/rna seat.
//! Ground (READ-ONLY; re-read at unit-10 time, line citations verified):
//!   network_inspectors/rna/rna_fingerprint.h
//!     FpElementType enum h:81-90 (INVALID=-1, RANGE=1, INCREMENT..SYNTS=2..6)
//!     FpElement class h:92-117 (union { int value; struct { int min; int
//!       max; } range; } d — value and range.min ALIAS at offset 0)
//!     UserAgentInfoType h:121-127; RawFingerprint h:129-179 (fields + clear())
//!     macros h:30-33 (FP_SYN_KEY "SYN", FP_RANDOM_KEY "R",
//!       FP_DONT_CARE_KEY "X", FP_SYN_TS_KEY "TS"); MAXIMUM_FP_HOPS h:35
//!   network_inspectors/rna/rna_fingerprint.cc
//!     production body cc:36-138 (ctor cc:37-40, operator== cc:49-70,
//!       parse_value cc:72-138); cc:140-195 is `#ifdef UNIT_TEST` catch2
//!       TEST_CASE — NOT production; its expectations re-derive below
//!       as behavioral pins (per unit-10 brief §2). C55 UPDATE: the
//!       FpFingerprint base (h:40-79) + FpType enum (h:44-62) are NOW
//!       PORTED (rna_fingerprint.rs seat replaced); the unit-10
//!       forbidden-to-port note is retired with the landing. The five
//!       face flattens (C48/C49/C52/C53/C54) keep their faces — the
//!       base is their future home, their choice, their unit.
//!
//! Per the unit-10 brief §0: NO byte/md5 identity pin rides on
//! rna_fingerprint.rs (the PORTED file) — growing the file must break
//! no landing pin. The C55 landing ADDS a ground-HEADER identity pin
//! (rna_fingerprint.h 181 L / md5 450a9bd3b207c168fbb030e2a56e83b6)
//! per the C48/C49 house twin style — the pin rides the GROUND file,
//! never the port.
//! The twin is pure parsing + struct fields: entirely safe code, no
//! union type-punning.

use snort3::network_inspectors::rna::rna_fingerprint::{
    FpElement, FpElementType, FpFingerprint, FpType, RawFingerprint, UserAgentInfoType,
    FP_DONT_CARE_KEY, FP_RANDOM_KEY, FP_SYN_KEY, FP_SYN_TS_KEY,
};

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------
// Ground cc:147-153 "RANGE, single value" — "10" -> RANGE with
// min=max=10. ALIASING (§0): the ground union's `d.value` and
// `d.range.min` share offset 0, so the C write `d.range.min = 10`
// leaves d.value == 10 as well; the port mirrors this by setting
// value = range_min in the RANGE branch. (The catch2 literal
// `fpe.d.value = 0` at cc:150 is DEAD — overwritten by the min write
// at the same offset; not copied.)
// ---------------------------------------------------------------------
#[test]
fn parse_range_single() {
    let e = FpElement::from_str("10");
    assert_eq!(e.r#type, FpElementType::RANGE);
    assert_eq!(e.value, 10, "aliasing: d.value == d.range.min at offset 0");
    assert_eq!(e.range_min, 10);
    assert_eq!(e.range_max, 10);
}

// ---------------------------------------------------------------------
// Ground cc:155-161 "RANGE, range" — "1-20" -> RANGE with min=1,
// max=20, and (aliasing) value == min == 1.
// ---------------------------------------------------------------------
#[test]
fn parse_range() {
    let e = FpElement::from_str("1-20");
    assert_eq!(e.r#type, FpElementType::RANGE);
    assert_eq!(e.value, 1, "aliasing: value == range_min");
    assert_eq!(e.range_min, 1);
    assert_eq!(e.range_max, 20);
}

// ---------------------------------------------------------------------
// Ground cc:163-167 "INCREMENT" — "+20" -> INCREMENT, value = 20.
// ---------------------------------------------------------------------
#[test]
fn parse_increment() {
    let e = FpElement::from_str("+20");
    assert_eq!(e.r#type, FpElementType::INCREMENT);
    assert_eq!(e.value, 20);
}

// ---------------------------------------------------------------------
// Ground cc:169-173 "SYN_MATCH, key only" — "SYN" -> SYN_MATCH with
// value = 0 (cc:93-97: next char != '-' -> value = 0).
// ---------------------------------------------------------------------
#[test]
fn parse_syn_key_only() {
    let e = FpElement::from_str(FP_SYN_KEY);
    assert_eq!(e.r#type, FpElementType::SYN_MATCH);
    assert_eq!(e.value, 0);
}

// ---------------------------------------------------------------------
// Ground cc:175-179 "SYN_MATCH, key and value" — "SYN-20" ->
// SYN_MATCH with value = 20 (cc:98-99).
// ---------------------------------------------------------------------
#[test]
fn parse_syn_key_value() {
    let e = FpElement::from_str(&format!("{}-20", FP_SYN_KEY));
    assert_eq!(e.r#type, FpElementType::SYN_MATCH);
    assert_eq!(e.value, 20);
}

// ---------------------------------------------------------------------
// Ground cc:181-184 RANDOM — "R" -> RANDOM (value untouched; on a
// fresh from_str element the union bytes stay 0).
// ---------------------------------------------------------------------
#[test]
fn parse_random() {
    let e = FpElement::from_str(FP_RANDOM_KEY);
    assert_eq!(e.r#type, FpElementType::RANDOM);
}

// ---------------------------------------------------------------------
// Ground cc:186-189 DONT_CARE — "X" -> DONT_CARE.
// ---------------------------------------------------------------------
#[test]
fn parse_dont_care() {
    let e = FpElement::from_str(FP_DONT_CARE_KEY);
    assert_eq!(e.r#type, FpElementType::DONT_CARE);
}

// ---------------------------------------------------------------------
// Ground cc:191-194 SYNTS — "TS" -> SYNTS.
// ---------------------------------------------------------------------
#[test]
fn parse_synts() {
    let e = FpElement::from_str(FP_SYN_TS_KEY);
    assert_eq!(e.r#type, FpElementType::SYNTS);
}

// ---------------------------------------------------------------------
// Ground operator== cc:49-70 — the equality matrix:
//   * false when the types differ;
//   * RANGE compares value AND min AND max;
//   * SYN_MATCH / INCREMENT compare value only;
//   * every other same-type pair is true regardless of value
//     (the catch2 RANDOM/DONT_CARE/SYNTS legs set d.value = 20 on one
//     side and 0 on the other and still CHECK equal, cc:181-194).
// The catch2 structure (a manually built `fpe` compared against
// `fpe_test = "<key>"`) rides as (manual, parsed) pairs.
// ---------------------------------------------------------------------
#[test]
fn eq_operator() {
    // RANGE equal: manual {value:10,min:10,max:10} == parse "10"
    // (the cc:147-153 leg, aliasing included).
    let manual_range_10 = FpElement {
        r#type: FpElementType::RANGE,
        value: 10,
        range_min: 10,
        range_max: 10,
    };
    assert_eq!(manual_range_10, FpElement::from_str("10"));

    // RANGE equal with a real range: manual {1,1,20} == parse "1-20".
    let manual_range = FpElement {
        r#type: FpElementType::RANGE,
        value: 1,
        range_min: 1,
        range_max: 20,
    };
    assert_eq!(manual_range, FpElement::from_str("1-20"));

    // RANGE inequality on any of the three legs (cc:57-60 compares
    // value AND min AND max — not just min/max).
    let mut range_diff_max = manual_range;
    range_diff_max.range_max = 21;
    assert_ne!(manual_range, range_diff_max, "RANGE max leg differs");

    // diff type -> false (cc:52-53)
    assert_ne!(
        FpElement::from_str("10"),
        FpElement::from_str("+10"),
        "RANGE vs INCREMENT"
    );

    // SYN_MATCH: value-equal legs compare equal, value-differing
    // legs compare false (cc:62-64) — mirrors the cc:169-179 legs.
    let syn_key = FpElement {
        r#type: FpElementType::SYN_MATCH,
        value: 0,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(syn_key, FpElement::from_str(FP_SYN_KEY));
    let syn_20 = FpElement {
        r#type: FpElementType::SYN_MATCH,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(syn_20, FpElement::from_str("SYN-20"));
    assert_ne!(syn_key, syn_20, "SYN_MATCH value differs");

    // INCREMENT: value-equal (cc:62-64).
    let inc = FpElement {
        r#type: FpElementType::INCREMENT,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(inc, FpElement::from_str("+20"));

    // RANDOM: same type -> true REGARDLESS of value (cc:66-69
    // default -> true) — mirrors the catch2 cc:181-184 leg where one
    // side carries d.value = 20 and the parsed side 0.
    let random_20 = FpElement {
        r#type: FpElementType::RANDOM,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(random_20, FpElement::from_str(FP_RANDOM_KEY));

    // DONT_CARE / SYNTS: same-type default-true (cc:186-194).
    let dont_care_20 = FpElement {
        r#type: FpElementType::DONT_CARE,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(dont_care_20, FpElement::from_str(FP_DONT_CARE_KEY));
    let synts_20 = FpElement {
        r#type: FpElementType::SYNTS,
        value: 20,
        range_min: 0,
        range_max: 0,
    };
    assert_eq!(synts_20, FpElement::from_str(FP_SYN_TS_KEY));
}

// ---------------------------------------------------------------------
// RawFingerprint h:133-155 defaults + h:157-178 clear(): every field
// starts at its NSDMI default and clear() restores exactly that.
// ---------------------------------------------------------------------
#[test]
fn raw_fingerprint_clear_defaults() {
    let d = RawFingerprint::default();
    assert_eq!(d.fpid, 0);
    assert_eq!(d.fp_type, 0);
    assert_eq!(d.fpuuid, "");
    assert_eq!(d.ttl, 0);
    assert_eq!(d.tcp_window, "");
    assert_eq!(d.mss, "");
    assert_eq!(d.id, "");
    assert_eq!(d.topts, "");
    assert_eq!(d.ws, "");
    assert!(!d.df);
    assert_eq!(d.ua_type, UserAgentInfoType::OS_INFO);
    assert!(d.user_agent.is_empty());
    assert_eq!(d.host_name, "");
    assert_eq!(d.device, "");
    assert_eq!(d.dhcp55, "");
    assert_eq!(d.dhcp60, "");
    assert_eq!(d.smb_major, 0);
    assert_eq!(d.smb_minor, 0);
    assert_eq!(d.smb_flags, 0);

    // new() rides the same defaults as default()
    let n = RawFingerprint::new();
    assert_eq!(n, d, "new() == default()");

    // dirty every field, then clear() must restore all of them
    let mut dirty = RawFingerprint::new();
    dirty.fpid = 7;
    dirty.fp_type = 3;
    dirty.fpuuid = "uuid".to_string();
    dirty.ttl = 64;
    dirty.tcp_window = "65535".to_string();
    dirty.mss = "1460".to_string();
    dirty.id = "id".to_string();
    dirty.topts = "topts".to_string();
    dirty.ws = "ws".to_string();
    dirty.df = true;
    dirty.ua_type = UserAgentInfoType::DEVICE_INFO;
    dirty.user_agent.push("Mozilla".to_string());
    dirty.host_name = "host".to_string();
    dirty.device = "device".to_string();
    dirty.dhcp55 = "dhcp55".to_string();
    dirty.dhcp60 = "dhcp60".to_string();
    dirty.smb_major = 1;
    dirty.smb_minor = 2;
    dirty.smb_flags = 0xF;
    dirty.clear();
    assert_eq!(dirty, d, "clear() restores every NSDMI default");
}

// ---------------------------------------------------------------------
// UserAgentInfoType h:121-127 — the 4 variants exist and are
// distinct (implicit C values 0..3).
// ---------------------------------------------------------------------
#[test]
fn user_agent_info_type_variants() {
    let variants = [
        UserAgentInfoType::OS_INFO,
        UserAgentInfoType::DEVICE_INFO,
        UserAgentInfoType::JAIL_BROKEN_INFO,
        UserAgentInfoType::JAIL_BROKEN_HOST,
    ];
    for (i, a) in variants.iter().enumerate() {
        for (j, b) in variants.iter().enumerate() {
            assert_eq!(a == b, i == j, "variant {i} vs {j} distinctness");
        }
    }
    // OS_INFO is the RawFingerprint default (h:145)
    assert_eq!(RawFingerprint::default().ua_type, UserAgentInfoType::OS_INFO);
}

// =========================================================================
// C55: FpType enum (h:44-62) + FpFingerprint base (h:40-79) — the base
// class the C48/C49/C52/C53/C54 faces flattened (CITED-DEV debt, retired
// by this landing). Token-scan law (C48/C49 house style): NO forbidden
// call faces in this file — ground reads ride unwrap_or_default.
// =========================================================================

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_header_path() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint.h",
            ground_base()
        )
    })
    .as_str()
}

fn read_ground(p: &Path) -> Vec<u8> {
    // Read the ground file; an unreadable ground yields empty bytes and
    // the identity test then fails loudly on the md5/line asserts.
    fs::read(p).unwrap_or_default()
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law, spliced from
    // tests/rna_fingerprint_smb_parity_test.rs C48)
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

// ---------------------------------------------------------------------
// (a) FpFingerprint::new defaults: fpid=0 / fp_type=0 / fpuuid empty /
// ttl=0 (h:65-68 NSDMI). new() rides the same defaults as default().
// ---------------------------------------------------------------------
#[test]
fn fp_fingerprint_new_defaults() {
    let d = FpFingerprint::default();
    assert_eq!(d.fpid, 0, "h:65 NSDMI");
    assert_eq!(d.fp_type, 0, "h:66 NSDMI");
    assert_eq!(d.fpuuid, "", "h:67 default-constructed string");
    assert_eq!(d.ttl, 0, "h:68 NSDMI");

    let n = FpFingerprint::new();
    assert_eq!(n, d, "new() == default()");
}

// ---------------------------------------------------------------------
// (b) clear() (h:73-78): dirty every field, then clear() restores all
// four — in the ground's assignment order (fpid, fp_type, fpuuid, ttl).
// ---------------------------------------------------------------------
#[test]
fn fp_fingerprint_clear_resets_all_four() {
    let mut dirty = FpFingerprint {
        fpid: 42,
        fp_type: FpType::DEVICEINFO as u32,
        fpuuid: "uuid-55".to_string(),
        ttl: 200,
    };
    assert_ne!(dirty, FpFingerprint::default(), "precondition: dirty");
    dirty.clear();
    assert_eq!(dirty.fpid, 0, "clear fpid (h:74)");
    assert_eq!(dirty.fp_type, 0, "clear fp_type (h:75)");
    assert_eq!(dirty.fpuuid, "", "clear fpuuid (h:76)");
    assert_eq!(dirty.ttl, 0, "clear ttl (h:77)");
    assert_eq!(dirty, FpFingerprint::default(), "clear() == default()");
}

// ---------------------------------------------------------------------
// (c) FpType (h:44-62): spot-check the ground discriminants —
// DERIVED=0, MOBILE=9, DEVICEINFO=15, MAX_FP_TYPES=16 — plus the
// u32-cast usability (the fp_type field is u32, h:66) and the full
// 0..=16 contiguous run (16 values + the MAX sentinel).
// ---------------------------------------------------------------------
#[test]
fn fp_type_ground_discriminants() {
    assert_eq!(FpType::DERIVED as u32, 0, "h:46");
    assert_eq!(FpType::MOBILE as u32, 9, "h:55");
    assert_eq!(FpType::DEVICEINFO as u32, 15, "h:61");
    assert_eq!(FpType::MAX_FP_TYPES as u32, 16, "h:62 sentinel");

    // Full contiguous run: every variant casts to its ground value
    // (explicit discriminants h:46-61 verbatim; the twin pins the
    // spot-checks above + the contiguity here).
    let all = [
        FpType::DERIVED,
        FpType::SERVER,
        FpType::CLIENT,
        FpType::SMB,
        FpType::DHCP,
        FpType::USER,
        FpType::SCAN,
        FpType::APP,
        FpType::CONFLICT,
        FpType::MOBILE,
        FpType::SERVER6,
        FpType::CLIENT6,
        FpType::DHCP6,
        FpType::USERAGENT,
        FpType::CPE,
        FpType::DEVICEINFO,
        FpType::MAX_FP_TYPES,
    ];
    assert_eq!(all.len(), 17, "16 values + MAX sentinel");
    for (i, v) in all.iter().enumerate() {
        assert_eq!(*v as u32, i as u32, "variant {i} casts to {i}");
    }

    // The base field accepts the cast (u32 fp_type, h:66).
    let mut fp = FpFingerprint::new();
    fp.fp_type = FpType::DHCP as u32;
    assert_eq!(fp.fp_type, 4, "h:50 via u32 field");
}

// ---------------------------------------------------------------------
// (d) Ground identity pin (house twin style, C48/C49): rna_fingerprint.h
// 181 L / md5 450a9bd3b207c168fbb030e2a56e83b6. The pin rides the
// GROUND file (read-only); the ported rna_fingerprint.rs carries NO pin.
// ---------------------------------------------------------------------
#[test]
fn rna_fingerprint_ground_identity() {
    let h_bytes = read_ground(Path::new(ground_header_path()));
    assert_eq!(
        md5_hex(&h_bytes),
        "450a9bd3b207c168fbb030e2a56e83b6",
        "rna_fingerprint.h md5"
    );
    assert_eq!(
        h_bytes.iter().filter(|&&b| b == b'\n').count(),
        181,
        "rna_fingerprint.h line count"
    );
}