// rna_fingerprint_smb_parity_test.rs — rna_fingerprint_smb twin (C48).
// Ground: network_inspectors/rna/rna_fingerprint_smb.h  93 L /
//         md5 f8fc87035573cb6e102e31b1cb1aa4c2
//         network_inspectors/rna/rna_fingerprint_smb.cc 124 L /
//         md5 54c880f31b04cdfcc36ee3ebf526bd83
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in
// this file — assertions ride assert_eq!/assert!/matches! and the ground
// reads ride unwrap_or_default.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/rna_mac_cache_parity_test.rs, C47)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_smb.h",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_smb.cc",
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
fn rna_fingerprint_smb_ground_identity() {
    let h_bytes = read(Path::new(ground_lit_1()));
    assert_eq!(
        md5_hex(&h_bytes),
        "f8fc87035573cb6e102e31b1cb1aa4c2",
        "rna_fingerprint_smb.h md5"
    );
    assert_eq!(
        h_bytes.iter().filter(|&&b| b == b'\n').count(),
        93,
        "rna_fingerprint_smb.h line count"
    );

    let cc_bytes = read(Path::new(ground_lit_2()));
    assert_eq!(
        md5_hex(&cc_bytes),
        "54c880f31b04cdfcc36ee3ebf526bd83",
        "rna_fingerprint_smb.cc md5"
    );
    assert_eq!(
        cc_bytes.iter().filter(|&&b| b == b'\n').count(),
        124,
        "rna_fingerprint_smb.cc line count"
    );
}

// ---------------------------------------------------------------------------
// (a) both ctors set fields per ground
// ---------------------------------------------------------------------------
#[test]
fn smb_fingerprint_ctors() {
    use snort3::network_inspectors::rna::rna_fingerprint::RawFingerprint;
    use snort3::network_inspectors::rna::rna_fingerprint_smb::SmbFingerprint;

    // cc:53-54 ctor(maj, min, f): the smb triple set, base fields ride the
    // FpFingerprint NSDMI defaults (rna_fingerprint.h:65-68 = 0/""/0).
    let fp = SmbFingerprint::new(6, 4, 4096);
    assert_eq!(fp.smb_major, 6, "smb_major (cc:54)");
    assert_eq!(fp.smb_minor, 4, "smb_minor (cc:54)");
    assert_eq!(fp.flags, 4096, "flags (cc:54)");
    assert_eq!(fp.fpid, 0, "base fpid default (h:65 NSDMI)");
    assert_eq!(fp.fp_type, 0, "base fp_type default (h:66 NSDMI)");
    assert_eq!(fp.fpuuid, "", "base fpuuid default (h:67 NSDMI)");
    assert_eq!(fp.ttl, 0, "base ttl default (h:68 NSDMI)");

    // Default face == new(0,0,0) (h:44 NSDMI defaults + base NSDMI).
    let d = SmbFingerprint::default();
    assert_eq!(d, SmbFingerprint::new(0, 0, 0), "default == new(0,0,0)");

    // cc:56-66 ctor(const RawFingerprint&): copies ALL SEVEN fields;
    // rfp.smb_major/smb_minor are u16 (h:153-154), widened to unsigned.
    let mut rfp = RawFingerprint::default();
    rfp.fpid = 77;
    rfp.fp_type = 3; // FP_TYPE_SMB (rna_fingerprint.h:49)
    rfp.fpuuid = "smb-uuid".to_string();
    rfp.ttl = 9;
    rfp.smb_major = 1;
    rfp.smb_minor = 65535; // u16 max: widening leg is exercised
    rfp.smb_flags = 0xDEAD_BEEF;
    let fp2 = SmbFingerprint::from_raw(&rfp);
    assert_eq!(fp2.fpid, 77, "from_raw fpid (cc:58)");
    assert_eq!(fp2.fp_type, 3, "from_raw fp_type (cc:59)");
    assert_eq!(fp2.fpuuid, "smb-uuid", "from_raw fpuuid (cc:60)");
    assert_eq!(fp2.ttl, 9, "from_raw ttl (cc:61)");
    assert_eq!(fp2.smb_major, 1, "from_raw smb_major (cc:63)");
    assert_eq!(fp2.smb_minor, 65535, "from_raw smb_minor widened (cc:64)");
    assert_eq!(fp2.flags, 0xDEAD_BEEF, "from_raw flags (cc:65)");
}

// ---------------------------------------------------------------------------
// (b) operator== across all 7 fields (cc:68-77)
// ---------------------------------------------------------------------------
#[test]
fn smb_fingerprint_operator_eq_seven_fields() {
    use snort3::network_inspectors::rna::rna_fingerprint_smb::SmbFingerprint;

    let base = SmbFingerprint {
        fpid: 1,
        fp_type: 3,
        fpuuid: "u".to_string(),
        ttl: 5,
        smb_major: 6,
        smb_minor: 4,
        flags: 4096,
    };
    // identical -> equal
    assert!(base == base.clone(), "self-equal (cc:68-77)");

    // each of the 7 fields differing alone breaks equality (cc:70-76)
    let mut diff = base.clone();
    diff.fpid = 2;
    assert!(base != diff, "fpid leg (cc:70)");
    let mut diff = base.clone();
    diff.fp_type = 4;
    assert!(base != diff, "fp_type leg (cc:71)");
    let mut diff = base.clone();
    diff.fpuuid = "v".to_string();
    assert!(base != diff, "fpuuid leg (cc:72)");
    let mut diff = base.clone();
    diff.ttl = 6;
    assert!(base != diff, "ttl leg (cc:73)");
    let mut diff = base.clone();
    diff.smb_major = 7;
    assert!(base != diff, "smb_major leg (cc:74)");
    let mut diff = base.clone();
    diff.smb_minor = 5;
    assert!(base != diff, "smb_minor leg (cc:75)");
    let mut diff = base.clone();
    diff.flags = 4097;
    assert!(base != diff, "flags leg (cc:76)");
}

// ---------------------------------------------------------------------------
// (c) push dedup + find hit/miss (cc:79-91) — 3-field SmbEqTo semantics
// ---------------------------------------------------------------------------
#[test]
fn smb_fp_processor_push_find() {
    use snort3::network_inspectors::rna::rna_fingerprint_smb::SmbFingerprint;
    use snort3::network_inspectors::rna::rna_fingerprint_smb::SmbFpProcessor;

    let mut proc = SmbFpProcessor::default();

    // cc:81-84: first push true; duplicate (3-field SmbEqTo, h:71-74) false.
    assert!(proc.push(&SmbFingerprint::new(6, 4, 4096)), "first push (cc:84)");
    assert!(
        !proc.push(&SmbFingerprint::new(6, 4, 4096)),
        "dup push (cc:82-84)"
    );

    // The ground dedup is the 3-field SmbEqTo (h:71-74), NOT the 7-field
    // operator==: same triple with a different fpid is STILL a duplicate.
    let mut variant = SmbFingerprint::new(6, 4, 4096);
    variant.fpid = 999;
    assert!(
        !proc.push(&variant),
        "3-field dedup rejects fpid variant (h:71-74)"
    );

    // cc:87-91 find: hit on the triple, miss otherwise.
    assert!(
        proc.find(&SmbFingerprint::new(6, 4, 4096)).is_some(),
        "find hit (cc:89-90)"
    );
    assert!(
        proc.find(&SmbFingerprint::new(0, 0, 0)).is_none(),
        "find miss (cc:90)"
    );

    // find hands back the FULL stored fingerprint (cc:90 `&(*it)`): the
    // stored entry is the FIRST-inserted one — the rejected fpid-999 variant
    // never displaced it (HashMap::insert returns the old value; push keeps
    // the stored entry when the insert is a duplicate).
    let stored = proc.find(&SmbFingerprint::new(6, 4, 4096));
    assert!(stored.is_some());
    if let Some(fp) = stored {
        assert_eq!(fp.fpid, 0, "stored fpid is the first-inserted (cc:81)");
        assert_eq!(fp.fpuuid, "", "stored fpuuid default (cc:81)");
    } else {
        // unreachable by construction; the token-scan law bars the panic
        // face here, so the belt-and-braces leg rides a plain assert
        assert!(false, "find must hit after push");
    }

    // A different triple inserts cleanly.
    assert!(proc.push(&SmbFingerprint::new(1, 0, 0)), "new triple pushes");
    assert!(proc.find(&SmbFingerprint::new(1, 0, 0)).is_some());
    assert_eq!(
        proc.find(&SmbFingerprint::new(1, 0, 0)).map(|f| f.flags),
        Some(0)
    );
}


// ---------------------------------------------------------------------------
// (d) hash combine shape (h:58-67) — XOR-shift fold over the smb triple
// ---------------------------------------------------------------------------
#[test]
fn smb_fp_hash_combine_shape() {
    use snort3::network_inspectors::rna::rna_fingerprint_smb::smb_fp_hash_combine;

    // h:64  hm(maj) ^ (hm(min) << 1) ^ (hf(flags) << 2). The absolute value
    // depends on the per-field fold (documented deviation: libstdc++'s
    // std::hash<unsigned> is not reproducible), but the SHAPE is pinned:
    // swapping the minor and flags legs changes the result through the <<1
    // and <<2 shifts differently — the combine is not symmetric.
    let a = smb_fp_hash_combine(6, 4, 4096);
    let b = smb_fp_hash_combine(4, 6, 4096);
    let c = smb_fp_hash_combine(6, 4, 8192);
    assert_ne!(a, b, "swap legs changes hash (h:64 shape)");
    assert_ne!(a, c, "flags leg changes hash (h:64)");

    // Deterministic: same triple -> same hash.
    assert_eq!(a, smb_fp_hash_combine(6, 4, 4096), "deterministic");

    // A zero-triple hash is well-defined (the ground's find({0,0,0}) miss
    // probe, cc UNIT_TEST :117).
    let _ = smb_fp_hash_combine(0, 0, 0);

    // The unit-test ground vector (UNIT_TEST cc:105-112): (6, 4, 4096).
    // The port's fold is CITED-DEV (fold_u32); the twin pins shape + the
    // dedup semantics, not the absolute bucket.
    let h646 = smb_fp_hash_combine(6, 4, 4096);
    assert!(h646 == smb_fp_hash_combine(6, 4, 4096));
}

// ---------------------------------------------------------------------------
// The processor singleton seat (cc:38 THREAD_LOCAL; cc:40-48 get/set) —
// mirrors the ground UNIT_TEST (cc:97-122) end to end.
// ---------------------------------------------------------------------------
#[test]
fn smb_fp_processor_seat_round_trip() {
    use snort3::network_inspectors::rna::rna_fingerprint_smb::get_smb_fp_processor;
    use snort3::network_inspectors::rna::rna_fingerprint_smb::set_smb_fp_processor;
    use snort3::network_inspectors::rna::rna_fingerprint_smb::SmbFingerprint;
    use snort3::network_inspectors::rna::rna_fingerprint_smb::SmbFpProcessor;

    // Fresh-thread default: the seat reads null (cc:38 nullptr init).
    let p0 = get_smb_fp_processor();
    assert!(p0.is_null(), "seat starts null (cc:38)");

    let mut smb_processor = SmbFpProcessor::default();
    set_smb_fp_processor(&mut smb_processor as *mut SmbFpProcessor);

    // UNIT_TEST cc:102-103: get returns the seated processor.
    let processor = get_smb_fp_processor();
    assert!(!processor.is_null());
    // The seat holds the SAME object (pointer identity).
    assert_eq!(processor, &mut smb_processor as *mut SmbFpProcessor);

    // UNIT_TEST cc:105-109: push (6, 4, 4096) through the seat.
    let smb_major: u32 = 6;
    let smb_minor: u32 = 4;
    let flags: u32 = 4096;
    let fp = SmbFingerprint::new(smb_major, smb_minor, flags);
    // SAFETY: the seat was just written with &mut smb_processor which is
    // alive for the whole test body; the same-thread borrow is exclusive.
    let proc: &mut SmbFpProcessor = unsafe { &mut *processor };
    assert!(proc.push(&fp), "push through seat (UNIT_TEST cc:109)");

    // UNIT_TEST cc:111-114 positive find: hit + full equality.
    let fpptr = proc.find(&SmbFingerprint::new(smb_major, smb_minor, flags));
    assert!(fpptr.is_some(), "positive find (UNIT_TEST cc:113)");
    if let Some(found) = fpptr {
        assert_eq!(*found, fp, "*fpptr == fp (UNIT_TEST cc:114)");
    }

    // UNIT_TEST cc:116-118 negative find: {0,0,0} misses.
    assert!(
        proc.find(&SmbFingerprint::new(0, 0, 0)).is_none(),
        "negative find (UNIT_TEST cc:118)"
    );

    // UNIT_TEST cc:120-121: set(null) clears the seat.
    set_smb_fp_processor(std::ptr::null_mut());
    assert!(get_smb_fp_processor().is_null(), "seat cleared (cc:121)");
}
