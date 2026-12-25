// rna_fingerprint_deviceinfo_parity_test.rs — rna_fingerprint_deviceinfo twin (C54).
// Ground: network_inspectors/rna/rna_fingerprint_deviceinfo.h   138 L /
//         md5 38bb09e8cd0a695ee7d71485a2298f23
//         network_inspectors/rna/rna_fingerprint_deviceinfo.cc  578 L /
//         md5 0e8b1641833bafb72808a929e59ff6d8
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in this
// file — assertions ride assert_eq!/assert!/matches! and the ground reads
// ride unwrap_or_default (the house-md5 law). The seat test's single `unsafe`
// deref rides the C48/C49/C52 seat-test precedent (SAFETY-commented, borrowed
// local alive for the whole body); `unsafe` is NOT in the token-scan set and
// the task scopes "No unsafe" to the LANDED faces (src), not the twin.
//
// NO WARNING CAPTURE: the ground rna_fingerprint_deviceinfo.cc carries ZERO
// WarningMessage legs (measured 0 grep hits), so this twin registers NO
// warning sink (unlike the C48/C52 twins).

use std::fs;
use std::path::Path;

use snort3::network_inspectors::rna::rna_fingerprint_deviceinfo::{
    get_deviceinfo_fp_processor, set_deviceinfo_fp_processor, DeviceInfoFieldType,
    DeviceInfoFpProcessor, DeviceInfoRawFingerprint, DeviceInfoRowFingerprint,
    DEVICEINFO_FIELD_TO_MASK, DEVICEINFO_FIELD_MAX, DEVICEINFO_MASK_DEVICENAME,
    DEVICEINFO_MASK_MANUFACTURER, DEVICEINFO_MASK_MODEL, DEVICEINFO_MASK_VERSION,
};

// ---------------------------------------------------------------------------
// house MD5 block (std-only, the house-md5 law; spliced from
// tests/rna_fingerprint_tcp_parity_test.rs, C52 — expect() legs folded to
// unwrap_or_default per the token-scan law)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_deviceinfo.h",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_fingerprint_deviceinfo.cc",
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
// ground identity pins (house twin style)
// ---------------------------------------------------------------------------
#[test]
fn rna_fingerprint_deviceinfo_ground_identity() {
    let h_bytes = read(Path::new(ground_lit_1()));
    assert_eq!(
        md5_hex(&h_bytes),
        "38bb09e8cd0a695ee7d71485a2298f23",
        "rna_fingerprint_deviceinfo.h md5"
    );
    assert_eq!(
        h_bytes.iter().filter(|&&b| b == b'\n').count(),
        138,
        "rna_fingerprint_deviceinfo.h line count"
    );

    let cc_bytes = read(Path::new(ground_lit_2()));
    assert_eq!(
        md5_hex(&cc_bytes),
        "0e8b1641833bafb72808a929e59ff6d8",
        "rna_fingerprint_deviceinfo.cc md5"
    );
    assert_eq!(
        cc_bytes.iter().filter(|&&b| b == b'\n').count(),
        578,
        "rna_fingerprint_deviceinfo.cc line count"
    );
}

// ---------------------------------------------------------------------------
// mask table + enum surface (h:39-58): the four masks, the [4] table, and the
// enum discriminants (incl. Max = 4).
// ---------------------------------------------------------------------------
#[test]
fn deviceinfo_field_type_masks_and_table() {
    assert_eq!(DEVICEINFO_MASK_MANUFACTURER, 0x01);
    assert_eq!(DEVICEINFO_MASK_MODEL, 0x02);
    assert_eq!(DEVICEINFO_MASK_DEVICENAME, 0x04);
    assert_eq!(DEVICEINFO_MASK_VERSION, 0x08);
    assert_eq!(DEVICEINFO_FIELD_MAX, 4);
    assert_eq!(
        DEVICEINFO_FIELD_TO_MASK,
        [0x01, 0x02, 0x04, 0x08],
        "the h:53-58 table"
    );
    // h:39-46 enum discriminants (incl. the Max = 4 count sentinel).
    assert_eq!(DeviceInfoFieldType::Manufacturer as u8, 0);
    assert_eq!(DeviceInfoFieldType::Model as u8, 1);
    assert_eq!(DeviceInfoFieldType::DeviceName as u8, 2);
    assert_eq!(DeviceInfoFieldType::Version as u8, 3);
    assert_eq!(DeviceInfoFieldType::Max as u8, 4);
}

// ---------------------------------------------------------------------------
// (a) set_field (cc:62-70): empty pattern -> no-op (gate cc:65-66); non-empty
// -> patterns/values stored + the mask bit set (cc:67-69).
// ---------------------------------------------------------------------------
#[test]
fn deviceinfo_row_set_field_gate_and_store() {
    let mut row = DeviceInfoRowFingerprint::new();

    // cc:65-66: empty pattern -> return (no store, no mask).
    row.set_field(DeviceInfoFieldType::Model, "", "LaserJet");
    assert_eq!(row.field_mask, 0, "empty-pattern gate leaves the mask");
    assert_eq!(row.patterns[1], "", "empty-pattern gate leaves patterns");
    assert_eq!(row.values[1], "", "empty-pattern gate leaves values");
    assert!(!row.has_field(DeviceInfoFieldType::Model));

    // cc:67-69: non-empty pattern -> store + mask bit.
    row.set_field(DeviceInfoFieldType::Model, "usb_MDL=", "LaserJet");
    assert_eq!(
        row.field_mask & DEVICEINFO_MASK_MODEL,
        DEVICEINFO_MASK_MODEL,
        "MODEL mask bit set (cc:69)"
    );
    assert_eq!(row.patterns[1], "usb_MDL=", "patterns[type] = pattern (cc:67)");
    assert_eq!(row.values[1], "LaserJet", "values[type] = value (cc:68)");

    // A second field ORs its own mask bit without clobbering the first.
    row.set_field(DeviceInfoFieldType::Manufacturer, "usb_MFG=", "HP");
    assert_eq!(
        row.field_mask,
        DEVICEINFO_MASK_MANUFACTURER | DEVICEINFO_MASK_MODEL,
        "mask bits OR across fields (cc:69)"
    );
    assert_eq!(row.patterns[0], "usb_MFG=");
    assert_eq!(row.values[0], "HP");

    // The re-derived ground UNIT_TEST cc:437-459 "get_rows_with_values"
    // expectation: values[MANUFACTURER]=="HP", values[MODEL]=="LaserJet".
    assert_eq!(row.values[0], "HP");
    assert_eq!(row.values[1], "LaserJet");
}

// ---------------------------------------------------------------------------
// (b) set_mac (cc:72-82): the getline(':')/stoul-base-16 fold.
//   3-byte "aa:bb:cc" -> [0xaa,0xbb,0xcc] + set; 4-byte "aa:bb:cc:dd" -> first
//   3 only (the i<3 cap IGNORES the 4th token, NOT an error); empty -> no-op.
//   Ground UNIT_TEST cc:529-551 "get_rows_mac_address" feeds "A4:83:E7".
// ---------------------------------------------------------------------------
#[test]
fn deviceinfo_row_set_mac_fold() {
    // empty -> no-op (cc:74-75), mac_addr_set stays false.
    let mut row = DeviceInfoRowFingerprint::new();
    row.set_mac("");
    assert!(!row.mac_addr_set, "empty-mac gate leaves the flag (cc:74-75)");
    assert_eq!(row.mac_addr, [0, 0, 0], "empty-mac gate leaves mac_addr");

    // 3-byte clean MAC (the ground UNIT_TEST cc:540 "A4:83:E7").
    row.set_mac("A4:83:E7");
    assert!(row.mac_addr_set, "mac_addr_set = true (cc:81)");
    assert_eq!(row.mac_addr, [0xA4, 0x83, 0xE7], "the stoul-base-16 fold");

    // lowercase + the 4-byte cap: the 4th token is IGNORED (i<3 stops the
    // write; the ground's `while (getline && i<3)` discards it).
    let mut row2 = DeviceInfoRowFingerprint::new();
    row2.set_mac("aa:bb:cc:dd");
    assert!(row2.mac_addr_set);
    assert_eq!(
        row2.mac_addr, [0xAA, 0xBB, 0xCC],
        "the i<3 cap keeps the first 3 bytes, the 4th is ignored (cc:79)"
    );

    // fewer than 3 tokens: a non-empty mac STILL sets the flag (cc:81 is
    // outside the loop) — e.g. a single hex token.
    let mut row3 = DeviceInfoRowFingerprint::new();
    row3.set_mac("ff");
    assert!(row3.mac_addr_set, "cc:81 sets the flag for any non-empty mac");
    assert_eq!(row3.mac_addr, [0xFF, 0, 0], "unwritten slots stay zero (h:69)");
}

// ---------------------------------------------------------------------------
// (c) has_field (h:74): (field_mask & MASK[type]) != 0.
// ---------------------------------------------------------------------------
#[test]
fn deviceinfo_row_has_field() {
    let mut row = DeviceInfoRowFingerprint::new();
    assert!(
        !row.has_field(DeviceInfoFieldType::Manufacturer),
        "fresh row has no field"
    );

    row.set_field(DeviceInfoFieldType::Manufacturer, "mfg=", "X");
    row.set_field(DeviceInfoFieldType::Model, "mdl=", "Y");
    row.set_field(DeviceInfoFieldType::Version, "os=", "Z");
    // The re-derived ground UNIT_TEST cc:553-576 "get_rows_field_mask":
    // mfg= + mdl= + os= -> field_mask == 0b1011, DEVICENAME absent.
    assert_eq!(row.field_mask, 0b1011, "the cc:575 field_mask expectation");
    assert!(row.has_field(DeviceInfoFieldType::Manufacturer));
    assert!(row.has_field(DeviceInfoFieldType::Model));
    assert!(row.has_field(DeviceInfoFieldType::Version));
    assert!(
        !row.has_field(DeviceInfoFieldType::DeviceName),
        "DEVICENAME never set (cc:574)"
    );

    // The Max sentinel folds to false (bounds-checked; unreachable in ground).
    assert!(!row.has_field(DeviceInfoFieldType::Max));
}

// ---------------------------------------------------------------------------
// (d)+(e) push (cc:124-143): INSERT-OR-GET keyed by service_type; the row
// carries the flattened fpid/fpuuid/fp_type; the four set_field legs; cpe ==
// prefix/version_value/postfix; set_mac. Re-derives the ground UNIT_TEST
// cc:410-435 "get_rows_basic", cc:461-489 "get_rows_multiple_same_protocol",
// cc:503-527 "get_rows_with_predefined_values", cc:529-551 "get_rows_mac_address".
// ---------------------------------------------------------------------------
#[test]
fn deviceinfo_fp_processor_push_insert_or_get() {
    let mut processor = DeviceInfoFpProcessor::default();
    assert!(processor.service_type_fps().is_empty(), "fresh container empty");
    assert!(!processor.has_pattern(), "has_pattern false (MPSE deferred)");

    // (d) the cc:410-435 fixture: airplay, manufacturer+model patterns only.
    let raw = DeviceInfoRawFingerprint {
        fpid: 100606,
        fp_type: 15,
        fpuuid: "680f888c-8f20-4fed-ad9b-c9875d206fcb".to_string(),
        service_type: "_airplay._tcp.local".to_string(),
        manufacturer_pattern: "manufacturer=".to_string(),
        model_pattern: "model=".to_string(),
        ..Default::default()
    };
    processor.push(&raw);

    // operator[] inserted ONE entry keyed by service_type (cc:126).
    let fps = processor.service_type_fps();
    assert_eq!(fps.len(), 1, "one entry keyed by service_type (cc:126)");
    let proto = fps.get("_airplay._tcp.local");
    assert!(proto.is_some(), "the entry is keyed by raw service_type");
    let proto = match proto {
        Some(p) => p,
        None => return,
    };
    assert_eq!(
        proto.service_type, "_airplay._tcp.local",
        "cc:127 service_type copy"
    );
    assert_eq!(proto.rows.len(), 1, "one row pushed (cc:142)");
    let row = &proto.rows[0];

    // The flattened base fields (cc:130-132).
    assert_eq!(row.fpid, 100606, "row.fpid (cc:130; UNIT_TEST cc:430)");
    assert_eq!(row.fp_type, 15, "row.fp_type (cc:132)");
    assert_eq!(
        row.fpuuid, "680f888c-8f20-4fed-ad9b-c9875d206fcb",
        "row.fpuuid (cc:131)"
    );

    // The four set_field legs (cc:133-136): two patterns set, two empty-gated.
    assert!(row.has_field(DeviceInfoFieldType::Manufacturer), "cc:133");
    assert!(row.has_field(DeviceInfoFieldType::Model), "cc:134");
    assert!(!row.has_field(DeviceInfoFieldType::DeviceName), "empty-gated");
    assert!(!row.has_field(DeviceInfoFieldType::Version), "empty-gated");
    assert_eq!(row.patterns[0], "manufacturer=", "cc:133 (UNIT_TEST cc:434)");
    assert_eq!(row.patterns[1], "model=", "cc:134 (UNIT_TEST cc:433)");
    assert_eq!(
        row.field_mask,
        DEVICEINFO_MASK_MANUFACTURER | DEVICEINFO_MASK_MODEL,
        "the two set masks"
    );

    // The cpe legs (cc:137-139): cpe_version == version_value (empty here).
    assert_eq!(row.cpe_prefix, "", "cc:137");
    assert_eq!(row.cpe_version, "", "cc:138 (== version_value)");
    assert_eq!(row.cpe_postfix, "", "cc:139");

    // set_mac (cc:140): empty mac_addr -> no-op.
    assert!(!row.mac_addr_set, "empty mac_addr -> set_mac no-op");

    // (e) push the SAME service_type twice -> rows grows to 2; operator[]
    // keeps the SAME proto_fp (the cc:461-489 "get_rows_multiple_same_protocol"
    // law: fpids 100601 then 100602 in one container entry).
    let raw2 = DeviceInfoRawFingerprint {
        fpid: 100607,
        fp_type: 15,
        fpuuid: "second-uuid".to_string(),
        service_type: "_airplay._tcp.local".to_string(),
        model_pattern: "model=".to_string(),
        ..Default::default()
    };
    processor.push(&raw2);
    let fps = processor.service_type_fps();
    assert_eq!(
        fps.len(),
        1,
        "operator[] reuses the entry — still ONE key (cc:126)"
    );
    let proto = match fps.get("_airplay._tcp.local") {
        Some(p) => p,
        None => {
            assert!(false, "the reused entry must be present");
            return;
        }
    };
    assert_eq!(proto.rows.len(), 2, "rows grew to 2 (cc:142 push_back)");
    assert_eq!(proto.rows[0].fpid, 100606, "first row stays");
    assert_eq!(proto.rows[1].fpid, 100607, "second row appended");
    assert_eq!(proto.rows[1].fpuuid, "second-uuid");
}

// push with the full field set + mac + cpe (re-derives cc:503-527
// "get_rows_with_predefined_values" + cc:529-551 "get_rows_mac_address" +
// cc:138 cpe_version==version_value).
#[test]
fn deviceinfo_fp_processor_push_full_fields() {
    let mut processor = DeviceInfoFpProcessor::default();
    let raw = DeviceInfoRawFingerprint {
        fpid: 100611,
        fp_type: 15,
        fpuuid: "google-cast-uuid".to_string(),
        service_type: "_googlecast._tcp.local".to_string(),
        model_pattern: "md=".to_string(),
        model: "Chromecast".to_string(),
        manufacturer_pattern: "fn=".to_string(),
        manufacturer: "Google".to_string(),
        devicename_pattern: "dn=".to_string(),
        devicename: "Living Room".to_string(),
        version_pattern: "vr=".to_string(),
        version_value: "2.1".to_string(),
        mac_addr: "A4:83:E7".to_string(),
        cpe_prefix: "prefix-".to_string(),
        cpe_postfix: "-postfix".to_string(),
        ..Default::default()
    };
    processor.push(&raw);

    let proto = match processor.service_type_fps().get("_googlecast._tcp.local")
    {
        Some(p) => p,
        None => {
            assert!(false, "the entry must be present");
            return;
        }
    };
    assert_eq!(proto.rows.len(), 1);
    let row = &proto.rows[0];

    // all four set_field legs (cc:133-136).
    assert_eq!(row.field_mask, 0b1111, "all four masks set");
    assert_eq!(row.patterns[0], "fn=");
    assert_eq!(row.values[0], "Google", "cc:133 value (UNIT_TEST cc:526)");
    assert_eq!(row.patterns[1], "md=");
    assert_eq!(row.values[1], "Chromecast", "cc:134 value (UNIT_TEST cc:524)");
    assert_eq!(row.patterns[2], "dn=", "cc:135");
    assert_eq!(row.values[2], "Living Room");
    assert_eq!(row.patterns[3], "vr=", "cc:136");
    assert_eq!(row.values[3], "2.1");

    // cpe legs (cc:137-139): cpe_version == version_value.
    assert_eq!(row.cpe_prefix, "prefix-");
    assert_eq!(row.cpe_version, "2.1", "cc:138 cpe_version == version_value");
    assert_eq!(row.cpe_postfix, "-postfix");

    // set_mac (cc:140) — the ground UNIT_TEST cc:540 "A4:83:E7" fold.
    assert!(row.mac_addr_set);
    assert_eq!(row.mac_addr, [0xA4, 0x83, 0xE7]);
}

// ---------------------------------------------------------------------------
// (f) the thread-local seat (cc:48 THREAD_LOCAL; cc:50-58 get/set) —
// round-trip + the per-thread law. Mirrors the C52 seat test
// (rna_fingerprint_tcp_parity_test.rs:565-603).
// ---------------------------------------------------------------------------
#[test]
fn deviceinfo_fp_processor_seat_round_trip() {
    // Fresh-thread default: the seat reads null (cc:48 nullptr init).
    let p0 = get_deviceinfo_fp_processor();
    assert!(p0.is_null(), "seat starts null (cc:48)");

    let mut processor = DeviceInfoFpProcessor::default();
    let raw = DeviceInfoRawFingerprint {
        fpid: 77,
        fpuuid: "seated".to_string(),
        service_type: "_seat._tcp.local".to_string(),
        model_pattern: "model=".to_string(),
        ..Default::default()
    };
    processor.push(&raw);
    set_deviceinfo_fp_processor(&mut processor as *mut DeviceInfoFpProcessor);

    // cc:50-53: get returns the seated processor.
    let seated = get_deviceinfo_fp_processor();
    assert!(!seated.is_null());
    // The seat holds the SAME object (pointer identity).
    assert_eq!(seated, &mut processor as *mut DeviceInfoFpProcessor);

    // Read THROUGH the seat (mirrors the ground UNIT_TEST cc:412-415).
    // SAFETY: the seat was just written with &mut processor which is alive
    // for the whole test body; the same-thread borrow is exclusive.
    let proc: &DeviceInfoFpProcessor = unsafe { &*seated };
    assert!(
        proc.service_type_fps().get("_seat._tcp.local").is_some(),
        "container readable through the seat"
    );
    if let Some(proto) = proc.service_type_fps().get("_seat._tcp.local") {
        assert_eq!(proto.rows.len(), 1, "the pushed row is reachable");
        if let Some(row) = proto.rows.first() {
            assert_eq!(row.fpid, 77, "seated fp fpid");
            assert_eq!(row.fpuuid, "seated", "seated fp fpuuid");
        }
    }

    // Per-thread law (cc:48 THREAD_LOCAL == thread_local,
    // main/snort_types.h:70-71): a fresh thread starts with a null seat.
    let joined = std::thread::spawn(|| get_deviceinfo_fp_processor().is_null()).join();
    assert!(matches!(joined, Ok(true)), "fresh thread seat is null");

    // set(null) clears the seat (the ground's set accepts any pointer).
    set_deviceinfo_fp_processor(std::ptr::null_mut());
    assert!(get_deviceinfo_fp_processor().is_null(), "seat cleared");
}