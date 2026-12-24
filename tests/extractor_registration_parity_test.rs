//! extractor_registration_parity_test — task 10 twin for the
//! network_inspectors/extractor registration face.
//! Ground:
//!   network_inspectors/extractor/extractor.cc
//!     406 L / 11075 B / md5 ba156010d6027e2a3b44c920fa196010
//!
//! Ground-reparse posture (the binder_parity_test.rs law): every expected
//! registration value is re-parsed from the ground cc at test time, then
//! compared against the landed EXTRACTOR_API record / bridge / load face.
//! House convention: the std-only MD5 block below is spliced verbatim from
//! tests/snort_ml_registration_parity_test.rs (the house-md5 law: no md5
//! crate, the twins carry their own helper).

use std::fs;

use snort3::file_api::file_inspect::{INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API};
use snort3::framework::base_api::{PlugType, PLUGIN_SO_RELOAD};
use snort3::framework::decode_data::PROTO_BIT__ANY_TYPE;
use snort3::managers::plugin_manager::PluginManager;
use snort3::network_inspectors::network_inspectors::load_network_inspectors;
use snort3::network_inspectors::extractor::extractor::{
    inspector_record_to_base_api, nin_extractor_api_refs, EXTRACTOR_API,
};
// EXTRACTOR_NAME/EXTRACTOR_HELP ride extractor.rs (extractor.h:36-:37;
// ground macros S_NAME/s_help) — imported, never hardcoded.
use snort3::network_inspectors::extractor::extractor::{EXTRACTOR_HELP, EXTRACTOR_NAME};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_extractor_lit() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/extractor/extractor.cc",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lines(path: &str) -> Vec<String> {
    fs::read_to_string(path)
        .expect("ground extractor cc must be readable")
        .lines()
        .map(|l| l.to_string())
        .collect()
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

/// Extract the `InspectApi <name> = { ... };` record block: from the
/// signature line through the first line that is exactly `};` (the inner
/// base brace closes with `},`, so the first `};` is the record's own
/// close). Ground extractor.cc:338-:364.
fn ground_record_block(lines: &[String], record_name: &str) -> String {
    let start = lines
        .iter()
        .position(|l| l.contains(&format!("InspectApi {}", record_name)))
        .expect("ground extractor record not found");
    let mut out = String::new();
    for l in &lines[start..] {
        out.push_str(l);
        out.push('\n');
        if l.trim() == "};" {
            return out;
        }
    }
    panic!("ground extractor record close not found");
}

// ---------------------------------------------------------------------
// Ground identity pin (bytes + lines + md5) for the extractor cc.
// ---------------------------------------------------------------------

#[test]
fn test_ground_cc_identity() {
    // extractor.cc: 406 L / 11075 B / md5 ba156010d6027e2a3b44c920fa196010
    let content = fs::read(ground_extractor_lit()).expect("Failed to read ground extractor cc");
    assert_eq!(content.len(), 11075, "Ground extractor cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(
        content_str.lines().count(),
        406,
        "Ground extractor cc line count mismatch"
    );
    assert_eq!(
        md5_hex(&content),
        "ba156010d6027e2a3b44c920fa196010",
        "Ground extractor cc md5 mismatch"
    );
}

// ---------------------------------------------------------------------
// Ground-reparse of the registration record (extractor.cc:338-:364) +
// the 2-element nin array with nullptr terminator (extractor.cc:369-:374)
// + the name/help macros (extractor.h:36-:37).
// ---------------------------------------------------------------------

#[test]
fn test_ground_record_reparse() {
    // --- RECORD (extractor.cc:338-:364) ---
    let lines = ground_lines(ground_extractor_lit());
    let block = ground_record_block(&lines, "extractor_api");

    // The disposition + proto faces (cc:352 IT_PASSIVE, cc:353
    // PROTO_BIT__ANY_TYPE — ANY_TYPE, NOT ANY_IP).
    assert!(
        block.contains("IT_PASSIVE"),
        "ground extractor record must carry IT_PASSIVE (cc:352)"
    );
    assert!(
        block.contains("PROTO_BIT__ANY_TYPE"),
        "ground extractor record must carry PROTO_BIT__ANY_TYPE (cc:353)"
    );
    assert!(
        !block.contains("PROTO_BIT__ANY_IP"),
        "ground extractor record must NOT carry PROTO_BIT__ANY_IP (cc:353 is ANY_TYPE)"
    );

    // The ctor/dtor slots are NON-NULL fn pointers (cc:360
    // extractor_ctor, cc:361 extractor_dtor).
    assert!(
        block.contains("extractor_ctor"),
        "ground extractor record ctor slot must be extractor_ctor (cc:360)"
    );
    assert!(
        block.contains("extractor_dtor"),
        "ground extractor record dtor slot must be extractor_dtor (cc:361)"
    );

    // The remaining eight fn-pointer seats are nullptr (cc:354 buffers,
    // cc:355 service, cc:356 pinit, cc:357 pterm, cc:358 tinit, cc:359
    // tterm, cc:362 ssn, cc:363 reset).
    let null_count = block.matches("nullptr").count();
    assert_eq!(
        null_count, 8,
        "ground extractor record must carry exactly 8 nullptr seats (cc:354-:359, cc:362-:363)"
    );

    // The features seat is PLUGIN_SO_RELOAD (cc:345); API_RESERVED must
    // NOT appear in the block.
    assert!(
        block.contains("PLUGIN_SO_RELOAD"),
        "ground extractor record features seat must be PLUGIN_SO_RELOAD (cc:345)"
    );
    assert!(
        !block.contains("API_RESERVED"),
        "ground extractor record must NOT carry API_RESERVED (cc:345 is PLUGIN_SO_RELOAD)"
    );

    // The name/help faces ride the S_NAME/s_help macros (cc:347-:348).
    assert!(
        block.contains("S_NAME"),
        "ground extractor record name seat must be S_NAME (cc:347)"
    );
    assert!(
        block.contains("s_help"),
        "ground extractor record help seat must be s_help (cc:348)"
    );

    // The name/help macro definitions ride extractor.h:36-:37.
    let header_path = format!(
        "{}/src/network_inspectors/extractor/extractor.h",
        ground_base()
    );
    let header = fs::read_to_string(&header_path).expect("ground extractor.h must be readable");
    assert!(
        header.contains("#define S_NAME \"extractor\""),
        "ground extractor.h:36 must define S_NAME \"extractor\""
    );
    assert!(
        header.contains("#define s_help \"extracts protocol specific data\""),
        "ground extractor.h:37 must define s_help \"extracts protocol specific data\""
    );

    // cc:369-:374 `const BaseApi* nin_extractor[] = { &extractor_api.base, nullptr };`
    // — a 2-element array WITH the nullptr terminator (the non-BUILDING_SO arm).
    assert!(
        lines
            .iter()
            .any(|l| l.contains("const BaseApi* nin_extractor[]")),
        "ground must carry the cc:369 nin_extractor array (non-BUILDING_SO arm)"
    );
}

// ---------------------------------------------------------------------
// Task 10 — the nin_extractor registration proof
// (network_inspectors.cc:62 `PluginManager::load_plugins(nin_extractor);`;
// ground extractor.cc:338-:364 `static InspectApi extractor_api = {...};` +
// cc:369-:374 `const BaseApi* nin_extractor[] = { &extractor_api.base, nullptr };`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_extractor_registration() {
    // The load face: ONE real head (the cc:372 &extractor_api.base entry);
    // the cc:373 nullptr terminator rides the slice length (the 19p posture).
    let refs = nin_extractor_api_refs();
    assert_eq!(
        refs.len(),
        1,
        "the load face carries the ONE real head (cc:372)"
    );
    assert_eq!(
        refs[0].name,
        Some(EXTRACTOR_NAME),
        "load head must be the extractor_api base name (cc:372 / cc:347)"
    );

    // Const-eval parity: the bridge of EXTRACTOR_API equals the storage head.
    let head = inspector_record_to_base_api(&EXTRACTOR_API);
    assert_eq!(
        head.plugin_type,
        PlugType::PtInspector,
        "head must be PtInspector (cc:341)"
    );
    assert_eq!(
        head.size,
        PROBE_SIZEOF_INSPECT_API as u32,
        "head size must be the 152 probe pin (cc:342)"
    );
    assert_eq!(
        head.api_version, INSAPI_VERSION,
        "api_version must ride INSAPI_VERSION (cc:343)"
    );
    assert_eq!(
        head.features, PLUGIN_SO_RELOAD,
        "features must be PLUGIN_SO_RELOAD (cc:345 — NOT API_RESERVED)"
    );
    assert_eq!(
        head.options, None,
        "options seat maps API_OPTIONS=0 to None (cc:346)"
    );
    assert_eq!(
        head.name,
        Some(EXTRACTOR_NAME),
        "name must be EXTRACTOR_NAME (cc:347 / extractor.h:36 S_NAME)"
    );
    assert_eq!(
        head.help,
        Some(EXTRACTOR_HELP),
        "help must be EXTRACTOR_HELP (cc:348 / extractor.h:37 s_help)"
    );
    assert_eq!(
        EXTRACTOR_API.proto_bits, PROTO_BIT__ANY_TYPE,
        "record proto_bits must be PROTO_BIT__ANY_TYPE (cc:353 — NOT ANY_IP)"
    );
    assert!(EXTRACTOR_API.ctor && EXTRACTOR_API.dtor, "ctor/dtor seats ride true (cc:360-:361)");
    assert!(
        !EXTRACTOR_API.ssn && !EXTRACTOR_API.reset,
        "ssn/reset seats ride false (cc:362-:363)"
    );

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_extractor head (network_inspectors.cc:62), the single cc:372
    // `&extractor_api.base` entry resolves under its EXTRACTOR_NAME key
    // (extractor.rs; the constant is imported, not hardcoded). The
    // load_set must exist for the walk to land (register_plugin null-guards
    // the plug map, plugin_manager.rs:932-:935); PluginManager::init()
    // creates the thread-local PlugSet (the same posture as the snort_ml twin).
    PluginManager::init();
    load_network_inspectors();

    // cc:372 `&extractor_api.base` — the extractor head registered.
    let ext = PluginManager::get_plugin(EXTRACTOR_NAME);
    assert!(
        !ext.is_null(),
        "get_plugin(EXTRACTOR_NAME) must resolve non-null after load_network_inspectors (cc:372 / network_inspectors.cc:62)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the extractor_api base prefix (base_api.h:74-:86;
    // cc:340-:351), so the stored seat carries PtInspector + the
    // EXTRACTOR_NAME/EXTRACTOR_HELP slots.
    let api = PluginManager::get_api(EXTRACTOR_NAME);
    assert!(
        !api.is_null(),
        "the stored extractor api seat must round-trip"
    );
    unsafe {
        assert_eq!(
            (*api).name,
            Some(EXTRACTOR_NAME),
            "stored api name must be EXTRACTOR_NAME"
        );
        assert_eq!(
            (*api).plugin_type,
            PlugType::PtInspector,
            "stored api type must be PtInspector (cc:341)"
        );
        assert_eq!(
            (*api).help,
            Some(EXTRACTOR_HELP),
            "stored api help must be EXTRACTOR_HELP (cc:348)"
        );
        assert_eq!(
            (*api).features, PLUGIN_SO_RELOAD,
            "stored api features must be PLUGIN_SO_RELOAD (cc:345)"
        );
    }
}
