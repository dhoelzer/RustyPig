//! snort_ml_registration_parity_test — task 9 twin for the
//! network_inspectors/snort_ml registration faces (BOTH inspectors).
//! Ground:
//!   network_inspectors/snort_ml/snort_ml_engine.cc
//!     428 L / 10978 B / md5 0d19d04961eb456c8a7f203c09ff478f
//!   network_inspectors/snort_ml/snort_ml_inspector.cc
//!     306 L / 8708 B / md5 30e1fa7adc6b68f151b7c7a4ceac6101
//!
//! Ground-reparse posture (the binder_parity_test.rs law): every expected
//! registration value is re-parsed from the ground cc at test time, then
//! compared against the landed SNORT_ML_ENGINE_API / SNORT_ML_API records /
//! bridges / load faces. House convention: the std-only MD5 block below is
//! spliced verbatim from tests/reputation_registration_parity_test.rs (the
//! house-md5 law: no md5 crate, the twins carry their own helper).

use std::fs;

use snort3::file_api::file_inspect::{INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API};
use snort3::framework::base_api::{PlugType, PLUGIN_SO_RELOAD};
use snort3::framework::decode_data::{PROTO_BIT__ANY_IP, PROTO_BIT__NONE};
use snort3::managers::plugin_manager::PluginManager;
use snort3::network_inspectors::network_inspectors::load_network_inspectors;
use snort3::network_inspectors::snort_ml::snort_ml_engine::{
    inspector_record_to_base_api as engine_record_to_base_api, nin_snort_ml_engine_api_refs,
    SNORT_ML_ENGINE_API,
};
use snort3::network_inspectors::snort_ml::snort_ml_inspector::{
    inspector_record_to_base_api as inspector_record_to_base_api, nin_snort_ml_api_refs,
    SNORT_ML_API,
};
// SNORT_ML_ENGINE_NAME/SNORT_ML_ENGINE_HELP ride snort_ml_module.rs
// (snort_ml_engine.h:37-:38); SNORT_ML_NAME/SNORT_ML_HELP ride
// snort_ml_module.rs:45/:47 (snort_ml_module.h:31-:32) — imported, never
// hardcoded.
use snort3::network_inspectors::snort_ml::snort_ml_module::{
    SNORT_ML_ENGINE_HELP, SNORT_ML_ENGINE_NAME, SNORT_ML_HELP, SNORT_ML_NAME,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_engine_lit() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/snort_ml/snort_ml_engine.cc",
            ground_base()
        )
    })
    .as_str()
}

fn ground_inspector_lit() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/snort_ml/snort_ml_inspector.cc",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lines(path: &str) -> Vec<String> {
    fs::read_to_string(path)
        .expect("ground snort_ml cc must be readable")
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

/// Extract the `const InspectApi <name> = { ... };` record block: from the
/// signature line through the first line that is exactly `};` (the inner
/// base brace closes with `},`, so the first `};` is the record's own
/// close). Engine ground: cc:375-:401; inspector ground: cc:270-:296.
fn ground_record_block(lines: &[String], record_name: &str) -> String {
    let start = lines
        .iter()
        .position(|l| l.contains(&format!("const InspectApi {}", record_name)))
        .expect("ground snort_ml record not found");
    let mut out = String::new();
    for l in &lines[start..] {
        out.push_str(l);
        out.push('\n');
        if l.trim() == "};" {
            return out;
        }
    }
    panic!("ground snort_ml record close not found");
}

// ---------------------------------------------------------------------
// Ground identity pins (bytes + lines + md5) for BOTH cc files.
// ---------------------------------------------------------------------

#[test]
fn test_ground_cc_identity() {
    // snort_ml_engine.cc: 428 L / 10978 B / md5 0d19d04961eb456c8a7f203c09ff478f
    let content = fs::read(ground_engine_lit()).expect("Failed to read ground engine cc");
    assert_eq!(content.len(), 10978, "Ground engine cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(
        content_str.lines().count(),
        428,
        "Ground engine cc line count mismatch"
    );
    assert_eq!(
        md5_hex(&content),
        "0d19d04961eb456c8a7f203c09ff478f",
        "Ground engine cc md5 mismatch"
    );

    // snort_ml_inspector.cc: 306 L / 8708 B / md5 30e1fa7adc6b68f151b7c7a4ceac6101
    let content = fs::read(ground_inspector_lit()).expect("Failed to read ground inspector cc");
    assert_eq!(content.len(), 8708, "Ground inspector cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(
        content_str.lines().count(),
        306,
        "Ground inspector cc line count mismatch"
    );
    assert_eq!(
        md5_hex(&content),
        "30e1fa7adc6b68f151b7c7a4ceac6101",
        "Ground inspector cc md5 mismatch"
    );
}

// ---------------------------------------------------------------------
// Ground-reparse of BOTH registration records (engine cc:375-:401,
// inspector cc:270-:296) + the 2-element nin arrays with nullptr
// terminators (engine cc:406-:411, inspector cc:301-:306).
// ---------------------------------------------------------------------

#[test]
fn test_ground_record_reparse() {
    // --- ENGINE record (snort_ml_engine.cc:375-:401) ---
    let lines = ground_lines(ground_engine_lit());
    let block = ground_record_block(&lines, "snort_ml_engine_api");

    // The disposition + proto faces (cc:389 IT_PASSIVE, cc:390
    // PROTO_BIT__NONE — NONE, not ANY_IP: the engine is config-only).
    assert!(
        block.contains("IT_PASSIVE"),
        "ground engine record must carry IT_PASSIVE (cc:389)"
    );
    assert!(
        block.contains("PROTO_BIT__NONE"),
        "ground engine record must carry PROTO_BIT__NONE (cc:390)"
    );
    assert!(
        !block.contains("PROTO_BIT__ANY_IP"),
        "ground engine record must NOT carry PROTO_BIT__ANY_IP (cc:390 is NONE)"
    );

    // The ctor/dtor slots are NON-NULL fn pointers (cc:397
    // snort_ml_engine_ctor, cc:398 snort_ml_engine_dtor).
    assert!(
        block.contains("snort_ml_engine_ctor"),
        "ground engine record ctor slot must be snort_ml_engine_ctor (cc:397)"
    );
    assert!(
        block.contains("snort_ml_engine_dtor"),
        "ground engine record dtor slot must be snort_ml_engine_dtor (cc:398)"
    );

    // The remaining eight fn-pointer seats are nullptr (cc:391 buffers,
    // cc:392 service, cc:393 pinit, cc:394 pterm, cc:395 tinit, cc:396
    // tterm, cc:399 ssn, cc:400 reset).
    let null_count = block.matches("nullptr").count();
    assert_eq!(
        null_count, 8,
        "ground engine record must carry exactly 8 nullptr seats (cc:391-:396, cc:399-:400)"
    );

    // The features seat is PLUGIN_SO_RELOAD (cc:382) — the wrinkle vs the
    // API_RESERVED records; API_RESERVED must NOT appear in the block.
    assert!(
        block.contains("PLUGIN_SO_RELOAD"),
        "ground engine record features seat must be PLUGIN_SO_RELOAD (cc:382)"
    );
    assert!(
        !block.contains("API_RESERVED"),
        "ground engine record must NOT carry API_RESERVED (cc:382 is PLUGIN_SO_RELOAD)"
    );

    // The name/help faces ride the SNORT_ML_ENGINE_NAME/SNORT_ML_ENGINE_HELP
    // macros (cc:384-:385).
    assert!(
        block.contains("SNORT_ML_ENGINE_NAME"),
        "ground engine record name seat must be SNORT_ML_ENGINE_NAME (cc:384)"
    );
    assert!(
        block.contains("SNORT_ML_ENGINE_HELP"),
        "ground engine record help seat must be SNORT_ML_ENGINE_HELP (cc:385)"
    );

    // cc:406-:411 `const BaseApi* nin_snort_ml_engine[] = { &snort_ml_engine_api.base, nullptr };`
    // — a 2-element array WITH the nullptr terminator (the non-BUILDING_SO arm).
    assert!(
        lines
            .iter()
            .any(|l| l.contains("const BaseApi* nin_snort_ml_engine[]")),
        "ground must carry the cc:406 nin_snort_ml_engine array (non-BUILDING_SO arm)"
    );

    // --- INSPECTOR record (snort_ml_inspector.cc:270-:296) ---
    let lines = ground_lines(ground_inspector_lit());
    let block = ground_record_block(&lines, "snort_ml_api");

    // The disposition + proto faces (cc:284 IT_PASSIVE, cc:285
    // PROTO_BIT__ANY_IP).
    assert!(
        block.contains("IT_PASSIVE"),
        "ground inspector record must carry IT_PASSIVE (cc:284)"
    );
    assert!(
        block.contains("PROTO_BIT__ANY_IP"),
        "ground inspector record must carry PROTO_BIT__ANY_IP (cc:285)"
    );

    // The ctor/dtor slots are NON-NULL fn pointers (cc:292 snort_ml_ctor,
    // cc:293 snort_ml_dtor).
    assert!(
        block.contains("snort_ml_ctor"),
        "ground inspector record ctor slot must be snort_ml_ctor (cc:292)"
    );
    assert!(
        block.contains("snort_ml_dtor"),
        "ground inspector record dtor slot must be snort_ml_dtor (cc:293)"
    );

    // The remaining eight fn-pointer seats are nullptr (cc:286 buffers,
    // cc:287 service, cc:288 pinit, cc:289 pterm, cc:290 tinit, cc:291
    // tterm, cc:294 ssn, cc:295 reset).
    let null_count = block.matches("nullptr").count();
    assert_eq!(
        null_count, 8,
        "ground inspector record must carry exactly 8 nullptr seats (cc:286-:291, cc:294-:295)"
    );

    // The features seat is PLUGIN_SO_RELOAD (cc:277); API_RESERVED must
    // NOT appear in the block.
    assert!(
        block.contains("PLUGIN_SO_RELOAD"),
        "ground inspector record features seat must be PLUGIN_SO_RELOAD (cc:277)"
    );
    assert!(
        !block.contains("API_RESERVED"),
        "ground inspector record must NOT carry API_RESERVED (cc:277 is PLUGIN_SO_RELOAD)"
    );

    // The name/help faces ride the SNORT_ML_NAME/SNORT_ML_HELP macros
    // (cc:279-:280).
    assert!(
        block.contains("SNORT_ML_NAME"),
        "ground inspector record name seat must be SNORT_ML_NAME (cc:279)"
    );
    assert!(
        block.contains("SNORT_ML_HELP"),
        "ground inspector record help seat must be SNORT_ML_HELP (cc:280)"
    );

    // cc:301-:306 `const BaseApi* nin_snort_ml[] = { &snort_ml_api.base, nullptr };`
    // — a 2-element array WITH the nullptr terminator (the non-BUILDING_SO arm).
    assert!(
        lines
            .iter()
            .any(|l| l.contains("const BaseApi* nin_snort_ml[]")),
        "ground must carry the cc:301 nin_snort_ml array (non-BUILDING_SO arm)"
    );
}

// ---------------------------------------------------------------------
// Task 9 — the nin_snort_ml_engine registration proof
// (network_inspectors.cc:67-:68 the
// `#if defined(HAVE_LIBML) || defined(USE_LIBML_MOCK)` gate's first leg,
// `PluginManager::load_plugins(nin_snort_ml_engine);`; ground
// snort_ml_engine.cc:375-:401 `const InspectApi snort_ml_engine_api = {...};`
// + cc:406-:411 `const BaseApi* nin_snort_ml_engine[] = { &snort_ml_engine_api.base, nullptr };`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_snort_ml_engine_registration() {
    // The load face: ONE real head (the cc:409 &snort_ml_engine_api.base
    // entry); the cc:410 nullptr terminator rides the slice length (the
    // 19p posture).
    let refs = nin_snort_ml_engine_api_refs();
    assert_eq!(
        refs.len(),
        1,
        "the load face carries the ONE real head (cc:409)"
    );
    assert_eq!(
        refs[0].name,
        Some(SNORT_ML_ENGINE_NAME),
        "load head must be the snort_ml_engine_api base name (cc:409 / cc:384)"
    );

    // Const-eval parity: the bridge of SNORT_ML_ENGINE_API equals the storage head.
    let head = engine_record_to_base_api(&SNORT_ML_ENGINE_API);
    assert_eq!(
        head.plugin_type,
        PlugType::PtInspector,
        "head must be PtInspector (cc:378)"
    );
    assert_eq!(
        head.size,
        PROBE_SIZEOF_INSPECT_API as u32,
        "head size must be the 152 probe pin (cc:379)"
    );
    assert_eq!(
        head.api_version, INSAPI_VERSION,
        "api_version must ride INSAPI_VERSION (cc:380)"
    );
    assert_eq!(
        head.features, PLUGIN_SO_RELOAD,
        "features must be PLUGIN_SO_RELOAD (cc:382 — NOT API_RESERVED)"
    );
    assert_eq!(
        head.options, None,
        "options seat maps API_OPTIONS=0 to None (cc:383)"
    );
    assert_eq!(
        head.name,
        Some(SNORT_ML_ENGINE_NAME),
        "name must be SNORT_ML_ENGINE_NAME (cc:384)"
    );
    assert_eq!(
        head.help,
        Some(SNORT_ML_ENGINE_HELP),
        "help must be SNORT_ML_ENGINE_HELP (cc:385)"
    );
    assert_eq!(
        SNORT_ML_ENGINE_API.proto_bits, PROTO_BIT__NONE,
        "record proto_bits must be PROTO_BIT__NONE (cc:390 — the engine is config-only)"
    );
    assert!(SNORT_ML_ENGINE_API.ctor && SNORT_ML_ENGINE_API.dtor, "ctor/dtor seats ride true (cc:397-:398)");
    assert!(
        !SNORT_ML_ENGINE_API.ssn && !SNORT_ML_ENGINE_API.reset,
        "ssn/reset seats ride false (cc:399-:400)"
    );

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_snort_ml_engine head (network_inspectors.cc:68, under the cc:67
    // HAVE_LIBML/USE_LIBML_MOCK gate posture), the single cc:409
    // `&snort_ml_engine_api.base` entry resolves under its
    // SNORT_ML_ENGINE_NAME key (snort_ml_module.rs; the constant is
    // imported, not hardcoded). The load_set must exist for the walk to
    // land (register_plugin null-guards the plug map,
    // plugin_manager.rs:932-:935); PluginManager::init() creates the
    // thread-local PlugSet (the same posture as the reputation twin).
    PluginManager::init();
    load_network_inspectors();

    // cc:409 `&snort_ml_engine_api.base` — the engine head registered.
    let eng = PluginManager::get_plugin(SNORT_ML_ENGINE_NAME);
    assert!(
        !eng.is_null(),
        "get_plugin(SNORT_ML_ENGINE_NAME) must resolve non-null after load_network_inspectors (cc:409 / network_inspectors.cc:68)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the snort_ml_engine_api base prefix (base_api.h:74-:86;
    // cc:377-:388), so the stored seat carries PtInspector + the
    // SNORT_ML_ENGINE_NAME/SNORT_ML_ENGINE_HELP slots.
    let api = PluginManager::get_api(SNORT_ML_ENGINE_NAME);
    assert!(
        !api.is_null(),
        "the stored engine api seat must round-trip"
    );
    unsafe {
        assert_eq!(
            (*api).name,
            Some(SNORT_ML_ENGINE_NAME),
            "stored api name must be SNORT_ML_ENGINE_NAME"
        );
        assert_eq!(
            (*api).plugin_type,
            PlugType::PtInspector,
            "stored api type must be PtInspector (cc:378)"
        );
        assert_eq!(
            (*api).help,
            Some(SNORT_ML_ENGINE_HELP),
            "stored api help must be SNORT_ML_ENGINE_HELP (cc:385)"
        );
        assert_eq!(
            (*api).features, PLUGIN_SO_RELOAD,
            "stored api features must be PLUGIN_SO_RELOAD (cc:382)"
        );
    }
}

// ---------------------------------------------------------------------
// Task 9 — the nin_snort_ml registration proof
// (network_inspectors.cc:67-:69 the
// `#if defined(HAVE_LIBML) || defined(USE_LIBML_MOCK)` gate's second leg,
// `PluginManager::load_plugins(nin_snort_ml);`; ground
// snort_ml_inspector.cc:270-:296 `const InspectApi snort_ml_api = {...};` +
// cc:301-:306 `const BaseApi* nin_snort_ml[] = { &snort_ml_api.base, nullptr };`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_snort_ml_registration() {
    // The load face: ONE real head (the cc:304 &snort_ml_api.base entry);
    // the cc:305 nullptr terminator rides the slice length (the 19p posture).
    let refs = nin_snort_ml_api_refs();
    assert_eq!(
        refs.len(),
        1,
        "the load face carries the ONE real head (cc:304)"
    );
    assert_eq!(
        refs[0].name,
        Some(SNORT_ML_NAME),
        "load head must be the snort_ml_api base name (cc:304 / cc:279)"
    );

    // Const-eval parity: the bridge of SNORT_ML_API equals the storage head.
    let head = inspector_record_to_base_api(&SNORT_ML_API);
    assert_eq!(
        head.plugin_type,
        PlugType::PtInspector,
        "head must be PtInspector (cc:273)"
    );
    assert_eq!(
        head.size,
        PROBE_SIZEOF_INSPECT_API as u32,
        "head size must be the 152 probe pin (cc:274)"
    );
    assert_eq!(
        head.api_version, INSAPI_VERSION,
        "api_version must ride INSAPI_VERSION (cc:275)"
    );
    assert_eq!(
        head.features, PLUGIN_SO_RELOAD,
        "features must be PLUGIN_SO_RELOAD (cc:277 — NOT API_RESERVED)"
    );
    assert_eq!(
        head.options, None,
        "options seat maps API_OPTIONS=0 to None (cc:278)"
    );
    assert_eq!(
        head.name,
        Some(SNORT_ML_NAME),
        "name must be SNORT_ML_NAME (cc:279)"
    );
    assert_eq!(
        head.help,
        Some(SNORT_ML_HELP),
        "help must be SNORT_ML_HELP (cc:280)"
    );
    assert_eq!(
        SNORT_ML_API.proto_bits, PROTO_BIT__ANY_IP,
        "record proto_bits must be PROTO_BIT__ANY_IP (cc:285)"
    );
    assert!(SNORT_ML_API.ctor && SNORT_ML_API.dtor, "ctor/dtor seats ride true (cc:292-:293)");
    assert!(
        !SNORT_ML_API.ssn && !SNORT_ML_API.reset,
        "ssn/reset seats ride false (cc:294-:295)"
    );

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_snort_ml head (network_inspectors.cc:69, under the cc:67
    // HAVE_LIBML/USE_LIBML_MOCK gate posture, engine first at cc:68), the
    // single cc:304 `&snort_ml_api.base` entry resolves under its
    // SNORT_ML_NAME key (snort_ml_module.rs:45; the constant is imported,
    // not hardcoded).
    PluginManager::init();
    load_network_inspectors();

    // cc:304 `&snort_ml_api.base` — the inspector head registered.
    let insp = PluginManager::get_plugin(SNORT_ML_NAME);
    assert!(
        !insp.is_null(),
        "get_plugin(SNORT_ML_NAME) must resolve non-null after load_network_inspectors (cc:304 / network_inspectors.cc:69)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the snort_ml_api base prefix (base_api.h:74-:86;
    // cc:272-:283), so the stored seat carries PtInspector + the
    // SNORT_ML_NAME/SNORT_ML_HELP slots.
    let api = PluginManager::get_api(SNORT_ML_NAME);
    assert!(
        !api.is_null(),
        "the stored snort_ml api seat must round-trip"
    );
    unsafe {
        assert_eq!(
            (*api).name,
            Some(SNORT_ML_NAME),
            "stored api name must be SNORT_ML_NAME"
        );
        assert_eq!(
            (*api).plugin_type,
            PlugType::PtInspector,
            "stored api type must be PtInspector (cc:273)"
        );
        assert_eq!(
            (*api).help,
            Some(SNORT_ML_HELP),
            "stored api help must be SNORT_ML_HELP (cc:280)"
        );
        assert_eq!(
            (*api).features, PLUGIN_SO_RELOAD,
            "stored api features must be PLUGIN_SO_RELOAD (cc:277)"
        );
    }
}
