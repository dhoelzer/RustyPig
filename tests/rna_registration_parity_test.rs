//! rna_registration_parity_test — task 11 twin for the
//! network_inspectors/rna registration face.
//! Ground:
//!   network_inspectors/rna/rna_inspector.cc
//!     385 L / 12560 B / md5 798d58270586a65a5221e2c65a34cf30
//!
//! Ground-reparse posture (the binder_parity_test.rs law): every expected
//! registration value is re-parsed from the ground cc at test time, then
//! compared against the landed RNA_INSPECTOR_API record / bridge / load
//! face. House convention: the std-only MD5 block below is spliced
//! verbatim from tests/snort_ml_registration_parity_test.rs (the house-md5
//! law: no md5 crate, the twins carry their own helper).

use std::fs;

use snort3::file_api::file_inspect::{INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API};
use snort3::framework::base_api::{PlugType, PLUGIN_SO_RELOAD};
use snort3::framework::decode_data::PROTO_BIT__ETH;
use snort3::framework::inspector::InspectorType;
use snort3::managers::plugin_manager::PluginManager;
use snort3::network_inspectors::network_inspectors::load_network_inspectors;
use snort3::network_inspectors::rna::rna_inspector::{
    inspector_record_to_base_api, nin_rna_api_refs, RNA_INSPECTOR_API,
};
// RNA_NAME/RNA_HELP ride rna_inspector.rs (rna_name.h:24-:25; ground
// macros RNA_NAME/RNA_HELP) — imported, never hardcoded.
use snort3::network_inspectors::rna::rna_inspector::{RNA_HELP, RNA_NAME};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_rna_lit() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_inspector.cc",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lines(path: &str) -> Vec<String> {
    fs::read_to_string(path)
        .expect("ground rna cc must be readable")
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

/// Extract the `InspectApi <name> = ... { ... };` record block: from the
/// signature line through the first line that is exactly `};` (the inner
/// base brace closes with `},`, so the first `};` is the record's own
/// close). Ground rna_inspector.cc:318-:344.
fn ground_record_block(lines: &[String], record_name: &str) -> String {
    let start = lines
        .iter()
        .position(|l| l.contains(&format!("InspectApi {}", record_name)))
        .expect("ground rna record not found");
    let mut out = String::new();
    for l in &lines[start..] {
        out.push_str(l);
        out.push('\n');
        if l.trim() == "};" {
            return out;
        }
    }
    panic!("ground rna record close not found");
}

// ---------------------------------------------------------------------
// Ground identity pin (bytes + lines + md5) for the rna cc.
// ---------------------------------------------------------------------

#[test]
fn test_ground_cc_identity() {
    // rna_inspector.cc: 385 L / 12560 B / md5 798d58270586a65a5221e2c65a34cf30
    let content = fs::read(ground_rna_lit()).expect("Failed to read ground rna cc");
    assert_eq!(content.len(), 12560, "Ground rna cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(
        content_str.lines().count(),
        385,
        "Ground rna cc line count mismatch"
    );
    assert_eq!(
        md5_hex(&content),
        "798d58270586a65a5221e2c65a34cf30",
        "Ground rna cc md5 mismatch"
    );
}

// ---------------------------------------------------------------------
// Ground-reparse of the registration record (rna_inspector.cc:318-:344) +
// the 2-element nin array with nullptr terminator (rna_inspector.cc:346-:355)
// + the name/help macros (rna_name.h:24-:25).
// ---------------------------------------------------------------------

#[test]
fn test_ground_record_reparse() {
    // --- RECORD (rna_inspector.cc:318-:344) ---
    let lines = ground_lines(ground_rna_lit());
    let block = ground_record_block(&lines, "rna_inspector_api");

    // The disposition + proto faces (cc:332 IT_CONTROL, cc:333
    // PROTO_BIT__ETH — ETH, NOT ANY_IP).
    assert!(
        block.contains("IT_CONTROL"),
        "ground rna record must carry IT_CONTROL (cc:332 — NOT IT_PASSIVE)"
    );
    assert!(
        !block.contains("IT_PASSIVE"),
        "ground rna record must NOT carry IT_PASSIVE (cc:332 is IT_CONTROL)"
    );
    assert!(
        block.contains("PROTO_BIT__ETH"),
        "ground rna record must carry PROTO_BIT__ETH (cc:333)"
    );
    assert!(
        !block.contains("PROTO_BIT__ANY_IP"),
        "ground rna record must NOT carry PROTO_BIT__ANY_IP (cc:333 is ETH)"
    );

    // The features seat is PLUGIN_SO_RELOAD (cc:325); API_RESERVED must
    // NOT appear in the block.
    assert!(
        block.contains("PLUGIN_SO_RELOAD"),
        "ground rna record features seat must be PLUGIN_SO_RELOAD (cc:325)"
    );
    assert!(
        !block.contains("API_RESERVED"),
        "ground rna record must NOT carry API_RESERVED (cc:325 is PLUGIN_SO_RELOAD)"
    );

    // The pinit/pterm slots are NON-NULL fn pointers (cc:336
    // rna_inspector_pinit, cc:337 rna_inspector_pterm) — rna is the ONE
    // inspector that registers global init/cleanup.
    assert!(
        block.contains("rna_inspector_pinit"),
        "ground rna record pinit slot must be rna_inspector_pinit (cc:336 — NON-NULL)"
    );
    assert!(
        block.contains("rna_inspector_pterm"),
        "ground rna record pterm slot must be rna_inspector_pterm (cc:337 — NON-NULL)"
    );

    // The ctor/dtor slots are NON-NULL fn pointers (cc:340
    // rna_inspector_ctor, cc:341 rna_inspector_dtor).
    assert!(
        block.contains("rna_inspector_ctor"),
        "ground rna record ctor slot must be rna_inspector_ctor (cc:340)"
    );
    assert!(
        block.contains("rna_inspector_dtor"),
        "ground rna record dtor slot must be rna_inspector_dtor (cc:341)"
    );

    // The remaining six fn-pointer seats are nullptr (cc:334 buffers,
    // cc:335 service, cc:338 pre-config tinit, cc:339 pre-config tterm,
    // cc:342 ssn, cc:343 reset) — verified against the ground text read
    // at test time.
    let null_count = block.matches("nullptr").count();
    assert_eq!(
        null_count, 6,
        "ground rna record must carry exactly 6 nullptr seats (cc:334-:335, cc:338-:339, cc:342-:343)"
    );

    // The name/help faces ride the RNA_NAME/RNA_HELP macros (cc:327-:328).
    assert!(
        block.contains("RNA_NAME"),
        "ground rna record name seat must be RNA_NAME (cc:327)"
    );
    assert!(
        block.contains("RNA_HELP"),
        "ground rna record help seat must be RNA_HELP (cc:328)"
    );

    // The name/help macro definitions ride rna_name.h:24-:25.
    let name_header_path = format!("{}/src/network_inspectors/rna/rna_name.h", ground_base());
    let name_header =
        fs::read_to_string(&name_header_path).expect("ground rna_name.h must be readable");
    assert!(
        name_header.contains("#define RNA_NAME \"rna\""),
        "ground rna_name.h:24 must define RNA_NAME \"rna\""
    );
    assert!(
        name_header.contains(
            "#define RNA_HELP \"Real-time network awareness and OS fingerprinting (experimental)\""
        ),
        "ground rna_name.h:25 must define RNA_HELP"
    );

    // cc:346-:355 `const BaseApi* nin_rna[] = { &rna_inspector_api.base, nullptr };`
    // — a 2-element array WITH the nullptr terminator (the non-BUILDING_SO arm).
    assert!(
        lines
            .iter()
            .any(|l| l.contains("const BaseApi* nin_rna[]")),
        "ground must carry the cc:349 nin_rna array (non-BUILDING_SO arm)"
    );
}

// ---------------------------------------------------------------------
// Task 11 — the nin_rna registration proof
// (network_inspectors.cc:65 `PluginManager::load_plugins(nin_rna);`;
// ground rna_inspector.cc:318-:344 `static const InspectApi rna_inspector_api
// = {...};` + cc:346-:355 `const BaseApi* nin_rna[] = { &rna_inspector_api.base,
// nullptr };`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_rna_registration() {
    // The load face: ONE real head (the cc:352 &rna_inspector_api.base entry);
    // the cc:353 nullptr terminator rides the slice length (the 19p posture).
    let refs = nin_rna_api_refs();
    assert_eq!(
        refs.len(),
        1,
        "the load face carries the ONE real head (cc:352)"
    );
    assert_eq!(
        refs[0].name,
        Some(RNA_NAME),
        "load head must be the rna_inspector_api base name (cc:352 / cc:327)"
    );

    // Const-eval parity: the bridge of RNA_INSPECTOR_API equals the storage head.
    let head = inspector_record_to_base_api(&RNA_INSPECTOR_API);
    assert_eq!(
        head.plugin_type,
        PlugType::PtInspector,
        "head must be PtInspector (cc:321)"
    );
    assert_eq!(
        head.size,
        PROBE_SIZEOF_INSPECT_API as u32,
        "head size must be the 152 probe pin (cc:322)"
    );
    assert_eq!(
        head.api_version, INSAPI_VERSION,
        "api_version must ride INSAPI_VERSION (cc:323)"
    );
    assert_eq!(
        head.features, PLUGIN_SO_RELOAD,
        "features must be PLUGIN_SO_RELOAD (cc:325 — NOT API_RESERVED)"
    );
    assert_eq!(
        head.options, None,
        "options seat maps API_OPTIONS=0 to None (cc:326)"
    );
    assert_eq!(
        head.name,
        Some(RNA_NAME),
        "name must be RNA_NAME (cc:327 / rna_name.h:24)"
    );
    assert_eq!(
        head.help,
        Some(RNA_HELP),
        "help must be RNA_HELP (cc:328 / rna_name.h:25)"
    );
    assert_eq!(
        RNA_INSPECTOR_API.itype,
        InspectorType::Control as u32,
        "record itype must be IT_CONTROL ordinal 5 (cc:332 — NOT IT_PASSIVE)"
    );
    assert_eq!(
        RNA_INSPECTOR_API.proto_bits, PROTO_BIT__ETH,
        "record proto_bits must be PROTO_BIT__ETH (cc:333 — NOT ANY_IP)"
    );
    assert!(
        RNA_INSPECTOR_API.pinit && RNA_INSPECTOR_API.pterm,
        "pinit/pterm seats ride true (cc:336-:337 — the one inspector with global init/cleanup)"
    );
    assert!(RNA_INSPECTOR_API.ctor && RNA_INSPECTOR_API.dtor, "ctor/dtor seats ride true (cc:340-:341)");
    assert!(
        !RNA_INSPECTOR_API.ssn && !RNA_INSPECTOR_API.reset,
        "ssn/reset seats ride false (cc:342-:343)"
    );

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_rna head (network_inspectors.cc:65), the single cc:352
    // `&rna_inspector_api.base` entry resolves under its RNA_NAME key
    // (rna_inspector.rs; the constant is imported, not hardcoded). The
    // load_set must exist for the walk to land (register_plugin null-guards
    // the plug map, plugin_manager.rs:932-:935); PluginManager::init()
    // creates the thread-local PlugSet (the same posture as the extractor twin).
    PluginManager::init();
    load_network_inspectors();

    // cc:352 `&rna_inspector_api.base` — the rna head registered.
    let rna = PluginManager::get_plugin(RNA_NAME);
    assert!(
        !rna.is_null(),
        "get_plugin(RNA_NAME) must resolve non-null after load_network_inspectors (cc:352 / network_inspectors.cc:65)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the rna_inspector_api base prefix (base_api.h:74-:86;
    // cc:320-:331), so the stored seat carries PtInspector + the
    // RNA_NAME/RNA_HELP slots.
    let api = PluginManager::get_api(RNA_NAME);
    assert!(
        !api.is_null(),
        "the stored rna api seat must round-trip"
    );
    unsafe {
        assert_eq!(
            (*api).name,
            Some(RNA_NAME),
            "stored api name must be RNA_NAME"
        );
        assert_eq!(
            (*api).plugin_type,
            PlugType::PtInspector,
            "stored api type must be PtInspector (cc:321)"
        );
        assert_eq!(
            (*api).help,
            Some(RNA_HELP),
            "stored api help must be RNA_HELP (cc:328)"
        );
        assert_eq!(
            (*api).features, PLUGIN_SO_RELOAD,
            "stored api features must be PLUGIN_SO_RELOAD (cc:325)"
        );
    }
}