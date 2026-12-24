//! reputation_registration_parity_test — task 7c twin for the
//! network_inspectors/reputation/reputation_inspect.cc registration face.
//! Ground: network_inspectors/reputation/reputation_inspect.cc
//! 704 L / 22432 B / md5 badfad9e6c67abb5cef44e1f9470083f
//!
//! Ground-reparse posture (the binder_parity_test.rs law): every expected
//! registration value is re-parsed from the ground cc at test time, then
//! compared against the landed REPUTATION_API record / bridge / load face.
//! House convention: the std-only MD5 block below is spliced verbatim from
//! tests/ips_appid_option_parity_test.rs (the house-md5 law: no md5 crate,
//! the twins carry their own helper).

use std::fs;

use snort3::file_api::file_inspect::{INSAPI_VERSION, PROBE_SIZEOF_INSPECT_API};
use snort3::framework::base_api::{PlugType, PLUGIN_SO_RELOAD};
use snort3::managers::plugin_manager::PluginManager;
use snort3::network_inspectors::network_inspectors::load_network_inspectors;
use snort3::network_inspectors::reputation::reputation_inspect::{
    inspector_record_to_base_api, nin_reputation_api_refs, REPUTATION_API,
};
// REPUTATION_NAME/REPUTATION_HELP ride reputation_module.rs:50/:52
// (reputation_module.h:32-:33) — imported, never hardcoded.
use snort3::network_inspectors::reputation::reputation_module::{REPUTATION_HELP, REPUTATION_NAME};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_inspect_lit() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/reputation/reputation_inspect.cc",
            ground_base()
        )
    })
    .as_str()
}

fn ground_lines() -> Vec<String> {
    fs::read_to_string(ground_inspect_lit())
        .expect("ground reputation_inspect.cc must be readable")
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

/// Extract the `const InspectApi reputation_api = { ... };` record block
/// (ground cc:668-:694): from the signature line through the first line
/// that is exactly `};` (the inner base brace closes with `},` at cc:681,
/// so the first `};` is the record's own close).
fn ground_record_block(lines: &[String]) -> String {
    let start = lines
        .iter()
        .position(|l| l.contains("const InspectApi reputation_api"))
        .expect("ground reputation_api record not found");
    let mut out = String::new();
    for l in &lines[start..] {
        out.push_str(l);
        out.push('\n');
        if l.trim() == "};" {
            return out;
        }
    }
    panic!("ground reputation_api record close not found");
}

// ---------------------------------------------------------------------
// Ground identity pins (bytes + lines + md5).
// ---------------------------------------------------------------------

#[test]
fn test_ground_cc_identity() {
    let content = fs::read(ground_inspect_lit()).expect("Failed to read ground cc");
    assert_eq!(content.len(), 22432, "Ground cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 704, "Ground cc line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "badfad9e6c67abb5cef44e1f9470083f",
        "Ground cc md5 mismatch"
    );
}

// ---------------------------------------------------------------------
// Ground-reparse of the registration record (cc:668-:694) + the bare
// nin_reputation pointer (cc:703).
// ---------------------------------------------------------------------

#[test]
fn test_ground_record_reparse() {
    let lines = ground_lines();
    let block = ground_record_block(&lines);

    // The disposition + proto faces (cc:682 IT_PASSIVE, cc:683
    // PROTO_BIT__ANY_IP).
    assert!(
        block.contains("IT_PASSIVE"),
        "ground record must carry IT_PASSIVE (cc:682)"
    );
    assert!(
        block.contains("PROTO_BIT__ANY_IP"),
        "ground record must carry PROTO_BIT__ANY_IP (cc:683)"
    );

    // The ctor/dtor slots are NON-NULL fn pointers (cc:690
    // reputation_ctor, cc:691 reputation_dtor).
    assert!(
        block.contains("reputation_ctor"),
        "ground record ctor slot must be reputation_ctor (cc:690)"
    );
    assert!(
        block.contains("reputation_dtor"),
        "ground record dtor slot must be reputation_dtor (cc:691)"
    );

    // The remaining eight fn-pointer seats are nullptr (cc:684 buffers,
    // cc:685 service, cc:686 pinit, cc:687 pterm, cc:688 tinit, cc:689
    // tterm, cc:692 ssn, cc:693 reset).
    let null_count = block.matches("nullptr").count();
    assert_eq!(
        null_count, 8,
        "ground record must carry exactly 8 nullptr seats (cc:684-:689, cc:692-:693)"
    );

    // The features seat is PLUGIN_SO_RELOAD (cc:675) — the wrinkle vs the
    // API_RESERVED records; API_RESERVED must NOT appear in the block.
    assert!(
        block.contains("PLUGIN_SO_RELOAD"),
        "ground record features seat must be PLUGIN_SO_RELOAD (cc:675)"
    );
    assert!(
        !block.contains("API_RESERVED"),
        "ground record must NOT carry API_RESERVED (cc:675 is PLUGIN_SO_RELOAD)"
    );

    // The name/help faces ride the REPUTATION_NAME/REPUTATION_HELP macros
    // (cc:677-:678).
    assert!(
        block.contains("REPUTATION_NAME"),
        "ground record name seat must be REPUTATION_NAME (cc:677)"
    );
    assert!(
        block.contains("REPUTATION_HELP"),
        "ground record help seat must be REPUTATION_HELP (cc:678)"
    );

    // cc:703 `const BaseApi* nin_reputation = &reputation_api.base;` —
    // a BARE POINTER (the non-BUILDING_SO arm).
    assert!(
        lines
            .iter()
            .any(|l| l.contains("const BaseApi* nin_reputation = &reputation_api.base;")),
        "ground must carry the cc:703 bare nin_reputation pointer"
    );
}

// ---------------------------------------------------------------------
// Task 7c — the nin_reputation registration proof
// (network_inspectors.cc:49-:55 the network_inspectors[] array's third
// head cc:53 `nin_reputation,`, fed by cc:59
// `PluginManager::load_plugins(network_inspectors);`; ground
// reputation_inspect.cc:668-:694 `const InspectApi reputation_api = {...};` +
// cc:703 `const BaseApi* nin_reputation = &reputation_api.base;`).
// ---------------------------------------------------------------------

#[test]
fn test_nin_reputation_registration() {
    // The load face: ONE real head (the cc:703 &reputation_api.base
    // entry); the ground nin_reputation is a BARE POINTER, but the port's
    // load_plugins takes a slice, so the cc:54 nullptr terminator rides
    // the slice length (the 19p posture).
    let refs = nin_reputation_api_refs();
    assert_eq!(
        refs.len(),
        1,
        "the load face carries the ONE real head (cc:703)"
    );
    assert_eq!(
        refs[0].name,
        Some(REPUTATION_NAME),
        "load head must be the reputation_api base name (cc:703 / cc:677)"
    );

    // Const-eval parity: the bridge of REPUTATION_API equals the storage head.
    let head = inspector_record_to_base_api(&REPUTATION_API);
    assert_eq!(
        head.plugin_type,
        PlugType::PtInspector,
        "head must be PtInspector (cc:671)"
    );
    assert_eq!(
        head.size, PROBE_SIZEOF_INSPECT_API as u32,
        "head size must be the 152 probe pin (cc:672)"
    );
    assert_eq!(
        head.api_version, INSAPI_VERSION,
        "api_version must ride INSAPI_VERSION (cc:673)"
    );
    assert_eq!(
        head.features, PLUGIN_SO_RELOAD,
        "features must be PLUGIN_SO_RELOAD (cc:675 — NOT API_RESERVED)"
    );
    assert_eq!(
        head.options, None,
        "options seat maps API_OPTIONS=0 to None (cc:676)"
    );
    assert_eq!(
        head.name,
        Some(REPUTATION_NAME),
        "name must be REPUTATION_NAME (cc:677)"
    );
    assert_eq!(
        head.help, Some(REPUTATION_HELP),
        "help must be REPUTATION_HELP (cc:678)"
    );

    // The end-to-end proof: after load_network_inspectors walks the
    // nin_reputation head, the single cc:703 `&reputation_api.base` entry
    // resolves under its REPUTATION_NAME key (reputation_module.rs:50; the
    // constant is imported, not hardcoded). The load_set must exist for the
    // walk to land (register_plugin null-guards the plug map,
    // plugin_manager.rs:932-:935); PluginManager::init() creates the
    // thread-local PlugSet (the same posture as the appid/packet_capture/
    // port_scan/arp_spoof/perf_monitor/binder/normalize twins).
    PluginManager::init();
    load_network_inspectors();

    // cc:703 `&reputation_api.base` — the reputation head registered.
    let rep = PluginManager::get_plugin(REPUTATION_NAME);
    assert!(
        !rep.is_null(),
        "get_plugin(REPUTATION_NAME) must resolve non-null after load_network_inspectors (cc:703 / network_inspectors.cc:53)"
    );

    // The stored api pointer round-trips to the exported head: the bridge
    // copied the reputation_api base prefix (base_api.h:74-:86; cc:670-:681),
    // so the stored seat carries PtInspector + the REPUTATION_NAME/
    // REPUTATION_HELP slots.
    let api = PluginManager::get_api(REPUTATION_NAME);
    assert!(
        !api.is_null(),
        "the stored reputation api seat must round-trip"
    );
    unsafe {
        assert_eq!(
            (*api).name,
            Some(REPUTATION_NAME),
            "stored api name must be REPUTATION_NAME"
        );
        assert_eq!(
            (*api).plugin_type,
            PlugType::PtInspector,
            "stored api type must be PtInspector (cc:671)"
        );
        assert_eq!(
            (*api).help,
            Some(REPUTATION_HELP),
            "stored api help must be REPUTATION_HELP (cc:678)"
        );
        assert_eq!(
            (*api).features, PLUGIN_SO_RELOAD,
            "stored api features must be PLUGIN_SO_RELOAD (cc:675)"
        );
    }
}