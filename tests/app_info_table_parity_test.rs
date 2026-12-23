//! Parity twin for network_inspectors/appid/app_info_table.{h,cc}.
//! Ground: network_inspectors/appid/app_info_table.h 205 L / 7822 B /
//! md5 126513f69cdda37c08e50570a475320c
//! Ground: network_inspectors/appid/app_info_table.cc 1070 L / 43447 B /
//! md5 1b5e2a4b71ac939b2e47c8f36d9fb3d1
//!
//! House convention: the std-only MD5 block below is spliced verbatim
//! from tests/user_data_map_parity_test.rs (the house-md5 law: no md5
//! crate, the twins carry their own helper).

use std::fs;
use std::path::Path;

use snort3::network_inspectors::appid::app_info_table::{
    APP_ID_NONE, APP_MAPPING_FILE, APP_PRIORITY_DEFAULT, AppInfoAttributes, AppInfoFlags,
    AppInfoManager, AppInfoTableEntry, SF_APPID_BUILTIN_MAX, SF_APPID_CSD_MIN,
    SF_APPID_DYNAMIC_MIN, SF_APPID_MAX,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/appid/app_info_table.h", ground_base()))
        .as_str()
}

fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/appid/app_info_table.cc", ground_base()))
        .as_str()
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

// ---------------------------------------------------------------------
// Ground identity pins (bytes + lines + md5 on both faces).
// ---------------------------------------------------------------------

#[test]
fn test_ground_header_identity() {
    let content = fs::read(ground_lit_1()).expect("Failed to read ground header");
    assert_eq!(content.len(), 7822, "Ground header byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 205, "Ground header line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "126513f69cdda37c08e50570a475320c",
        "Ground header md5 mismatch"
    );
}

#[test]
fn test_ground_cc_identity() {
    let content = fs::read(ground_lit_2()).expect("Failed to read ground cc");
    assert_eq!(content.len(), 43447, "Ground cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 1070, "Ground cc line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "1b5e2a4b71ac939b2e47c8f36d9fb3d1",
        "Ground cc md5 mismatch"
    );
}

// ---------------------------------------------------------------------
// Port existence + structural faces.
// ---------------------------------------------------------------------

#[test]
fn test_rust_port_exists() {
    let rust_path = "src/network_inspectors/appid/app_info_table.rs";
    assert!(Path::new(rust_path).exists(), "Rust port file does not exist");
    let content = fs::read_to_string(rust_path).expect("Failed to read Rust port");
    assert!(content.contains("pub struct AppInfoFlags"), "AppInfoFlags face not found");
    assert!(
        content.contains("pub struct AppInfoAttributes"),
        "AppInfoAttributes face not found"
    );
    assert!(
        content.contains("pub struct AppInfoTableEntry"),
        "AppInfoTableEntry struct not found"
    );
    assert!(
        content.contains("pub struct AppInfoManager"),
        "AppInfoManager struct not found"
    );
    // The AppId seat is reused, never redefined (h:37 typedef).
    assert!(!content.contains("pub type AppId"), "AppId must not be redefined");
}

#[test]
fn test_ground_constants_folded() {
    assert_eq!(APP_PRIORITY_DEFAULT, 2); // h:37
    assert_eq!(SF_APPID_MAX, 300000); // h:38
    assert_eq!(SF_APPID_BUILTIN_MAX, 225000); // h:39
    assert_eq!(SF_APPID_CSD_MIN, 1000000); // h:40
    assert_eq!(SF_APPID_DYNAMIC_MIN, 2000000); // h:41
    assert_eq!(APP_ID_NONE, 0); // application_ids.h:42
    // h:43-44 static_assert faces.
    assert!(SF_APPID_BUILTIN_MAX < SF_APPID_MAX);
    assert!(SF_APPID_MAX <= SF_APPID_CSD_MIN);
    // cc:59.
    assert_eq!(APP_MAPPING_FILE, "appMapping.data");
}

#[test]
fn test_flags_and_attrs_faces() {
    // Ground h:53-68: 14 bit flags, END kept last.
    assert_eq!(AppInfoFlags::SERVICE_ADDITIONAL, 1 << 0);
    assert_eq!(AppInfoFlags::SERVICE_UDP_REVERSED, 1 << 1);
    assert_eq!(AppInfoFlags::CLIENT_ADDITIONAL, 1 << 2);
    assert_eq!(AppInfoFlags::CLIENT_USER, 1 << 3);
    assert_eq!(AppInfoFlags::ACTIVE, 1 << 4);
    assert_eq!(AppInfoFlags::SSL_INSPECT, 1 << 5);
    assert_eq!(AppInfoFlags::REFERRED, 1 << 6);
    assert_eq!(AppInfoFlags::DEFER, 1 << 7);
    assert_eq!(AppInfoFlags::IGNORE, 1 << 8);
    assert_eq!(AppInfoFlags::PERSISTENT, 1 << 9);
    assert_eq!(AppInfoFlags::TP_CLIENT, 1 << 10);
    assert_eq!(AppInfoFlags::DEFER_PAYLOAD, 1 << 11);
    assert_eq!(AppInfoFlags::CLIENT_DETECTOR_CALLBACK, 1 << 12);
    assert_eq!(AppInfoFlags::SERVICE_DETECTOR_CALLBACK, 1 << 13);
    // APPINFO_FLAG_END auto-increments past (1<<13).
    assert_eq!(AppInfoFlags::END, (1 << 13) + 1);
    // APPINFO_FLAGS_MASK via appinfo_bits_mask (h:81-84).
    assert_eq!(AppInfoFlags::MASK, ((AppInfoFlags::END - 1) << 1) - 1);

    // Ground h:73-77: ATTR_EMPTY plus three bit flags, END kept last.
    assert_eq!(AppInfoAttributes::EMPTY, 0);
    assert_eq!(AppInfoAttributes::APPEVASIVEVPN, 1 << 0);
    assert_eq!(AppInfoAttributes::APPMULTIHOPPROXY, 1 << 1);
    assert_eq!(AppInfoAttributes::APPENCRYPTEDDNS, 1 << 2);
    assert_eq!(AppInfoAttributes::END, (1 << 2) + 1);
    assert_eq!(AppInfoAttributes::MASK, ((AppInfoAttributes::END - 1) << 1) - 1);
}

// ---------------------------------------------------------------------
// Behavioral faces, exercised through insert_entry_for_test.
// ---------------------------------------------------------------------

#[test]
fn test_strdup_to_lower() {
    // Ground cc:144-155.
    assert_eq!(AppInfoManager::strdup_to_lower("HTTP_SERVER"), "http_server");
    assert_eq!(AppInfoManager::strdup_to_lower("MiXeD_CaSe"), "mixed_case");
    assert_eq!(AppInfoManager::strdup_to_lower(""), "");
    // Non-ASCII bytes ride through untouched (ASCII fold, cc:144-155).
    assert_eq!(AppInfoManager::strdup_to_lower("Ä"), "Ä");
}

#[test]
fn test_lookup_faces() {
    let mut mgr = AppInfoManager::new();
    assert!(!mgr.configured()); // cc:157-160

    // ctor 1 (h:104): all four ids fold to the app id.
    let e = AppInfoTableEntry::new(24, "HTTP_Server", AppInfoAttributes::EMPTY);
    assert!(mgr.insert_entry_for_test(e));
    assert!(mgr.configured());

    // cc:256-266.
    assert_eq!(mgr.get_app_name(24), Some("HTTP_Server"));
    assert_eq!(mgr.get_app_name_key(24), Some("http_server"));
    assert_eq!(mgr.get_app_name(999), None);
    assert_eq!(mgr.get_app_name_key(999), None);

    // cc:268-272: case-insensitive name probe, 0 when unknown.
    assert_eq!(mgr.get_appid_by_name("http_SERVER"), 24);
    assert_eq!(mgr.get_appid_by_name("nope"), APP_ID_NONE);

    // cc:162-182 folded: builtin ids above SF_APPID_BUILTIN_MAX fold
    // into the static range (cc:134-142).
    let e = AppInfoTableEntry::with_ids(
        SF_APPID_CSD_MIN + 5,
        "Csd_App",
        SF_APPID_CSD_MIN + 5,
        SF_APPID_CSD_MIN + 5,
        SF_APPID_CSD_MIN + 5,
        AppInfoAttributes::EMPTY,
    );
    assert!(mgr.insert_entry_for_test(e));
    // cc:134-142: the fold is internal — lookups ride the original id.
    assert_eq!(mgr.get_app_name(SF_APPID_CSD_MIN + 5), Some("Csd_App"));
    assert_eq!(mgr.get_app_name_key(SF_APPID_CSD_MIN + 5), Some("csd_app"));
}

#[test]
fn test_service_client_payload_indexes() {
    let mut mgr = AppInfoManager::new();
    // Explicit per-key ctor (h:105-106): distinct service/client/payload ids.
    let e = AppInfoTableEntry::with_ids(80, "Web", 80, 8080, 1, AppInfoAttributes::EMPTY);
    assert!(mgr.insert_entry_for_test(e));

    // cc:238-254.
    assert_eq!(mgr.get_appid_by_service_id(80), 80);
    assert_eq!(mgr.get_appid_by_client_id(8080), 80);
    assert_eq!(mgr.get_appid_by_payload_id(1), 80);
    // Unknown ids ride APP_ID_NONE.
    assert_eq!(mgr.get_appid_by_service_id(9999), APP_ID_NONE);
    assert_eq!(mgr.get_appid_by_client_id(9999), APP_ID_NONE);
    assert_eq!(mgr.get_appid_by_payload_id(9999), APP_ID_NONE);
}

#[test]
fn test_flags_roundtrip() {
    let mut mgr = AppInfoManager::new();
    let e = AppInfoTableEntry::new(24, "HTTP", AppInfoAttributes::EMPTY);
    assert!(mgr.insert_entry_for_test(e));

    // h:141-163: set / get / clear roundtrip.
    mgr.set_app_info_flags(24, AppInfoFlags::ACTIVE);
    mgr.set_app_info_flags(24, AppInfoFlags::DEFER);
    assert_eq!(
        mgr.get_app_info_flags(24, AppInfoFlags::ACTIVE | AppInfoFlags::DEFER),
        AppInfoFlags::ACTIVE | AppInfoFlags::DEFER
    );
    mgr.clear_app_info_flags(24, AppInfoFlags::ACTIVE);
    assert_eq!(mgr.get_app_info_flags(24, AppInfoFlags::ACTIVE), 0);
    assert_eq!(mgr.get_app_info_flags(24, AppInfoFlags::DEFER), AppInfoFlags::DEFER);
    // Masking: only the requested bits are reported.
    assert_eq!(mgr.get_app_info_flags(24, AppInfoFlags::IGNORE), 0);
    // cc:274-284.
    mgr.set_app_info_active(24);
    assert_eq!(mgr.get_app_info_flags(24, AppInfoFlags::ACTIVE), AppInfoFlags::ACTIVE);
    // cc:276-277: APP_ID_NONE is a no-op, never a panic.
    mgr.set_app_info_active(APP_ID_NONE);
    // h:173-178: default priority.
    assert_eq!(mgr.get_priority(24), APP_PRIORITY_DEFAULT);
    // h:165-171 folds with |= (not =).
    mgr.set_app_info_priority(24, 4);
    assert_eq!(mgr.get_priority(24), 6);
}

#[test]
fn test_dynamic_entries() {
    let mut mgr = AppInfoManager::new();
    // cc:189-210: first dynamic id starts at SF_APPID_DYNAMIC_MIN.
    let e = mgr.add_dynamic_app_entry("My_App").expect("dynamic add failed");
    assert_eq!(e.app_id, SF_APPID_DYNAMIC_MIN);
    assert_eq!(mgr.get_app_name_key(SF_APPID_DYNAMIC_MIN), Some("my_app"));
    // Second add of the same name reuses the entry (cc:197-198).
    let e2 = mgr.add_dynamic_app_entry("MY_APP").expect("dynamic reuse failed");
    assert_eq!(e2.app_id, SF_APPID_DYNAMIC_MIN);
    // The next distinct name gets the next id (cc:200).
    let e3 = mgr.add_dynamic_app_entry("Other").expect("dynamic add failed");
    assert_eq!(e3.app_id, SF_APPID_DYNAMIC_MIN + 1);
    // cc:191: names at/over MAX_EVENT_APPNAME_LEN (64) are rejected.
    let long = "a".repeat(64);
    assert!(mgr.add_dynamic_app_entry(&long).is_none());
    let just_under = "a".repeat(63);
    assert!(mgr.add_dynamic_app_entry(&just_under).is_some());
    // cc:212-223.
    mgr.cleanup_appid_info_table();
    assert!(!mgr.configured());
    assert_eq!(mgr.get_appid_by_name("my_app"), APP_ID_NONE);
}

#[test]
fn test_attribute_bits() {
    let mut mgr = AppInfoManager::new();
    let e = AppInfoTableEntry::new(
        24,
        "VPN_App",
        AppInfoAttributes::APPEVASIVEVPN | AppInfoAttributes::APPENCRYPTEDDNS,
    );
    assert!(mgr.insert_entry_for_test(e));
    // cc:1063-1070.
    assert_eq!(
        mgr.get_attribute_bits(24),
        AppInfoAttributes::APPEVASIVEVPN | AppInfoAttributes::APPENCRYPTEDDNS
    );
    assert_eq!(mgr.get_attribute_bits(999), 0);
}