// rna_config_parity_test.rs — rna_config twin.
// Ground: network_inspectors/rna/rna_config.h 61 L / md5 91bb1cd7889d0f0f637cac9b38496783.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/rna_logger_common_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        format!(
            "{}/src/network_inspectors/rna/rna_config.h",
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

// ---------------------------------------------------------------------------
// Ground identity pin (house twin style)
// ---------------------------------------------------------------------------
#[test]
fn rna_config_ground_identity() {
    let h_path = Path::new(ground_lit_1());
    let h_bytes = read(h_path);
    let h_md5 = md5_hex(&h_bytes);
    let h_lines = h_bytes.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(
        h_md5, "91bb1cd7889d0f0f637cac9b38496783",
        "rna_config.h md5"
    );
    assert_eq!(h_lines, 61, "rna_config.h line count");
}

// ---------------------------------------------------------------------------
// RnaModuleConfig defaults match ground (h:35-45; measured cites: forward
// decls h:28-33, struct h:35-45 — the task sheet's h:29-37 cite was shifted).
// ---------------------------------------------------------------------------
#[test]
fn rna_module_config_defaults() {
    use snort3::network_inspectors::rna::rna_config::*;

    let cfg = RnaModuleConfig::new();

    // h:37 `std::string rna_conf_path;` — default empty string
    assert_eq!(cfg.rna_conf_path, "", "rna_conf_path default empty (h:37)");

    // h:38 `bool enable_logger = true;`
    assert!(cfg.enable_logger, "enable_logger default true (h:38)");

    // h:39 `bool log_when_idle = false;`
    assert!(!cfg.log_when_idle, "log_when_idle default false (h:39)");

    // h:40-44 the 5 FpProcessor pointers all default nullptr; they ride as
    // raw *mut c_void seats (the classes are unported — CITED-DEV).
    assert!(cfg.tcp_processor.is_null(), "tcp_processor default null (h:40)");
    assert!(cfg.ua_processor.is_null(), "ua_processor default null (h:41)");
    assert!(cfg.udp_processor.is_null(), "udp_processor default null (h:42)");
    assert!(cfg.smb_processor.is_null(), "smb_processor default null (h:43)");
    assert!(
        cfg.deviceinfo_processor.is_null(),
        "deviceinfo_processor default null (h:44)"
    );

    // Default trait mirrors new() (ground NSDMI equivalence).
    let cfg2 = RnaModuleConfig::default();
    assert!(cfg2.enable_logger, "Default mirrors NSDMI enable_logger (h:38)");
    assert!(cfg2.tcp_processor.is_null(), "Default mirrors NSDMI tcp_processor (h:40)");
}

// ---------------------------------------------------------------------------
// RnaConfig defaults match ground (h:48-59; measured cites: comment h:47,
// struct h:48-59 — the task sheet's h:40-49 cite was shifted).
// ---------------------------------------------------------------------------
#[test]
fn rna_config_defaults() {
    use snort3::network_inspectors::rna::rna_config::*;

    let cfg = RnaConfig::new();

    // h:50 `uint32_t update_timeout = 3600;`
    assert_eq!(cfg.update_timeout, 3600, "update_timeout default 3600 (h:50)");

    // h:51 `uint16_t max_host_client_apps = 16;`
    assert_eq!(cfg.max_host_client_apps, 16, "max_host_client_apps default 16 (h:51)");

    // h:52 `uint16_t max_payloads = 100;`
    assert_eq!(cfg.max_payloads, 100, "max_payloads default 100 (h:52)");

    // h:53 `uint16_t max_host_services = 100;`
    assert_eq!(cfg.max_host_services, 100, "max_host_services default 100 (h:53)");

    // h:54 `uint16_t max_host_service_info = 16;`
    assert_eq!(cfg.max_host_service_info, 16, "max_host_service_info default 16 (h:54)");

    // h:55 `bool enable_banner_grab = false;`
    assert!(!cfg.enable_banner_grab, "enable_banner_grab default false (h:55)");

    // h:56 `bool log_when_idle = false;`
    assert!(!cfg.log_when_idle, "log_when_idle default false (h:56)");

    // Default trait mirrors new() (ground NSDMI equivalence).
    let cfg2 = RnaConfig::default();
    assert_eq!(cfg2.update_timeout, 3600, "Default mirrors NSDMI update_timeout (h:50)");
    assert_eq!(cfg2.max_payloads, 100, "Default mirrors NSDMI max_payloads (h:52)");
}

// ---------------------------------------------------------------------------
// pub_id static seat (h:58 `static unsigned pub_id;`; cc:65
// `unsigned RnaConfig::pub_id = 0;`) — the AtomicU32 seat follows the
// inspector_manager.rs:138/141 AtomicU64 process-wide-counter precedent (C43).
// ---------------------------------------------------------------------------
#[test]
fn rna_config_pub_id_seat() {
    use snort3::network_inspectors::rna::rna_config::*;
    use std::sync::atomic::Ordering;

    // Initial value 0, matching the C static member's zero-init (cc:65).
    let initial = RNA_CONFIG_PUB_ID.load(Ordering::Relaxed);
    assert_eq!(initial, 0, "RNA_CONFIG_PUB_ID initial 0 (h:58, cc:65)");
}