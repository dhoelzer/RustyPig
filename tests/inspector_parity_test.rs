// http_msg_start_parity_test.rs — row 906 twin.
// Ground: http_msg_start.h 65 L / 2716 B / md5 fc5d7a47e9b2c0525442edab4cb16d74;
// http_msg_start.cc 123 L / 4216 B / md5 a0c04da8621c6db78e270615c9b587b8.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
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


#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/framework", ground_base())).as_str()
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/inspector.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "df586e2ad090ab1bee96e7efdce26508", "inspector.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 289, "inspector.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/inspector.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "f386fc85c85ff1420dec2cd21f52c1f5", "inspector.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 175, "inspector.cc line count");
}

#[test]
fn inspector_static_methods_callable() {
    // The C face has 2 classes with 40+ methods total; the Rust face has static method placeholders
    snort3::framework::inspector::Inspector::disable();
    snort3::framework::inspector::Inspector::show();
    snort3::framework::inspector::Inspector::tinit();
    snort3::framework::inspector::Inspector::tterm();
    snort3::framework::inspector::Inspector::likes();
    snort3::framework::inspector::Inspector::eval();
    snort3::framework::inspector::Inspector::clear();
    // P3g: get_ref/set_ref/add_global_ref/get_api converted from static
    // placeholders to instance methods (the ground face is non-static:
    // h :121-:122, :128, :158-:159 read/write the private data seats).
    let mut ins = snort3::framework::inspector::Inspector::new();
    ins.get_ref(0);
    ins.set_ref(0, 1);
    snort3::framework::inspector::Inspector::add_ref_placeholder();
    snort3::framework::inspector::Inspector::rem_ref_placeholder();
    ins.add_global_ref();
    ins.get_api();
    // P3k: is_inactive converted from static placeholder to instance method
    // (ground cc:71-78 reads the private ref_count seat).
    ins.is_inactive();
    snort3::framework::inspector::Inspector::get_buf();
    snort3::framework::inspector::Inspector::get_buf_id();
    snort3::framework::inspector::Inspector::get_fp_buf();
    snort3::framework::inspector::Inspector::get_splitter();
    // P3g: get_api is now an instance method (h :158-:159 reads the private
    // api seat); the instance leg was exercised above via `ins.get_api()`.
    // P3k: get_name converted from static placeholder to instance method
    // (ground cc:168-169 reads api->base.name).
    ins.get_name();
    snort3::framework::inspector::Inspector::is_control_channel();
    snort3::framework::inspector::Inspector::can_carve_files();
    snort3::framework::inspector::Inspector::can_start_tls();
    snort3::framework::inspector::Inspector::supports_no_ips();
    snort3::framework::inspector::Inspector::can_decrypt();
    snort3::framework::inspector::Inspector::allocate_thread_storage();
    snort3::framework::inspector::Inspector::set_thread_specific_data();
    snort3::framework::inspector::Inspector::get_thread_specific_data();
    snort3::framework::inspector::Inspector::copy_thread_storage();
    snort3::framework::inspector::Inspector::install_reload_handler();
    snort3::framework::inspector::Inspector::register_handlers();
    snort3::framework::inspector::Inspector::adjust_log_packet();
    // InspectApi::get_type now takes an InspectorType tag (landed: the enum +
    // the cc:157-:175 name table). Pass the IT_PASSIVE sentinel arm.
    snort3::framework::inspector::InspectApi::get_type(
        snort3::framework::inspector::InspectorType::Passive,
    );
}
