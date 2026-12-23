//! Row 97 parity twin: stream/file/file_module.{cc,h} ->
//! src/stream/file/file_module.rs. Reads the ground at RUNTIME (the row-61
//! law — never include_str! the ground); house std-only MD5 block spliced
//! from tests/norm_stats_parity_test.rs (the house-md5 law).

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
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

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

const CC_REL: &str = "stream/file/file_module.cc";
const H_REL: &str = "stream/file/file_module.h";

// CC bytes / md5 (re-measured 2026-12-08 @ fe29cbe7403a before authoring).
const CC_LINES: usize = 73;
const CC_BYTES: usize = 2328;
const CC_MD5: &str = "ee29b8ad90898ea7353c79c0a42dc625";
// H bytes / md5.
const H_LINES: usize = 70;
const H_BYTES: usize = 2227;
const H_MD5: &str = "7c4051c2e67f1ceabe83b52a6b8e8acb";

#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.len(), CC_BYTES, "the cc byte face");
    assert_eq!(h.len(), H_BYTES, "the h byte face");
    assert_eq!(md5_hex(&cc), CC_MD5, "the cc md5");
    assert_eq!(md5_hex(&h), H_MD5, "the h md5");
    // trailing-newline law (WC-L): both files end with a newline.
    assert!(cc.ends_with(b"\n"), "the cc trailing newline");
    assert!(h.ends_with(b"\n"), "the h trailing newline");
    // wc -l == newline count for both (trailing NL present).
    assert_eq!(cc.iter().filter(|&&b| b == b'\n').count(), CC_LINES, "the cc wc -l");
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), H_LINES, "the h wc -l");
}

#[test]
fn module_names_and_usage() {
    use snort3::stream::file::file_module::{S_NAME, S_HELP, TRACE_FILE_STATE};
    use snort3::stream::file::file_module::StreamFileModule;
    assert_eq!(S_NAME, "stream_file", "h :40 MOD_NAME");
    assert_eq!(
        S_HELP,
        "stream inspector for file flow tracking and processing",
        "h :41 MOD_HELP"
    );
    assert_eq!(TRACE_FILE_STATE, 0, "h :43-:46 the enum");
    let m = StreamFileModule::new();
    assert_eq!(m.get_name(), "stream_file", "the name readback");
    assert_eq!(m.get_usage(), 2, "h :56-:57 INSPECT == 2");
    assert!(m.is_bindable(), "h :59-:60 is_bindable true");
    assert!(!m.upload, "h :66 upload starts false");
}

#[test]
fn param_table_and_set_ladder() {
    use snort3::framework::parameter::Type as PtType;
    use snort3::framework::value::Value;
    use snort3::stream::file::file_module::{StreamFileModule, S_PARAMS};
    assert_eq!(S_PARAMS.len(), 2, "cc :43-:49 the 2-entry table");
    assert_eq!(S_PARAMS[0].name, Some("upload"), "cc :45 the upload row");
    assert_eq!(S_PARAMS[0].ptype, PtType::PtBool, "cc :45 PT_BOOL");
    assert_eq!(S_PARAMS[0].deflt, Some("false"), "cc :45 the deflt");
    assert_eq!(S_PARAMS[1].name, None, "cc :48 the terminator");
    assert_eq!(S_PARAMS[1].ptype, PtType::PtMax, "cc :48 PT_MAX");

    // begin() resets upload (cc :55-:59).
    let mut m = StreamFileModule::new();
    let mut v_true = Value::from_u64(1);
    v_true.set_param(&S_PARAMS[0]);
    assert!(m.set("", &mut v_true, ()), "cc :61-:66 set returns true");
    assert!(m.upload, "cc :64 upload = get_bool");
    assert!(m.begin("", 0, ()), "cc :55-:59 begin returns true");
    assert!(!m.upload, "cc :57 begin resets upload to false");
}

#[test]
fn trace_pair_ladder() {
    use snort3::stream::file::file_module::StreamFileModule;
    assert!(!StreamFileModule::stream_file_trace_armed(), "cc :31 the seat starts None");
    let m = StreamFileModule::new();
    let opts = m.get_trace_options();
    assert_eq!(opts.len(), 2, "cc :33-:37 the 2-entry table");
    assert_eq!(opts[0].name, Some("state"), "cc :35 the state row");
    assert_eq!(opts[0].id, 0, "cc :35 TRACE_FILE_STATE");
    assert_eq!(
        opts[0].help,
        Some("enable stream file state trace logging"),
        "cc :35 the help"
    );
    assert_eq!(opts[1].name, None, "cc :36 the terminator");
}
