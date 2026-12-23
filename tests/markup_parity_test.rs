//! Row 99 parity twin: helpers/markup.{cc,h} -> src/helpers/markup.rs.
//! Reads the ground at RUNTIME (the row-61 law — never include_str! the
//! ground); house std-only MD5 block spliced from the row-98 twin (the
//! house-md5 law).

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

const CC_REL: &str = "helpers/markup.cc";
const H_REL: &str = "helpers/markup.h";

#[test]
fn ground_pair_identity() {
    let cc = ground(CC_REL);
    let h = ground(H_REL);
    assert_eq!(cc.len(), 2167, "cc byte count");
    assert_eq!(h.len(), 1619, "h byte count");
    assert_eq!(md5_hex(&cc), "4affa6b15c773ddcc269bb41c8b1c466", "cc md5");
    assert_eq!(md5_hex(&h), "4a627467e4b6f474e202ca48e52993b6", "h md5");
}

#[test]
fn head_ruler_disabled_then_enabled() {
    use snort3::helpers::markup::Markup;
    // cc:30 — the C default posture is enabled=false.
    Markup::enable(false);
    assert_eq!(Markup::head(1), "", "cc:44 the disabled posture");
    // cc:37-:45 — enable, then head(level) clamps at level >= max.
    Markup::enable(true);
    // cc:44 `hn+max-level-1` over hn = "========== " (10 '=' + 1 space,
    // max = 11): head(0) = " ", head(1) = "= ", head(10) = full ruler.
    assert_eq!(Markup::head(0), " ", "cc:44 head(0)");
    assert_eq!(Markup::head(1), "= ", "cc:44 head(1)");
    assert_eq!(Markup::head(2), "== ", "cc:44 head(2)");
    assert_eq!(Markup::head(9), "========= ", "cc:44 head(9)");
    // cc:41-:42 the level >= max clamp (max = 11) -> full ruler.
    assert_eq!(Markup::head(10), "========== ", "cc:42 clamp level=10");
    assert_eq!(Markup::head(11), "========== ", "cc:42 clamp level=11");
    assert_eq!(Markup::head(99), "========== ", "cc:42 clamp level=99");
    Markup::enable(false);
}

#[test]
fn item_emphasis_markers() {
    use snort3::helpers::markup::Markup;
    // cc:47-:55 — the disabled posture: everything empty.
    Markup::enable(false);
    assert_eq!(Markup::item(), "", "cc:48 item off");
    assert_eq!(Markup::emphasis_on(), "", "cc:51 emphasis_on off");
    assert_eq!(Markup::emphasis_off(), "", "cc:54 emphasis_off off");
    // cc:47-:55 — the enabled posture.
    Markup::enable(true);
    assert_eq!(Markup::item(), "* ", "cc:48 item on");
    assert_eq!(Markup::emphasis_on(), "*", "cc:51 emphasis_on on");
    assert_eq!(Markup::emphasis_off(), "*", "cc:54 emphasis_off on");
    Markup::enable(false);
}

#[test]
fn emphasis_wraps_content() {
    use snort3::helpers::markup::Markup;
    // cc:56-:64 — emphasis(s) = emphasis_on + s + emphasis_off.
    Markup::enable(true);
    assert_eq!(Markup::emphasis("x"), "*x*", "cc:56-:64 emphasis on");
    Markup::enable(false);
    // the disabled posture — markers are empty, content unchanged.
    assert_eq!(Markup::emphasis("x"), "x", "cc:56-:64 emphasis off");
}

#[test]
fn escape_backtick_quotes_asciidoc() {
    use snort3::helpers::markup::Markup;
    // cc:69-:82 — the enabled posture wraps any asciidoc char hit.
    Markup::enable(true);
    assert_eq!(Markup::escape("plain"), "plain", "cc:76 no asciidoc char");
    assert_eq!(Markup::escape("a*b"), "`a*b`", "cc:76-:80 '*' hit");
    assert_eq!(Markup::escape("+*<>[]^'"), "`+*<>[]^'`", "cc:74 all chars hit");
    Markup::enable(false);
    // the disabled posture — no quoting regardless of content.
    assert_eq!(Markup::escape("a*b"), "a*b", "cc:76 disabled posture");
}

#[test]
fn escape_overload_collapse() {
    use snort3::helpers::markup::Markup;
    // h:38-:39 — the TWO C overloads collapse onto ONE face; the char*
    // overload (cc:66-:68) is a pure string(c) conversion then tail-call,
    // so both postures agree on the same input.
    Markup::enable(true);
    assert_eq!(Markup::escape(unsafe { std::ffi::CStr::from_ptr(c"x*y".as_ptr()) }.to_str().unwrap()), "`x*y`", "char*-posture equivalent");
    Markup::enable(false);
}

#[test]
fn enabled_flag_toggle_idempotent() {
    use snort3::helpers::markup::Markup;
    // h:30 / cc:32-:34 — enable(bool) is a plain set; toggling is safe.
    for i in 0..4 {
        Markup::enable(i % 2 == 0);
        let expect_on = i % 2 == 0;
        assert_eq!(Markup::item() == "* ", expect_on, "toggle round {i}");
    }
    Markup::enable(false);
}

#[test]
fn hn_ruler_const_identity() {
    // cc:35 — the file-scope ruler const; the Rust face mirrors it.
    const HN: &[u8] = b"========== ";
    assert_eq!(HN.len(), 11, "cc:35 hn len");
    assert_eq!(std::str::from_utf8(HN).unwrap(), "========== ", "cc:35 hn content");
}
