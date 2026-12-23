//! Row 103 parity twin: service_inspectors/wizard/magic.{cc,h} ->
//! src/service_inspectors/wizard/magic.rs. Reads the ground at RUNTIME
//! (the row-61 law — never include_str! the ground); house std-only MD5
//! block spliced from tests/rpc_module_parity_test.rs (the house-md5 law).

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
const CC_REL: &str = "service_inspectors/wizard/magic.cc";
const H_REL: &str = "service_inspectors/wizard/magic.h";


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


#[test]
fn ground_pair_identity()
{
    // cc: 61 L / 1810 B / md5 147863bf33d4415fed4d1be3f2382184
    let cc_b = ground(CC_REL);
    let cc_s = std::str::from_utf8(&cc_b).unwrap();
    assert_eq!(cc_b.len(), 1810, "cc byte count");
    assert_eq!(cc_s.matches('\n').count(), 61, "cc newline count");
    assert_eq!(md5_hex(&cc_b), "147863bf33d4415fed4d1be3f2382184", "cc md5");
    // h: 126 L / 3799 B / md5 9147d9060e5f52cb3715b4e5ae56245f
    let h_b = ground(H_REL);
    let h_s = std::str::from_utf8(&h_b).unwrap();
    assert_eq!(h_b.len(), 3799, "h byte count");
    assert_eq!(h_s.matches('\n').count(), 126, "h newline count");
    assert_eq!(md5_hex(&h_b), "9147d9060e5f52cb3715b4e5ae56245f", "h md5");
}

#[test]
fn class_face_identity()
{
    let h_b = ground(H_REL);
    let h_s = std::str::from_utf8(&h_b).unwrap();
    // h:31 struct MagicPage
    assert!(h_s.contains("struct MagicPage"), "h:31 MagicPage");
    // h:48 typedef HexVector
    assert!(h_s.contains("typedef std::vector<uint16_t> HexVector;"), "h:48 HexVector");
    // h:52 class MagicBook
    assert!(h_s.contains("class MagicBook"), "h:52 MagicBook");
    // h:55-:59 ArcaneType
    assert!(h_s.contains("enum class ArcaneType"), "h:55 ArcaneType");
    // h:63 page1, h:70 get_root
    assert!(h_s.contains("page1(ArcaneType proto)"), "h:63 page1");
    assert!(h_s.contains("get_root(ArcaneType proto)"), "h:70 get_root");
    // h:86 SpellBook, h:103 HexBook
    assert!(h_s.contains("class SpellBook"), "h:86 SpellBook");
    assert!(h_s.contains("class HexBook"), "h:103 HexBook");
    let cc_b = ground(CC_REL);
    let cc_s = std::str::from_utf8(&cc_b).unwrap();
    // cc:31 find_spell, cc:53 ctor, cc:58 dtor
    assert!(cc_s.contains("MagicBook::find_spell"), "cc:31 find_spell");
    assert!(cc_s.contains("MagicBook::MagicBook()"), "cc:53 ctor");
    assert!(cc_s.contains("MagicBook::~MagicBook()"), "cc:58 dtor");
    assert!(cc_s.contains("MagicPage::MagicPage(const MagicBook& b)"), "cc:13 page ctor");
    assert!(cc_s.contains("MagicPage::~MagicPage()"), "cc:21 page dtor");
}

#[test]
fn arcane_type_identity()
{
    use snort3::service_inspectors::wizard::magic::{ArcaneType, ARCANE_MAX};
    // h:57-:59 TCP=0 UDP=1 ANY=2; MAX=ANY (the alias rides ARCANE_MAX)
    assert_eq!(ArcaneType::Tcp as usize, 0, "h:57 TCP");
    assert_eq!(ArcaneType::Udp as usize, 1, "h:58 UDP");
    assert_eq!(ArcaneType::Any as usize, 2, "h:59 ANY");
    assert_eq!(ARCANE_MAX, 2, "h:59 MAX = ANY");
}

#[test]
fn root_array_ctor_identity()
{
    use snort3::service_inspectors::wizard::magic::{MagicBook, ArcaneType, ARCANE_MAX};
    // cc:53-:54 the root array of ArcaneType::MAX pages, each ctor'd with
    // the book back-reference.
    let book = MagicBook::new();
    // page1 / get_root return the root pages for each ArcaneType
    let _tcp = book.page1(ArcaneType::Tcp);
    let _udp = book.page1(ArcaneType::Udp);
    let _rtcp = book.get_root(ArcaneType::Tcp);
    let _rudp = book.get_root(ArcaneType::Udp);
    // ARCANE_MAX == 2 roots (the C `new MagicPage[(int)ArcaneType::MAX]`
    // where MAX = ANY = 2; ANY is NOT a valid root index — the C
    // `assert(proto < MAX)` rejects it too)
    assert_eq!(ARCANE_MAX, 2);
}

#[test]
fn find_spell_null_page_face()
{
    use snort3::service_inspectors::wizard::magic::MagicBook;
    // cc:31-:36 the 4-arg shared find_spell delegates to the 5-arg
    // protected form (LEFT-OPEN); the base returns None.
    let book = MagicBook::new();
    let mut p: Option<usize> = None;
    let mut bookmark: Option<usize> = None;
    assert_eq!(book.find_spell(b"abc", 3, &mut p, &mut bookmark), None, "cc:31 base find_spell None");
}

#[test]
fn subclass_seat_identity()
{
    use snort3::service_inspectors::wizard::magic::{SpellBook, HexBook};
    // h:86 SpellBook / h:103 HexBook — the subclass seats ride the base
    // MagicBook (the subclass bodies are LEFT-OPEN).
    let _spell = SpellBook::new();
    let _hex = HexBook::new();
}

#[test]
fn page_ctor_null_identity()
{
    use snort3::service_inspectors::wizard::magic::MagicPage;
    // cc:13-:19 the page ctor nulls the 256 slots + any.
    let page = MagicPage::new(0);
    assert!(page.key.is_empty(), "cc:13 key empty");
    assert!(page.value.is_none(), "cc:33 value null");
    assert!(page.any.is_none(), "cc:36 any null");
    assert_eq!(page.book_slot, 0, "cc:13 book back-ref slot");
    assert_eq!(page.next.len(), 256, "h:35 next[256]");
    for slot in page.next.iter() {
        assert!(slot.is_none(), "cc:16 next[i] null");
    }
}
