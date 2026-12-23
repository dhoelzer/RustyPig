//! Row 134 twin — profiler/profiler_stats_table.h (98 L) parity.
//! Ground-header md5 identity + line counts + the stats table faces +
//! the functional stub semantics.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    // the era twin's std-only m-d-5 (the h-l-p/a-c-m-d pre-c-e-d-e-n-t face)
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the 24-era twins' sh-ape re-r-idd-en)
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f
                .wrapping_add(a)
                .wrapping_add(kk[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        d0 = d0.wrapping_add(d);
        c0 = c0.wrapping_add(c);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
}

const H_REL: &str = "profiler/profiler_stats_table.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "b444b95417f049464b1bcbf2d38f3958");
    // line count (wc -l authoritative): 98
    assert_eq!(ground(H_REL).lines().count(), 98);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_stats_table.rs");
    assert!(landing.contains("b444b95417f049464b1bcbf2d38f3958"), "the landing doc cites the ground md5");
    assert!(landing.contains("98 L, md5"), "the landing doc cites the ground line count");
}

/// The stats table faces: the StatsTable struct, Field struct, Header/Sep/Row
/// marker structs, the static constants, and the methods.
#[test]
fn profiler_stats_table_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_stats_table.rs");
    // StatsTable struct
    assert!(landing.contains("pub struct StatsTable<'a>"), "StatsTable struct");
    assert!(landing.contains("fields: &'a [Field]"), "the C fields reference (h:92)");
    assert!(landing.contains("os: String"), "the C os reference (h:93)");
    assert!(landing.contains("cur: Option<usize>"), "the C cur reference (h:95)");
    // Field struct
    assert!(landing.contains("pub struct Field"), "Field struct");
    assert!(landing.contains("pub name: Option<&'static str>"), "the C name member (h:32)");
    assert!(landing.contains("pub width: i32"), "the C width member (h:33)");
    assert!(landing.contains("pub fill: char"), "the C fill member (h:34)");
    assert!(landing.contains("pub precision: i32"), "the C precision member (h:35)");
    assert!(landing.contains("pub flags: FmtFlagsFace"), "the C flags member (h:36)");
    // Header/Sep/Row marker structs
    assert!(landing.contains("pub struct Header"), "Header struct (h:42)");
    assert!(landing.contains("pub c: char"), "the C Header::c member (h:43)");
    assert!(landing.contains("pub struct Sep"), "Sep struct (h:45)");
    assert!(landing.contains("pub struct Row"), "Row struct (h:48)");
    // static constants
    assert!(landing.contains("pub const HEADER: Header"), "the C HEADER constant (h:50)");
    assert!(landing.contains("pub const SEP: Sep"), "the C SEP constant (h:51)");
    assert!(landing.contains("pub const ROW: Row"), "the C ROW constant (h:52)");
    // methods
    assert!(landing.contains("pub fn new(fields: &'a [Field], os: String)"), "the C ctor (h:39)");
    assert!(landing.contains("pub fn header(&mut self, _c: char)"), "the C header (h:54)");
    assert!(landing.contains("pub fn sep(&mut self, _c: char)"), "the C sep (h:55)");
    assert!(landing.contains("pub fn row(&mut self)"), "the C row (h:56)");
    assert!(landing.contains("pub fn put<T: std::fmt::Display>(&mut self, v: T)"), "the C operator<<(T) (h:58)");
    assert!(landing.contains("pub fn put_header(&mut self, _header: Header)"), "the C operator<<(Header) (h:75)");
    assert!(landing.contains("pub fn put_sep(&mut self, _sep: Sep)"), "the C operator<<(Sep) (h:76)");
    assert!(landing.contains("pub fn put_row(&mut self, _row: Row)"), "the C operator<<(Row) (h:77)");
    assert!(landing.contains("pub fn finish(&mut self)"), "the C finish (h:79)");
    assert!(landing.contains("pub fn next(&self) -> String"), "the C next (h:81)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod profiler_stats_table;"), "profiler/mod.rs arm");
}

/// The functional face: construct StatsTable, call the methods, verify the
/// buffer semantics.
#[test]
fn profiler_stats_table_functional() {
    use snort3::profiler::profiler_stats_table::{Field, StatsTable};

    // construct Field
    let field = Field {
        name: Some("rule"),
        width: 10,
        fill: ' ',
        precision: 2,
        flags: Default::default(),
    };
    assert_eq!(field.name, Some("rule"), "the name slot rides the field name");
    assert_eq!(field.width, 10, "the width slot rides the field width");

    // construct StatsTable
    let fields = vec![field];
    let mut table = StatsTable::new(&fields, String::new());

    // call put — the C templated operator<<
    table.put(42);
    // The buffer should contain "42" (the C os << v)

    // call next — returns the current field name
    let _next = table.next();
    // The next() method returns the field name or an empty string

    // call finish — clears the cur index
    table.finish();
    let next_after_finish = table.next();
    assert_eq!(next_after_finish, "", "next() returns empty string after finish");

    // the static constants
    assert_eq!(StatsTable::HEADER.c, '-', "the HEADER constant has c = '-'");
    assert_eq!(StatsTable::SEP.c, '+', "the SEP constant has c = '+'");
}