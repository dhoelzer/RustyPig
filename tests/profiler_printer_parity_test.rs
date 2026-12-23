//! Row 138 twin — profiler/profiler_printer.h (186 L) parity.
//! Ground-header md5 identity + line counts + the profiler printer face.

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

const H_REL: &str = "profiler/profiler_printer.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "05f333a4479e735fbd724cbb386f5c65");
    // line count (wc -l authoritative): 186
    assert_eq!(ground(H_REL).lines().count(), 186);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_printer.rs");
    assert!(landing.contains("05f333a4479e735fbd724cbb386f5c65"), "the landing doc cites the ground md5");
    assert!(landing.contains("186 L, md5"), "the landing doc cites the ground line count");
}

/// The profiler printer face: the ProfilerSorter and ProfilerPrinter structs,
/// their fields, and their methods.
#[test]
fn profiler_printer_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_printer.rs");
    // The ProfilerSorter struct
    assert!(landing.contains("pub struct ProfilerSorter<View>"), "the C ProfilerSorter struct (h:37)");
    assert!(landing.contains("pub name: String,"), "the C name member (h:42)");
    assert!(landing.contains("pub sort: Option<SortFn<View>>,"), "the C sort member (h:43)");
    // The ProfilerSorter methods
    assert!(landing.contains("pub fn new(name: String, sort: Option<SortFn<View>>) -> Self"), "the C ctor (h:37-55)");
    assert!(landing.contains("pub fn is_set(&self) -> bool"), "the C operator bool (h:45-46)");
    assert!(landing.contains("pub fn compare(&self, lhs: &View, rhs: &View) -> bool"), "the C operator() (h:51-54)");
    // The ProfilerPrinter struct
    assert!(landing.contains("pub struct ProfilerPrinter<View>"), "the C ProfilerPrinter class (h:59)");
    assert!(landing.contains("fields: Option<*const super::profiler_stats_table::Field>,"), "the C fields member (h:179)");
    assert!(landing.contains("print: Option<PrintFn<View>>,"), "the C print member (h:180)");
    assert!(landing.contains("sort: ProfilerSorter<View>,"), "the C sort member (h:181)");
    assert!(landing.contains("total: f32,"), "the C total member (h:182)");
    assert!(landing.contains("print_t: Option<PrintTableFn>,"), "the C print_t member (h:183)");
    // The ProfilerPrinter methods
    assert!(landing.contains("pub fn new(\n        fields: Option<*const super::profiler_stats_table::Field>,"), "the C ctor (h:67-68)");
    assert!(landing.contains("pub fn print_table(&mut self, _title: &str, _root: &mut super::profiler_tree_builder::Entry<View>, _count: u32, _max_depth: i32)"), "the C print_table (h:70-100)");
    assert!(landing.contains("pub fn print_recursive(&self, _root: &super::profiler_tree_builder::Entry<View>, _cur: &mut super::profiler_tree_builder::Entry<View>, _layer: i32, _count: u32, _max_depth: i32)"), "the C print_recursive (h:102-109)");
    assert!(landing.contains("pub fn print_children(&self, _root: &super::profiler_tree_builder::Entry<View>, _cur: &mut super::profiler_tree_builder::Entry<View>, _layer: i32, _count: u32, _max_depth: i32)"), "the C print_children (h:111-132)");
    assert!(landing.contains("pub fn print_row(&self, _root: &super::profiler_tree_builder::Entry<View>, _cur: &super::profiler_tree_builder::Entry<View>, _layer: i32, _num: u32)"), "the C print_row (h:134-171)");
    assert!(landing.contains("pub fn get_total(&self) -> f32"), "the C get_total (h:173-175)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod profiler_printer;"), "profiler/mod.rs arm");
}

/// The functional face: construct ProfilerSorter and ProfilerPrinter, call
/// the methods, verify the semantics.
#[test]
fn profiler_printer_functional() {
    use snort3::profiler::profiler_printer::{ProfilerSorter, ProfilerPrinter};

    // construct ProfilerSorter with a sort function
    fn sort_fn(lhs: &i32, rhs: &i32) -> bool {
        lhs > rhs
    }
    let sorter = ProfilerSorter::new("test".to_string(), Some(sort_fn));
    assert_eq!(sorter.name, "test", "sorter name");
    assert!(sorter.is_set(), "sorter is_set");
    assert!(sorter.compare(&2, &1), "sorter compare");

    // construct ProfilerSorter without a sort function
    let sorter2 = ProfilerSorter::<i32>::new("empty".to_string(), None);
    assert!(!sorter2.is_set(), "sorter2 is_set");

    // construct ProfilerPrinter
    let printer = ProfilerPrinter::new(
        None,
        None,
        sorter,
        None,
    );
    assert_eq!(printer.get_total(), 0.0, "printer total");
}