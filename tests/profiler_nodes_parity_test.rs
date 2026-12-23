//! Row 130 twin — profiler/profiler_nodes.h (116 L) parity.
//! Ground-header md5 identity + line counts + the profiler node-tree faces +
//! the functional register/get/child semantics.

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

const H_REL: &str = "profiler/profiler_nodes.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "bb08b173198fe9790361993a47acedf5");
    // line count (wc -l authoritative): 116
    assert_eq!(ground(H_REL).lines().count(), 116);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_nodes.rs");
    assert!(landing.contains("bb08b173198fe9790361993a47acedf5"), "the landing doc cites the ground md5");
    assert!(landing.contains("116 L, md5"), "the landing doc cites the ground line count");
}

/// The profiler node-tree faces: ProfilerNode struct (name/children/getter/
/// stats), ProfilerNodeMap struct (nodes HashMap), the ctor/is_set/add_child/
/// get_children/register_node/get_root/get_node faces.
#[test]
fn profiler_node_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_nodes.rs");
    // ProfilerNode (h:37-74)
    assert!(landing.contains("pub struct ProfilerNode"), "ProfilerNode struct");
    assert!(landing.contains("pub name: String"), "the C name member (h:66)");
    assert!(landing.contains("pub children: Vec<usize>"), "the C children vector (h:71)");
    assert!(landing.contains("pub getter: Option<usize>"), "the C getter (h:72)");
    assert!(landing.contains("pub stats: ProfileStatsFace"), "the C stats (h:73) fold");
    // ProfilerNodeMap (h:82-114)
    assert!(landing.contains("pub struct ProfilerNodeMap"), "ProfilerNodeMap struct");
    assert!(landing.contains("pub nodes: Vec<(String, ProfilerNode)>"), "the C map_type (h:113) rides the ordered Vec");
    // the faces
    assert!(landing.contains("pub fn new(key: &str)"), "the C ctor (h:40-41)");
    assert!(landing.contains("pub fn is_set(&self) -> bool"), "the C is_set (h:46-47)");
    assert!(landing.contains("pub fn add_child(&mut self, index: usize)"), "the C add_child (h:60-61)");
    assert!(landing.contains("pub fn get_children(&self)"), "the C get_children (h:63-64)");
    assert!(landing.contains("pub fn register_node(&mut self"), "the C register_node (h:93)");
    assert!(landing.contains("pub fn get_root(&self)"), "the C get_root (h:108)");
    assert!(landing.contains("pub fn get_node(&mut self"), "the C get_node (h:111)");
    // the lib.rs + mod.rs arms
    let librs = read("/opt/data/snort3-rust/src/lib.rs");
    assert!(librs.contains("pub mod profiler;"), "lib.rs arm");
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod profiler_nodes;"), "profiler/mod.rs arm");
}

/// The functional face: register nodes, get_root, add_child, is_set.
#[test]
fn profiler_node_functional() {
    use snort3::profiler::profiler_nodes::{ProfilerNode, ProfilerNodeMap};

    // the C ctor (h:40-41)
    let node = ProfilerNode::new("root");
    assert_eq!(node.name, "root", "the C name member mirrors");
    assert!(!node.is_set(), "the C is_set false (no getter)");

    // the C add_child (h:60-61)
    let mut node2 = ProfilerNode::new("child");
    node2.add_child(42);
    assert_eq!(node2.get_children(), &[42usize], "the C add_child rides an index");
    node2.getter = Some(0x1234);
    assert!(node2.is_set(), "the C is_set true (getter present)");

    // the C operator== (h:76-77) compares by name
    assert_eq!(ProfilerNode::new("a"), ProfilerNode::new("a"), "the C operator== rides name");
    assert_ne!(ProfilerNode::new("a"), ProfilerNode::new("b"), "the C operator!= rides name");

    // the C ProfilerNodeMap register_node (h:93) + get_root (h:108)
    let mut map = ProfilerNodeMap::default();
    assert!(map.get_root().is_none(), "an empty registry has no root");
    map.register_node("root", "root_name", None);
    map.register_node("child", "child_name", None);
    assert!(map.get_root().is_some(), "the C get_root rides the first node");
    assert_eq!(map.get_root().unwrap().name, "root", "the root node name mirrors (insertion-order deterministic)");

    // the C get_node (h:111)
    assert!(map.get_node("root").is_some(), "the C get_node finds the registered node");
    assert!(map.get_node("child").is_some(), "the C get_node finds the second node");
    assert!(map.get_node("missing").is_none(), "the C get_node returns None for missing");

    // re-register mutates in place (no duplicate entry)
    let n = map.nodes.len();
    map.register_node("root", "renamed", None);
    assert_eq!(map.nodes.len(), n, "re-register mutates in place — no duplicate");
}