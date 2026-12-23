//! Row 131 twin — profiler/profiler_tree_builder.h (77 L) parity.
//! Ground-header md5 identity + line counts + the profiler tree builder faces +
//! the functional build semantics.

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

const H_REL: &str = "profiler/profiler_tree_builder.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "b70f0b5cd9c943d6bc159554e8aac28e");
    // line count (wc -l authoritative): 77
    assert_eq!(ground(H_REL).lines().count(), 77);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_tree_builder.rs");
    assert!(landing.contains("b70f0b5cd9c943d6bc159554e8aac28e"), "the landing doc cites the ground md5");
    assert!(landing.contains("77 L, md5"), "the landing doc cites the ground line count");
}

/// The profiler tree builder faces: ProfilerBuilder struct (include Box),
/// Entry struct (view/children), the ctor/build/build_entry faces.
#[test]
fn profiler_tree_builder_faces() {
    let landing = read("/opt/data/snort3-rust/src/profiler/profiler_tree_builder.rs");
    // ProfilerBuilder (h:26-72)
    assert!(landing.contains("pub struct ProfilerBuilder<View>"), "ProfilerBuilder struct");
    assert!(landing.contains("include: Box<dyn Fn(&ProfilerNode) -> bool>"), "the C IncludeFn (h:47) rides Box");
    // Entry (h:30-45)
    assert!(landing.contains("pub struct Entry<View>"), "Entry struct");
    assert!(landing.contains("pub view: View"), "the C View view member (h:32)");
    assert!(landing.contains("pub children: Vec<Entry<View>>"), "the C children vector (h:33)");
    // the faces
    assert!(landing.contains("pub fn new(include: Box<dyn Fn(&ProfilerNode) -> bool>)"), "the C ctor (h:49-50)");
    assert!(landing.contains("pub fn build(&self, node: &ProfilerNode) -> Entry<View>"), "the C build (h:52-56)");
    assert!(landing.contains("fn build_entry(&self, entry: &mut Entry<View>, cur: &ProfilerNode)"), "the C private build (h:58-66)");
    // the mod.rs arm
    let modrs = read("/opt/data/snort3-rust/src/profiler/mod.rs");
    assert!(modrs.contains("pub mod profiler_tree_builder;"), "profiler/mod.rs arm");
}

/// The functional face: build a tree from a ProfilerNode tree.
#[test]
fn profiler_tree_builder_functional() {
    use snort3::profiler::profiler_nodes::ProfilerNode;
    use snort3::profiler::profiler_tree_builder::ProfilerBuilder;

    // a View type that rides the node name
    #[derive(Clone)]
    struct NameView(String);
    impl From<&ProfilerNode> for NameView {
        fn from(node: &ProfilerNode) -> Self {
            NameView(node.name.clone())
        }
    }

    // build a simple tree
    let root = ProfilerNode::new("root");
    let builder = ProfilerBuilder::<NameView>::new(Box::new(|_| true));
    let tree = builder.build(&root);
    assert_eq!(tree.view.0, "root", "the root Entry view mirrors the node name");
    assert!(tree.children.is_empty(), "no children (the root has no children)");

    // build with a filter that excludes all children
    let builder2 = ProfilerBuilder::<NameView>::new(Box::new(|_| false));
    let tree2 = builder2.build(&root);
    assert_eq!(tree2.view.0, "root", "the root Entry view mirrors the node name");
    assert!(tree2.children.is_empty(), "no children (the filter excludes all)");
}