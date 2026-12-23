//! Row 149 twin — actions/actions_module.h (67 L) parity.
//! Ground-header md5 identity + line counts + the ActionsModule face.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    md5_rust(bytes)
}

fn md5_rust(input: &[u8]) -> String {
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
            let f2 = f.wrapping_add(a).wrapping_add(kk[i]).wrapping_add(m[g]);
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

const H_REL: &str = "actions/actions_module.h";

/// Ground header md5 identity (measured 2026-12-08 @ fe29cbe7403a).
#[test]
fn ground_header_identity() {
    assert_eq!(md5_hex(ground(H_REL).as_bytes()), "1526f97067d8b7561b60d8a21f437eed");
    // line count (wc -l authoritative): 67
    assert_eq!(ground(H_REL).lines().count(), 67);
}

/// The landing module's doc header cites the ground md5 + line count
/// verbatim (the re-pin-after-post-measurement law).
#[test]
fn landing_doc_cites_ground_identity() {
    let landing = read("/opt/data/snort3-rust/src/actions/actions_module.rs");
    assert!(landing.contains("1526f97067d8b7561b60d8a21f437eed"), "the landing doc cites the ground md5");
    assert!(landing.contains("67 L, md5"), "the landing doc cites the ground line count");
}

/// The actions module face: ActionsModule struct with add_action/get_counts/
/// get_pegs/prep_counts/counts_need_prep/is_aggregator/reset_stats methods.
#[test]
fn actions_module_faces() {
    let landing = read("/opt/data/snort3-rust/src/actions/actions_module.rs");
    // ActionsModule struct
    assert!(landing.contains("pub struct ActionsModule"), "the C ActionsModule class (h:36-64)");
    // Constants
    assert!(landing.contains("pub const ACTIONS_ARRAY_SIZE"), "the C ACTIONS_ARRAY_SIZE macro (h:31)");
    assert!(landing.contains("pub const MAX_ACTIONS"), "the C MAX_ACTIONS macro (h:32)");
    // Methods
    assert!(landing.contains("pub fn add_action"), "the C add_action method (h:44)");
    assert!(landing.contains("pub fn get_counts"), "the C get_counts method (h:46)");
    assert!(landing.contains("pub fn get_pegs"), "the C get_pegs method (h:47)");
    assert!(landing.contains("pub fn prep_counts"), "the C prep_counts method (h:49)");
    assert!(landing.contains("pub fn counts_need_prep"), "the C counts_need_prep method (h:51-52)");
    assert!(landing.contains("pub fn is_aggregator"), "the C is_aggregator method (h:54-55)");
    assert!(landing.contains("pub fn reset_stats"), "the C reset_stats method (h:57)");
    // the lib.rs arm
    let librs = read("/opt/data/snort3-rust/src/lib.rs");
    assert!(librs.contains("pub mod actions;"), "lib.rs arm");
}

/// The functional face: construct ActionsModule and exercise the methods.
#[test]
fn actions_module_functional() {
    use snort3::actions::actions_module::{ActionsModule, ACTIONS_ARRAY_SIZE, MAX_ACTIONS};
    use snort3::framework::counts::{CountType, PegInfo};

    // Constants
    assert_eq!(ACTIONS_ARRAY_SIZE, u8::MAX);
    assert_eq!(MAX_ACTIONS, u8::MAX - 1);

    // Construct
    let mut module = ActionsModule::new();

    // add_action with real pegs
    let test_pegs = [
        PegInfo { peg_type: CountType::Sum, name: "test", help: "test peg" },
        PegInfo { peg_type: CountType::End, name: "", help: "" },
    ];
    module.add_action("test", &test_pegs);

    // get_counts returns a slice
    let counts = module.get_counts();
    assert_eq!(counts.len(), ACTIONS_ARRAY_SIZE as usize);
    assert_eq!(counts[0], 0); // initialized to 0

    // get_pegs returns a slice with the aggregated pegs
    let pegs = module.get_pegs();
    assert_eq!(pegs.len(), ACTIONS_ARRAY_SIZE as usize);
    assert_eq!(pegs[0].name, "test");
    assert_eq!(pegs[1].peg_type, CountType::End); // terminated with END

    // prep_counts (no-op stub for now)
    module.prep_counts(false);

    // counts_need_prep
    assert!(module.counts_need_prep());

    // is_aggregator
    assert!(module.is_aggregator());

    // reset_stats
    module.reset_stats();
    assert_eq!(module.get_counts()[0], 0); // reset to 0
}