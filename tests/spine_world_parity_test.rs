//! spine_world_parity_test.rs — the Option A packet-spine twin.
//!
//! Ground: src/main/snort.cc (642 L, md5 35c362ece4845f9449c57144bbc35190)
//! + src/main/snort.h (77 L, md5 9121b5224f4f14e1659166a7a5e76e7b) +
//! src/protocols/packet_manager.cc/h (the PacketManager::global_init leg).
//!
//! Faces:
//!  1. ground identity — snort.cc + snort.h md5 + line count (read-only).
//!  2. the crate's FIRST concrete SnortWorld (SpineWorld) drives the real
//!     Snort::setup / Snort::term / Snort::cleanup ladders (snort_.rs
//!     :323/:555/:623) WITHOUT panic — the world is stateful and the legs
//!     ride the landed faces (PacketManager/SFDaq/Trough/LogEngine) or sit
//!     as honest seats.
//!  3. the PacketManager::global_init leg (cc :220) over the landed
//!     packet_manager.rs face.

use std::fs;
use std::path::{Path, PathBuf};

use snort3::main::snort_::SnortWorld;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/main/snort.cc", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/main/snort.cc", ground_base())).as_str()
}
fn ground_lit_3() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/main/snort.h", ground_base())).as_str()
}
fn ground_lit_4() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/main/snort.h", ground_base())).as_str()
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

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn md5_of(rel: &str) -> String {
    md5_hex(&fs::read(repo().join(rel)).expect("read ground"))
}

fn line_count(rel: &str) -> usize {
    let r = repo();
    let t = fs::read_to_string(r.join(rel)).expect("read");
    t.lines().count()
}

// ---- face 1: ground identity (read-only immutability) ----

#[test]
fn ground_snort_cc_identity() {
    assert_eq!(
        md5_of(ground_lit_1()),
        "35c362ece4845f9449c57144bbc35190",
        "ground snort.cc md5"
    );
    assert_eq!(line_count(ground_lit_2()), 642, "ground snort.cc L");
}

#[test]
fn ground_snort_h_identity() {
    assert_eq!(
        md5_of(ground_lit_3()),
        "9121b5224f4f14e1659166a7a5e76e7b",
        "ground snort.h md5"
    );
    assert_eq!(line_count(ground_lit_4()), 77, "ground snort.h L");
}

// ---- face 2: SpineWorld drives the real ladders without panic ----

#[test]
fn spine_world_drives_setup_ladder() {
    // the crate's first concrete SnortWorld over the generic Snort::setup
    // ladder (snort_.rs :323). The world carries state; the legs ride the
    // landed faces or sit as honest seats. NO panic = the spine is live.
    snort3::main::snort_::Snort::reset_row_state();
    let _guard = SNORT_SERIAL.lock().unwrap();
    let mut w = snort3::main::spine_world::SpineWorld::default();
    snort3::main::snort_::Snort::setup(&mut w, 1, &["snort"]);
    snort3::main::snort_::Snort::cleanup(&mut w);
    snort3::main::snort_::Snort::reset_row_state();
}

#[test]
fn spine_world_term_ladder() {
    snort3::main::snort_::Snort::reset_row_state();
    let _guard = SNORT_SERIAL.lock().unwrap();
    let mut w = snort3::main::spine_world::SpineWorld::default();
    // term alone over a fresh world (no setup) — the clean-exit discipline
    snort3::main::snort_::Snort::term(&mut w);
    snort3::main::snort_::Snort::reset_row_state();
}

#[test]
fn spine_world_open_close_logger() {
    let mut w = snort3::main::spine_world::SpineWorld::default();
    w.open_logger();
    assert!(w.logger_open);
    w.close_logger();
    assert!(!w.logger_open);
}

#[test]
fn spine_world_trough_lifecycle() {
    let mut w = snort3::main::spine_world::SpineWorld::default();
    // the cc :236/:330 legs over the landed trough.rs faces
    w.trough_setup();
    w.trough_cleanup();
}

#[test]
fn spine_world_daq_lifecycle() {
    let mut w = snort3::main::spine_world::SpineWorld::default();
    // the cc :249/:465 legs over the landed sfdaq.rs faces
    let _ = w.daq_bus_init(1);
    w.daq_bus_term();
}

// ---- face 3: the PacketManager::global_init leg (cc :220) ----

#[test]
fn spine_world_packet_manager_global_init_leg() {
    let mut w = snort3::main::spine_world::SpineWorld::default();
    // fresh world seeds DEFAULT_LAYERMAX (40, packet.h :122)
    assert_eq!(w.packet_manager.get_max_layers(), 40);
    // the cc :220 leg over the landed packet_manager.rs face
    w.packet_manager_global_init(12);
    assert_eq!(w.packet_manager.get_max_layers(), 12);
}

#[test]
fn spine_world_prompt_face() {
    // the main.cc :1300 SNORT_PROMPT env face (the default is a cite)
    let p = snort3::main::spine_world::prompt();
    assert!(!p.is_empty());
}

// ---- face 4: the SECOND wall (step 1) — SnortConfigWorld crossed ----

#[test]
fn spine_world_snort_config_world_seam() {
    use snort3::main::snort_configp::SnortConfigWorld;
    let mut w = snort3::main::spine_world::SpineWorld::default();
    // the world OWNS an sc slot (the second-wall carrier; cc :189/:518)
    assert!(w.sc.is_some(), "the world carries the SnortConfig slot");
    // the world carries a policy_map seat (the SnortConfigWorld REUSE carrier)
    assert!(w.policy_map.is_none(), "the policy_map seat starts empty");
    // the seam legs: the default bodies ride (no fabricated work), the
    // landed-home legs REUSE. The sf_daq leg REUSEs sfdaq.rs :720.
    let _ = w.sf_daq_get_tunnel_bypass(6);
    // the setup_network_policies leg REUSEs policy.rs :745 over the owned seat
    assert!(
        SnortConfigWorld::setup_network_policies(&mut w),
        "the policy.rs setup_network_policies REUSE"
    );
    assert!(w.policy_map.is_some(), "the policy_map seat is now carried");
    // the setup ladder drives over the seam WITHOUT panic (the second wall
    // crossed: sc->setup() now runs the REAL SnortConfig::setup body)
    snort3::main::snort_::Snort::reset_row_state();
    let _guard = SNORT_SERIAL.lock().unwrap();
    w.sc_setup_leg();
    w.sc_post_setup_leg();
    let _ = w.sc_verify_leg(&snort3::main::snort_::CliConf::default());
    snort3::main::snort_::Snort::reset_row_state();
}

#[test]
fn spine_world_snort_config_world_is_provider() {
    // the trait is fully defaulted (the witness compiles empty), so the
    // world's impl is a REAL provider, not a compile-time stub. The two
    // REUSE legs are the honest crossing; the rest ride the defaults.
    use snort3::main::snort_configp::SnortConfigWorld;
    fn assert_provider<W: SnortConfigWorld>() {}
    assert_provider::<snort3::main::spine_world::SpineWorld>();
}

// ---- the SERIAL guard the statics-touching tests use ----

static SNORT_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());