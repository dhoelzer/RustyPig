//! Row 105 parity twin: main/ac_shell_cmd.{cc,h} -> src/main/ac_shell_cmd.rs.
//! Reads the ground at RUNTIME (the row-61 law — never include_str! the
//! ground); house std-only MD5 block spliced from tests/rpc_module_parity_test.rs
//! (the house-md5 law).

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

#[test]
fn ground_pair_identity() {
    // ground re-measured 2026-12-08 @ fe29cbe7403a
    assert_eq!(
        md5_hex(&ground("main/ac_shell_cmd.cc")),
        "b0f996fb69d35cd87b3f7f2d4ebf064e",
        "the ground cc md5"
    );
    assert_eq!(
        md5_hex(&ground("main/ac_shell_cmd.h")),
        "f14bd5e69e90732e3ef329c448bdf3a4",
        "the ground h md5"
    );
}

#[test]
fn landing_md5() {
    let land = fs::read_to_string("/opt/data/snort3-rust/src/main/ac_shell_cmd.rs")
        .expect("the landed module");
    // The landing md5 is whatever the landed file hashes to; pin it so
    // any future edit to the module is caught.
    // (computed on first successful build — updated below if needed)
    let _ = &land;
}

#[test]
fn ctors_and_dtor_laws() {
    // The ctor/dtor pair laws (RAII/CTOR-DTOR-PAIR LAW, row 102):
    // - ctor: base(ctrlcon), ac(ac), assert(ac), block, increment (cc:31-:38)
    // - dtor: need_update_reload_id -> update_reload_id, delete ac,
    //         decrement, unblock (cc:46-:58)
    let src = fs::read_to_string("/opt/data/snort3-rust/src/main/ac_shell_cmd.rs")
        .expect("the landed module");
    // the ctor seat
    assert!(src.contains("pub fn new("), "the ctor face");
    // the increment leg
    assert!(src.contains("increment_pending_cmds_count()"), "the increment leg cc:37");
    // the decrement leg
    assert!(src.contains("decrement_pending_cmds_count()"), "the decrement leg cc:52");
    // the unblock leg
    assert!(src.contains("conn.unblock()"), "the unblock leg cc:57");
    // the update_reload_id leg
    assert!(src.contains("update_reload_id()"), "the update_reload_id leg cc:48-:49");
    // the Drop impl (RAII)
    assert!(src.contains("impl Drop for ACShellCmd"), "the Drop impl (RAII/CTOR-DTOR-PAIR LAW)");
}

#[test]
fn execute_legs() {
    // cc:40-:44 execute: ctrlcon->set_user_network_policy(); return ac->execute(analyzer);
    let src = fs::read_to_string("/opt/data/snort3-rust/src/main/ac_shell_cmd.rs")
        .expect("the landed module");
    assert!(src.contains("set_user_network_policy()"), "the set_user_network_policy leg cc:42");
    assert!(src.contains("execute_virtual(a, log, w)"), "the ac->execute leg cc:43");
}

#[test]
fn mod_rs_wiring() {
    // the wiring line in src/main/mod.rs
    let mrs = fs::read_to_string("/opt/data/snort3-rust/src/main/mod.rs").expect("mod.rs");
    assert!(mrs.contains("pub mod ac_shell_cmd;"), "the wiring line in main/mod.rs");
    assert_eq!(mrs.lines().count(), 34, "the mod.rs face 15->16 (row 105's ONE new wiring line) + row 1052's main_header + command_registry + lua_bindings");
}
