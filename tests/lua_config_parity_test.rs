// lua_config_parity_test.rs — the snort.lua load+eval leg twin (2026-12-23).
//
// Ground faces (READ-ONLY @ /opt/data/snort3-src, md5-pinned below):
//   * src/main/shell.cc        md5 cb7f74e836c4e91542f89fdf0f8d9c10, 944 L
//       — Shell::load_config (:527): the 0x1B bytecode reject (:530-:537),
//         the luaL_loadfile "can't load %s: %s" arm (:540-:544), the
//         lua_pcall "can't init %s: %s" arm (:552-:556).
//   * src/parser/parser.cc     md5 a5971227f684eb2217792851a96a46f3, 908 L
//       — ParseSnortConf (:327): the empty-fname skip arm (:355).
//   * src/parser/config_file.cc md5 27d793536e8d4973e906a66e924e4022 — the
//         lua_conf file-static face (get_snort_conf :40-:42).
//
// The twin proves the landed managers::lua_config::eval_lua_config (the
// mlua/LuaJIT binding of the ground's Lua dependency) over three files:
// a snort.lua-shaped source (globals read back), a 0x1B-leading bytecode
// file (the "bytecode is not allowed" reject), and a lua syntax error
// (an error, never a panic). Harness style follows the twin-test house
// convention (tests/mitigator_exception_parity_test.rs): ground md5/line
// identity pins first, then the behavior legs.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/mitigator_exception_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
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

#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

#[test]
fn ground_shell_cc_identity() {
    let path = format!("{}/main/shell.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "cb7f74e836c4e91542f89fdf0f8d9c10", "shell.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 944, "shell.cc line count");
}

#[test]
fn ground_parser_cc_identity() {
    let path = format!("{}/parser/parser.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "a5971227f684eb2217792851a96a46f3", "parser.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 908, "parser.cc line count");
}

#[test]
fn ground_config_file_cc_identity() {
    let path = format!("{}/parser/config_file.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "27d793536e8d4973e906a66e924e4022", "config_file.cc md5");
}

// ---------------------------------------------------------------------------
// the behavior legs — the landed eval_lua_config over three file shapes
// ---------------------------------------------------------------------------

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("lua_config_parity_{}", tag));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create tmp dir");
    dir
}

#[test]
fn snort_lua_shaped_file_evaluates_and_globals_read_back() {
    // The snort.lua-shaped source: HOME_NET string global + alert_fast table
    // with a bool field (the twin's contract per the task spec).
    let dir = tmp_dir("ok");
    let lua_path = dir.join("snort.lua");
    fs::write(
        &lua_path,
        b"HOME_NET = '10.0.0.0/8'\nalert_fast = { file = true }\n",
    )
    .expect("write snort.lua");

    let lua = snort3::managers::lua_config::eval_lua_config(lua_path.to_str().unwrap())
        .expect("snort.lua eval must succeed");

    assert_eq!(
        snort3::managers::lua_config::get_string_global(&lua, "HOME_NET").as_deref(),
        Some("10.0.0.0/8"),
        "HOME_NET must read back as the lua-assigned string"
    );
    assert_eq!(
        snort3::managers::lua_config::get_bool_table_field(&lua, "alert_fast", "file"),
        Some(true),
        "alert_fast.file must read back as true"
    );
}

#[test]
fn bytecode_file_is_rejected() {
    // shell.cc :530-:537: the first byte 0x1B (ESC — compiled Lua bytecode
    // signature) must yield "bytecode is not allowed %s".
    let dir = tmp_dir("bytecode");
    let lua_path = dir.join("compiled.lua");
    // a LUAC-shaped blob: 0x1B 'L' 'U' 'a' + junk
    fs::write(&lua_path, [0x1Bu8, b'L', b'U', b'a', 0x01, 0x02, 0x03]).expect("write bytecode");

    let err = snort3::managers::lua_config::eval_lua_config(lua_path.to_str().unwrap())
        .expect_err("0x1B-leading file must be rejected");
    let msg = err.message();
    assert!(
        msg.contains("bytecode is not allowed"),
        "error text must mirror shell.cc :534, got: {}",
        msg
    );
    assert!(
        msg.contains(lua_path.to_str().unwrap()),
        "error text must carry the file path, got: {}",
        msg
    );
}

#[test]
fn lua_syntax_error_returns_error_not_panic() {
    // A file that fails luaL_loadfile / the pcall must surface as an Err
    // (the "can't load"/"can't init" arms), never a panic.
    let dir = tmp_dir("syntax");
    let lua_path = dir.join("bad.lua");
    fs::write(&lua_path, b"HOME_NET = = '10.0.0.0/8'\n").expect("write bad lua");

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        snort3::managers::lua_config::eval_lua_config(lua_path.to_str().unwrap())
    }));
    let result = result.expect("eval_lua_config must not panic on a syntax error");
    let err = result.expect_err("a lua syntax error must surface as an error");
    let msg = err.message();
    assert!(
        msg.contains("can't load") || msg.contains("can't init"),
        "error text must mirror the shell.cc :542/:554 arms, got: {}",
        msg
    );
}

#[test]
fn empty_path_is_not_a_bytecode_reject() {
    // The ground's empty-fname arm (parser.cc :355 `if (*fname)`) skips the
    // file leg entirely; the eval leg must never treat an empty path as the
    // bytecode reject. (Nonexistent-file open failure falls through to the
    // load arm, mirroring the ground's ifstream-eof posture.)
    let err = snort3::managers::lua_config::eval_lua_config("").unwrap_err();
    assert!(
        !err.message().contains("bytecode is not allowed"),
        "empty path must not hit the bytecode arm, got: {}",
        err.message()
    );
}