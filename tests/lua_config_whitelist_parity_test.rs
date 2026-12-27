// lua_config_whitelist_parity_test.rs — unit E1b whitelist-globals twin
// (landed 2026-12-27).
//
// Ground faces (READ-ONLY @ /opt/data/snort3-src, md5/line pinned below):
//   * src/main/bootstrap.lua  md5 f103eca0a25ddfbf9066dfc9b71947e2, 172 L
//       — whitelist_append (:34-:46): iterate `list:gmatch("%S+")`, for each
//         word w that is a string AND matches `^%a` (letter start), call
//         `ffi.C.snort_whitelist_add_prefix(w)` if is_prefix else
//         `ffi.C.snort_whitelist_append(w)`.
//       — snort_whitelist_append (:48-:50) = whitelist_append(list, false).
//       — snort_whitelist_add_prefix (:52-:54) = whitelist_append(list, true).
//       — get_module_version (:67-:69) → ffi.C.get_module_version(name, type).
//   * src/managers/module_manager.cc md5 410e410b8b48acaf55f8b4f3b8a7aa83, 2270 L
//       — snort_whitelist_append (:647-:650) → Shell::allowlist_append(s,false).
//       — snort_whitelist_add_prefix (:652-:655) → Shell::allowlist_append(s,true).
//       — get_module_version (:683-:699): null name → -1; no module + no type
//         → -1; no module + type → api ? 0 : -1; module → api ? version : 0.
//   * src/main/shell.cc       md5 cb7f74e836c4e91542f89fdf0f8d9c10, 944 L
//       — Shell::allowlist_update (:904-:916): is_prefix → prefixes list;
//         !bootstrapped → internal_allowlist; else → allowlist (BTreeSet).
//
// The stock config pair calls ONLY `snort_whitelist_append(default_whitelist)`
// at snort_defaults.lua:1496 (measured: grep of ground lua/ finds no other
// whitelist_/path_/get_module_version call sites). Without these globals the
// config load dies with "attempt to call global 'snort_whitelist_append'
// (a nil value)". This twin proves the three whitelist globals + get_module_version
// are registered and callable on the eval state, AND that the seam-local
// WhitelistSink actually collects the letter-starting words with the correct
// is_prefix split (the gmatch/%S+ iteration + ^%a filter are exercised).
//
// Harness style follows the twin-test house convention
// (tests/lua_config_parity_test.rs): ground md5/line identity pins first, then
// the behavior legs.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/lua_config_parity_test.rs)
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

// ---------------------------------------------------------------------------
// Ground md5/line identity pins
// ---------------------------------------------------------------------------

#[test]
fn ground_bootstrap_lua_identity() {
    let path = format!("{}/main/bootstrap.lua", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(
        md5_hex(&bytes),
        "f103eca0a25ddfbf9066dfc9b71947e2",
        "bootstrap.lua md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 172, "bootstrap.lua line count");
}

#[test]
fn ground_module_manager_cc_identity() {
    let path = format!("{}/managers/module_manager.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(
        md5_hex(&bytes),
        "410e410b8b48acaf55f8b4f3b8a7aa83",
        "module_manager.cc md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 2270, "module_manager.cc line count");
}

#[test]
fn ground_shell_cc_identity() {
    let path = format!("{}/main/shell.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(
        md5_hex(&bytes),
        "cb7f74e836c4e91542f89fdf0f8d9c10",
        "shell.cc md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 944, "shell.cc line count");
}

// ---------------------------------------------------------------------------
// behavior legs — drive the whitelist globals through the WITH-CONTEXT seam
// (the bare eval_lua_config registers no bootstrap globals).
// ---------------------------------------------------------------------------

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("lua_config_whitelist_{}", tag));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create tmp dir");
    dir
}

/// Eval a Lua source through the WITH-CONTEXT seam (which registers the
/// whitelist family + get_module_version) and return the live state.
fn eval_with_globals(src: &str, tag: &str) -> mlua::Lua {
    let dir = tmp_dir(tag);
    let lua_path = dir.join("cfg.lua");
    fs::write(&lua_path, src).expect("write lua");

    let conf_files = snort3::parser::config_file::ConfFiles::default();
    let mut log = snort3::log::messages::LogEngine::default();
    snort3::managers::lua_config::eval_lua_config_with_context(
        lua_path.to_str().unwrap(),
        &conf_files,
        "",
        &mut log,
    )
    .expect("eval with whitelist globals must succeed")
}

#[test]
fn whitelist_globals_exist_and_are_callable() {
    // The required gate: the three whitelist globals must exist and be
    // callable on the eval state (the stock snort_defaults.lua:1496 calls
    // snort_whitelist_append(default_whitelist); a nil global here is the
    // exact crash this unit closes).
    let lua = eval_with_globals("-- no-op config\n", "callable");

    for name in [
        "whitelist_append",
        "snort_whitelist_append",
        "snort_whitelist_add_prefix",
        "get_module_version",
    ] {
        // get::<Function> fails with a type error when the global is absent
        // or not a function — existence AND callability are proven by the get.
        let _f: mlua::Function = lua
            .globals()
            .get(name)
            .unwrap_or_else(|e| panic!("global '{}' must exist and be a function: {}", name, e));
    }

    // Call snort_whitelist_append('tcp 80') directly on the state — must not
    // error (the task's required empirical assertion).
    let f: mlua::Function = lua.globals().get("snort_whitelist_append").unwrap();
    f.call::<()>((mlua::Value::String(lua.create_string("tcp 80").unwrap()),))
        .expect("snort_whitelist_append('tcp 80') must not error");
}

#[test]
fn sink_collects_letter_starting_words_main_list() {
    // Ground whitelist_append (bootstrap.lua :34-:46): only words matching
    // ^%a (letter start) pass; is_prefix=false → main allowlist.
    // "tcp 80 udp 443 http ftp" → tcp, udp, http, ftp pass; 80, 443 dropped.
    let lua = eval_with_globals(
        "snort_whitelist_append('tcp 80 udp 443 http ftp')\n",
        "main_list",
    );

    let sink = snort3::managers::lua_config::whitelist_sink(&lua)
        .expect("whitelist_sink must be stored on the state");
    let sink = sink.borrow();
    let main = sink.main_words();
    let want: Vec<String> = vec![
        "ftp".to_string(),
        "http".to_string(),
        "tcp".to_string(),
        "udp".to_string(),
    ];
    assert_eq!(
        &main, &want,
        "letter-starting words must land in the main allowlist (BTreeSet order); digits dropped"
    );
    assert!(
        sink.prefix_words().is_empty(),
        "is_prefix=false must not touch the prefix list"
    );
}

#[test]
fn sink_is_prefix_branch_splits_lists() {
    // Ground snort_whitelist_add_prefix (bootstrap.lua :52-:54) =
    // whitelist_append(list, true) → is_prefix arm → prefix allowlist.
    // "default_ 192.168." → default_ (letter) → prefix; 192.168. (digit) dropped.
    let lua = eval_with_globals(
        "snort_whitelist_add_prefix('default_ 192.168.')\n",
        "prefix_list",
    );

    let sink = snort3::managers::lua_config::whitelist_sink(&lua)
        .expect("whitelist_sink must be stored on the state");
    let sink = sink.borrow();
    assert_eq!(
        sink.prefix_words(),
        vec!["default_".to_string()],
        "letter-starting word must land in the prefix allowlist; digit word dropped"
    );
    assert!(
        sink.main_words().is_empty(),
        "is_prefix=true must not touch the main allowlist"
    );
}

#[test]
fn both_globals_accumulate_into_one_sink() {
    // The two delegate globals share ONE sink (the same Rc the closures hold).
    let lua = eval_with_globals(
        "snort_whitelist_append('alpha beta')\nsnort_whitelist_add_prefix('gamma delta')\n",
        "accumulate",
    );

    let sink = snort3::managers::lua_config::whitelist_sink(&lua)
        .expect("whitelist_sink must be stored on the state");
    let sink = sink.borrow();
    assert_eq!(sink.main_words(), vec!["alpha".to_string(), "beta".to_string()]);
    assert_eq!(sink.prefix_words(), vec!["delta".to_string(), "gamma".to_string()]);
}

#[test]
fn get_module_version_unknown_returns_minus_one() {
    // Ground get_module_version (module_manager.cc :683-:699) + port backing
    // (module_manager.rs :274): an unknown module name with no type → -1.
    // (No plugin is loaded in the test state, so every lookup misses.)
    let lua = eval_with_globals("-- no-op config\n", "module_version");

    let f: mlua::Function = lua.globals().get("get_module_version").unwrap();
    let name = lua.create_string("definitely_not_a_module").unwrap();
    let ret: i32 = f
        .call((mlua::Value::String(name), mlua::Value::Nil))
        .expect("get_module_version must be callable");
    assert_eq!(ret, -1, "unknown module, no type → -1 (module_manager.cc :690-:693)");
}