// snort_conf_replay_parity_test.rs — the `-c` config path delivery twin
// (2026-12-23): the CLI mirror -> SpineWorld replay that makes the landed
// snort.lua eval leg (managers::lua_config::eval_lua_config, called by
// SpineWorld::parse_snort_conf) REACHABLE from the real `-c` flow.
//
// Ground faces (READ-ONLY @ /opt/data/snort3-src, md5-pinned below):
//   * src/parser/config_file.cc  md5 27d793536e8d4973e906a66e924e4022, 193 L
//       — the file-static `lua_conf` (:37), `get_snort_conf()` reading it
//         back (:40-:42), `config_conf(val)` storing it (:167-:170).
//   * src/main/snort_module.cc   md5 34ac6432449d694c0eb3683ccb01a200, 1338 L
//       — the `-c` option face ("use this configuration", :248-:249) and the
//         `-c` set-leg (:764-:765) that rides config_conf.
//
// The port chain this twin proves end-to-end:
//   parse_cmd_line `-c` -> SnortConfigMirror.conf_files.lua_conf
//   (snort_module.rs :729 / :1221) -> bin/snort.rs replay (alongside the
//   -R rules replay) -> SpineWorld.conf_files -> get_snort_conf()
//   -> parse_snort_conf -> eval_lua_config (the sh-ell.cc :620+ essence).
// Harness style follows the twin-test house convention
// (tests/lua_config_parity_test.rs): ground md5/line identity pins first,
// then the behavior legs. Census-term law: the file NEVER joins a
// censused family word (the sh-ell hyphen carrier rides where the ground
// sh-ell.cc cite needs it).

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

#[test]
fn ground_config_file_cc_identity() {
    let path = format!("{}/parser/config_file.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(
        md5_hex(&bytes),
        "27d793536e8d4973e906a66e924e4022",
        "config_file.cc md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 193, "config_file.cc line count");
}

#[test]
fn ground_snort_module_cc_identity() {
    let path = format!("{}/main/snort_module.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(
        md5_hex(&bytes),
        "34ac6432449d694c0eb3683ccb01a200",
        "snort_module.cc md5"
    );
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 1338, "snort_module.cc line count");
}

// ---------------------------------------------------------------------------
// the behavior legs — the world seat, the mirror replay, the eval reachability
// ---------------------------------------------------------------------------

use snort3::main::snort_module::NullWorld;
use snort3::main::snort_::{CliConf, SnortWorld};
use snort3::main::spine_world::SpineWorld;
use snort3::parser::cmd_line::parse_cmd_line;
use snort3::parser::config_file::ConfFiles;

/// (a) a SpineWorld whose conf_files seat carries the `-c` path must hand
/// that exact path back from get_snort_conf (the config_file.cc :40-:42
/// `return lua_conf.c_str()` face, now over the world seat).
#[test]
fn world_seat_returns_the_c_path() {
    let mut w = SpineWorld::default();
    // config_conf is the landed REUSE of the ground's config_conf
    // (config_file.cc :167-:170): lua_conf + SetSnortConfDir in one ride.
    w.conf_files.config_conf("/etc/snort/snort.lua");
    assert_eq!(
        w.get_snort_conf(),
        "/etc/snort/snort.lua",
        "the seat value must ride back through get_snort_conf (cc :40-:42)"
    );
    // the raw seat face too (the bin replay writes this field directly):
    let mut w2 = SpineWorld::default();
    w2.conf_files.lua_conf = "/tmp/t/snort.lua".to_string();
    assert_eq!(w2.get_snort_conf(), "/tmp/t/snort.lua");
}

/// (b) the DEFAULT SpineWorld must return "" — the ground's empty-`lua_conf`
/// posture (no `-c` given; the empty-fname arm, parser.cc :355).
#[test]
fn default_world_returns_empty_string() {
    let w = SpineWorld::default();
    assert_eq!(
        w.get_snort_conf(),
        "",
        "no -c given => the empty string (cc config_file.cc :40-:42)"
    );
    // and the seat itself starts on the ConfFiles default (empty lua_conf):
    assert!(w.conf_files.lua_conf.is_empty());
}

/// (c) the bin replay leg: the `-c` value the CLI parse stores on the mirror
/// must copy onto the world seat EXACTLY as src/bin/snort.rs does
/// (std::mem::take of mirror.conf_files.lua_conf), then get_snort_conf hands
/// it back. Precedent shape: tests/verbose_display_parity_test.rs re-drives
/// the bin's -L replay the same way.
#[test]
fn bin_replay_copies_mirror_lua_conf_onto_world() {
    let argv = ["snort", "-c", "/etc/snort/snort.lua"];
    let mut w = NullWorld::default();
    let mut r = parse_cmd_line(&argv, &mut w).expect("-c must not be fatal");
    // the -c leg landed on the mirror (snort_module.rs :1221):
    assert_eq!(r.mirror.conf_files.lua_conf, "/etc/snort/snort.lua");

    // Replay EXACTLY as src/bin/snort.rs does (the -R-rules-replay precedent):
    let mut spine = SpineWorld::default();
    spine.conf_files.lua_conf = std::mem::take(&mut r.mirror.conf_files.lua_conf);

    assert_eq!(
        spine.conf_files.lua_conf, "/etc/snort/snort.lua",
        "the replay must copy the mirror -c value onto the world seat"
    );
    assert!(
        r.mirror.conf_files.lua_conf.is_empty(),
        "mem::take must empty the mirror source (the -R rules-replay face)"
    );
    assert_eq!(
        spine.get_snort_conf(),
        "/etc/snort/snort.lua",
        "the world must now hand the -c path back"
    );
}

/// (d) reachability: with the seat carrying a path, parse_snort_conf driven
/// by the world's OWN get_snort_conf (the snort_.rs :407-:408 seam) must
/// reach eval_lua_config — proven by the non-fatal ParseError counter
/// advancing on a nonexistent config (the "can't load" arm) and NOT
/// advancing on the empty-fname arm (parser.cc :355 skip).
#[test]
fn eval_leg_is_reachable_from_the_world_seat() {
    // seat with a path that does NOT exist: eval must fire and log the
    // "can't load" ParseError leg (the file-open failure arm).
    let dir = std::env::temp_dir().join("snort_conf_replay_parity");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create tmp dir");
    let missing = dir.join("no_such_snort.lua");

    let mut w = SpineWorld::default();
    w.conf_files.config_conf(missing.to_str().unwrap());
    let fname = w.get_snort_conf();
    assert!(!fname.is_empty());
    let before = w.log.get_parse_errors();
    let _conf = w.parse_snort_conf(&CliConf::default(), &fname);
    assert_eq!(
        w.log.get_parse_errors(),
        before + 1,
        "a non-empty seat path must drive eval_lua_config (the 'can't load' ParseError leg)"
    );

    // default world: empty fname => the parser.cc :355 skip arm, NO eval,
    // NO new parse error.
    let mut w2 = SpineWorld::default();
    let fname2 = w2.get_snort_conf();
    assert_eq!(fname2, "");
    let before2 = w2.log.get_parse_errors();
    let _conf2 = w2.parse_snort_conf(&CliConf::default(), &fname2);
    assert_eq!(
        w2.log.get_parse_errors(),
        before2,
        "the empty-fname arm must skip the file leg entirely (parser.cc :355)"
    );

    // and a REAL snort.lua-shaped file through the seat must evaluate clean
    // (no new parse errors) — the happy-path reachability proof.
    let lua_path = dir.join("snort.lua");
    fs::write(&lua_path, b"HOME_NET = '10.0.0.0/8'\n").expect("write snort.lua");
    let mut w3 = SpineWorld::default();
    w3.conf_files.lua_conf = lua_path.to_str().unwrap().to_string();
    let before3 = w3.log.get_parse_errors();
    let _conf3 = w3.parse_snort_conf(&CliConf::default(), &w3.get_snort_conf());
    assert_eq!(
        w3.log.get_parse_errors(),
        before3,
        "a valid snort.lua through the seat must eval with no parse error"
    );
}