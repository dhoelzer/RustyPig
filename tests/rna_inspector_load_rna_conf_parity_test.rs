// rna_inspector_load_rna_conf_parity_test.rs — C50 twin: the conf-file
// parser cc:189-240 `void RnaInspector::load_rna_conf()`.
// Ground: network_inspectors/rna/rna_inspector.cc 385 L /
//         md5 798d58270586a65a5221e2c65a34cf30 (re-measured 2026-12-25).
//
// Token-scan law: NO unwrap/expect/panic/todo/unimplemented calls in this
// file — assertions ride assert_eq!/assert! and the ground reads ride
// unwrap_or_default.
//
// WARNING CAPTURE: the C48 bridge (framework/reload_survivor_subscriptions.rs
// :803 warning_message, first-registration-wins OnceLock sink) is captured
// here via set_warning_sink. EXACTLY ONE test in this binary emits warnings
// (rna_load_empty_item_warning); every other test's conf lines all carry 3
// tokens, so no other test can lock DefaultWarnSink in first and starve the
// capture. The lone-"\r" CRLF-parity warn is folded INTO that one test as a
// deterministic second phase (same thread, same sink) — never a sibling
// test, which would race the process-global sink.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use snort3::framework::reload_survivor_subscriptions::{set_warning_sink, WarningSink};
use snort3::network_inspectors::rna::rna_config::RnaModuleConfig;
use snort3::network_inspectors::rna::rna_inspector::load_rna_conf;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/rna_config_parity_test.rs, C46)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn read(p: &Path) -> Vec<u8> {
    // Read the ground file; an unreadable ground yields empty bytes and
    // the identity test then fails loudly on the md5/line asserts.
    fs::read(p).unwrap_or_default()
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

// ---------------------------------------------------------------------------
// (g) Ground identity pin (house twin style) — rna_inspector.cc.
// ---------------------------------------------------------------------------
#[test]
fn rna_inspector_cc_ground_identity() {
    let path = format!("{}/src/network_inspectors/rna/rna_inspector.cc", ground_base());
    let bytes = read(Path::new(&path));
    let lines = bytes.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(
        md5_hex(&bytes),
        "798d58270586a65a5221e2c65a34cf30",
        "rna_inspector.cc md5"
    );
    assert_eq!(lines, 385, "rna_inspector.cc line count");
}

// ---------------------------------------------------------------------------
// temp-file helper (per-test unique name; write failures fail the caller's
// assert loudly instead of panicking — house token-scan law)
// ---------------------------------------------------------------------------
fn write_conf(name: &str, content: &str) -> String {
    let path = format!(
        "{}/c50_rna_conf_{name}_{pid}.txt",
        std::env::temp_dir().display(),
        pid = std::process::id()
    );
    assert!(fs::write(&path, content).is_ok(), "temp conf write must succeed: {path}");
    path
}

fn mod_conf_with(path: &str) -> RnaModuleConfig {
    let mut m = RnaModuleConfig::new();
    m.rna_conf_path = path.to_string();
    m
}

// ---------------------------------------------------------------------------
// (a) defaults preserved when mod_conf absent / file missing / path empty.
// ---------------------------------------------------------------------------
#[test]
fn rna_load_defaults_when_no_mod_conf_or_no_file() {
    // cc:195-196 `if (!mod_conf) return;` — the null module seat.
    let c = load_rna_conf(None);
    assert_eq!(c.update_timeout, 3600, "None mod_conf keeps update_timeout default (cc:195)");
    assert_eq!(c.max_host_client_apps, 16, "None mod_conf keeps max_host_client_apps default");
    assert_eq!(c.max_payloads, 100, "None mod_conf keeps max_payloads default");
    assert_eq!(c.max_host_services, 100, "None mod_conf keeps max_host_services default");
    assert_eq!(c.max_host_service_info, 16, "None mod_conf keeps max_host_service_info default");
    assert!(!c.enable_banner_grab, "None mod_conf keeps enable_banner_grab false");

    // cc:198-200 open failure: missing file.
    let missing = format!(
        "{}/c50_no_such_file_{pid}.txt",
        std::env::temp_dir().display(),
        pid = std::process::id()
    );
    let m = mod_conf_with(&missing);
    let c = load_rna_conf(Some(&m));
    assert_eq!(c.update_timeout, 3600, "missing file keeps update_timeout default (cc:198-200)");
    assert!(!c.enable_banner_grab, "missing file keeps enable_banner_grab false");

    // cc:198-200 open failure: the h:37 default EMPTY path (ifstream("") fails).
    let m_empty = RnaModuleConfig::new();
    assert_eq!(m_empty.rna_conf_path, "", "sanity: default rna_conf_path empty (h:37)");
    let c = load_rna_conf(Some(&m_empty));
    assert_eq!(c.update_timeout, 3600, "empty rna_conf_path keeps update_timeout default");
    assert_eq!(c.max_payloads, 100, "empty rna_conf_path keeps max_payloads default");
}

// ---------------------------------------------------------------------------
// (b) each dispatch-table row sets the right field (cc:225-234) + unknown
// (type, key) pairs are silent no-ops (the cc:225-236 chain has no else).
// ---------------------------------------------------------------------------
#[test]
fn rna_load_dispatch_table_rows() {
    let content = concat!(
        "pnd UpdateTimeout 120\n",
        "config MaxHostClientApps 32\n",
        "config MaxPayloads 200\n",
        "config MaxHostServices 300\n",
        "config MaxHostServiceInfo 8\n",
    );
    let path = write_conf("dispatch", content);
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);

    assert_eq!(c.update_timeout, 120, "pnd UpdateTimeout -> update_timeout (cc:225-226)");
    assert_eq!(c.max_host_client_apps, 32, "config MaxHostClientApps -> max_host_client_apps (cc:227-228)");
    assert_eq!(c.max_payloads, 200, "config MaxPayloads -> max_payloads (cc:229-230)");
    assert_eq!(c.max_host_services, 300, "config MaxHostServices -> max_host_services (cc:231-232)");
    assert_eq!(c.max_host_service_info, 8, "config MaxHostServiceInfo -> max_host_service_info (cc:233-234)");
    assert!(!c.enable_banner_grab, "dispatch rows leave enable_banner_grab false (cc:235 not hit)");

    // Unknown (type, key) pairs are silent no-ops.
    let content2 = "pnd SomethingElse 99\nconfig UnknownKey 5\nprotoid Other 1\nxyz abc def\n";
    let path2 = write_conf("noop", content2);
    let m2 = mod_conf_with(&path2);
    let c2 = load_rna_conf(Some(&m2));
    let _ = fs::remove_file(&path2);
    assert_eq!(c2.update_timeout, 3600, "unknown pnd key is a no-op");
    assert_eq!(c2.max_payloads, 100, "unknown config key is a no-op");
    assert!(!c2.enable_banner_grab, "unknown protoid key is a no-op");
    assert_eq!(c2.max_host_client_apps, 16, "unknown type is a no-op");
}

// ---------------------------------------------------------------------------
// (c) comment/empty lines skipped (cc:209-210) + the cc:217 `>>` token law:
// a 4-token line keeps the first 3 and drops the rest. (Whitespace-only
// lines are NOT blank in ground — they have 0 tokens and would WARN — so a
// clean test uses only truly-empty lines and '#'.)
// ---------------------------------------------------------------------------
#[test]
fn rna_load_comments_and_token_law() {
    let clean = concat!(
        "# comment line\n",
        "\n",
        "pnd UpdateTimeout 77\n",
        "# another comment\n",
        "\n",
        "config MaxPayloads 55 extra_tokens_dropped\n",
    );
    let path = write_conf("comments", clean);
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);

    assert_eq!(c.update_timeout, 77, "comment/blank lines skipped, row parsed (cc:209-210)");
    assert_eq!(c.max_payloads, 55, "4-token line keeps first 3 tokens, drops the rest (cc:217 >> law)");
}

// ---------------------------------------------------------------------------
// (d) empty-item warning path (cc:218-222) + the lone-"\r" CRLF-parity warn.
// THE ONLY test in this binary that emits warnings, so the process-global
// first-wins sink is captured deterministically (both phases run on THIS
// thread; no sibling test can race the sink).
// ---------------------------------------------------------------------------
#[test]
fn rna_load_empty_item_warning() {
    static WARNS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static COUNT: AtomicU32 = AtomicU32::new(0);
    struct Sink;
    impl WarningSink for Sink {
        fn on_warning(&self, text: &str) {
            if let Ok(mut g) = WARNS.lock() {
                g.push(text.to_string());
            }
            COUNT.fetch_add(1, Ordering::Relaxed);
        }
    }
    set_warning_sink(Box::new(Sink));

    // Phase 1 — short-token lines warn at their 1-based line_num; a valid
    // row after them still parses (the warn legs `continue`, cc:222).
    // Layout: 1 comment, 2 blank, 3 SHORT (2 tokens -> value empty),
    // 4 single-token, 5 valid row.
    let content = concat!(
        "# comment\n",
        "\n",
        "pnd UpdateTimeout\n",
        "xyz\n",
        "config MaxPayloads 42\n",
    );
    let path = write_conf("warn", content);
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);

    assert_eq!(c.max_payloads, 42, "valid row after warnings still parses (cc:222 continue)");

    let warns: Vec<String> = WARNS.lock().map(|g| g.clone()).unwrap_or_default();
    let mine: Vec<&String> = warns
        .iter()
        .filter(|t| t.starts_with("RNA: Empty configuration items at line"))
        .collect();
    assert_eq!(mine.len(), 2, "exactly 2 empty-item warnings (lines 3 and 4)");
    if mine.len() == 2 {
        assert!(
            mine[0].contains("line 3") && mine[0].contains(&path),
            "warning 1 names line 3 and the conf path: {}",
            mine[0]
        );
        assert!(
            mine[1].contains("line 4") && mine[1].contains(&path),
            "warning 2 names line 4 and the conf path: {}",
            mine[1]
        );
        assert!(
            mine[0].ends_with('\n'),
            "warning text keeps the ground trailing newline (cc:220)"
        );
    }

    // Phase 2 — CRLF lone-"\r" parity (the split('\n')-not-lines() fold):
    // a line that is exactly "\r" is NON-EMPTY in ground (getline keeps the
    // '\r'), has 0 tokens, and WARNs. `lines()` would strip it to "" and
    // NOT warn — so this asserts the faithful split('\n') fold.
    // Layout: 1 valid row, 2 lone-"\r", then the phantom trailing "".
    let content2 = "pnd UpdateTimeout 9\r\n\r";
    let path2 = write_conf("warn_crlf", content2);
    let m2 = mod_conf_with(&path2);
    let _c2 = load_rna_conf(Some(&m2));
    let _ = fs::remove_file(&path2);

    let warns2: Vec<String> = WARNS.lock().map(|g| g.clone()).unwrap_or_default();
    let mine2: Vec<&String> = warns2
        .iter()
        .filter(|t| t.starts_with("RNA: Empty configuration items at line"))
        .collect();
    assert_eq!(mine2.len(), 3, "lone-'\\r' line warns (non-empty, 0 tokens) — split('\\n') fold");
    if mine2.len() == 3 {
        assert!(
            mine2[2].contains("line 2") && mine2[2].contains(&path2),
            "phase-2 warning names line 2 and its conf path: {}",
            mine2[2]
        );
    }
}

// ---------------------------------------------------------------------------
// (e) BannerGrab string-compare leg (cc:235-236): "0" keeps false, any
// non-"0" value sets true, and once true a later "0" does NOT reset it
// (the leg only ever assigns true — no else).
// ---------------------------------------------------------------------------
#[test]
fn rna_load_banner_grab_string_compare() {
    // "BannerGrab 0" -> stays false (the != "0" guard fails).
    let path = write_conf("bg0", "protoid BannerGrab 0\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert!(!c.enable_banner_grab, "BannerGrab 0 keeps enable_banner_grab false (cc:235)");

    // "BannerGrab 1" -> true.
    let path = write_conf("bg1", "protoid BannerGrab 1\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert!(c.enable_banner_grab, "BannerGrab 1 sets enable_banner_grab true (cc:235-236)");

    // Any non-"0" token sets true — pure string compare, no parse:
    // "abc", "-5", "00", "0.0" all differ from "0".
    for v in ["abc", "-5", "00", "0.0"] {
        let path = write_conf("bgx", &format!("protoid BannerGrab {v}\n"));
        let m = mod_conf_with(&path);
        let c = load_rna_conf(Some(&m));
        let _ = fs::remove_file(&path);
        assert!(
            c.enable_banner_grab,
            "BannerGrab {v} (!= \"0\") sets true (cc:235 string-compare law)"
        );
    }

    // Sticky law: "1" then "0" leaves it TRUE (the leg has no else — ground
    // cc:235-236 only ever assigns true).
    let path = write_conf("bgsticky", "protoid BannerGrab 1\nprotoid BannerGrab 0\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert!(c.enable_banner_grab, "BannerGrab is sticky: 1 then 0 stays true (cc:235-236 no-else law)");
}

// ---------------------------------------------------------------------------
// (f) stoi-narrowing behavior per the CITED-DEV fold (module docs in
// rna_inspector.rs, "STOI FOLD"):
//   * in-int-range value -> the SAME two's-complement truncating cast the
//     C++ ground performs into the narrow field (70000 -> 4464 u16;
//     -1 -> 65535 u16 / 4294967295 u32; INT_MIN -> 0 u16 / 2147483648 u32).
//   * stoi-prefix semantics: "42abc" -> 42 (trailing junk ignored).
//   * ground-throw inputs (non-numeric, out-of-int-range, sign-only) -> the
//     port SKIPS the assignment (NSDMI default / prior value kept).
// ---------------------------------------------------------------------------
#[test]
fn rna_load_stoi_narrowing_fold() {
    // --- u16 truncation: 70000 mod 65536 = 4464 (C++ int->uint16_t law) ---
    let path = write_conf("stoi_trunc", "config MaxPayloads 70000\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert_eq!(c.max_payloads, 4464, "70000 truncates to 4464 in the u16 seat (C++ modulo law)");

    // --- negative wrap: -1 -> 65535 (u16) / 4294967295 (u32) ---
    let path = write_conf("stoi_neg", "config MaxPayloads -1\npnd UpdateTimeout -1\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert_eq!(c.max_payloads, 65535, "-1 wraps to 65535 in the u16 seat");
    assert_eq!(c.update_timeout, 4294967295, "-1 wraps to 4294967295 in the u32 seat");

    // --- INT_MIN edge: stoi("-2147483648") is VALID; -2147483648 mod 65536
    //     = 0 (u16), mod 2^32 = 2147483648 (u32). ---
    let path = write_conf("stoi_min", "config MaxPayloads -2147483648\npnd UpdateTimeout -2147483648\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert_eq!(c.max_payloads, 0, "INT_MIN wraps to 0 in the u16 seat (stoi accepts INT_MIN)");
    assert_eq!(c.update_timeout, 2147483648, "INT_MIN wraps to 2147483648 in the u32 seat");

    // --- i32::MAX bound is accepted (stoi law), truncates in u16. ---
    let path = write_conf("stoi_max", "config MaxPayloads 2147483647\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert_eq!(c.max_payloads, 65535, "i32::MAX accepted by stoi, truncates to 65535 in u16");

    // --- stoi PREFIX law: "42abc" -> 42 (trailing junk ignored). ---
    let path = write_conf("stoi_prefix", "config MaxPayloads 42abc\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert_eq!(c.max_payloads, 42, "stoi prefix law: 42abc parses as 42");

    // --- ground-throw: NON-NUMERIC -> assignment skipped, default kept. ---
    let path = write_conf("stoi_nan", "config MaxPayloads abc\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert_eq!(c.max_payloads, 100, "non-numeric (stoi invalid_argument) keeps the default — CITED-DEV skip fold");

    // --- ground-throw: OUT-OF-INT-RANGE -> skipped, prior value kept. ---
    // 2147483648 > i32::MAX and 99999999999 is 11 digits — both exceed the
    // int seat (stoi out_of_range). The third line sets a legal value,
    // proving the field seat survives the skipped assignments.
    let path = write_conf(
        "stoi_oor",
        "config MaxPayloads 2147483648\nconfig MaxPayloads 99999999999\nconfig MaxPayloads 61\n",
    );
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert_eq!(
        c.max_payloads, 61,
        "out-of-int-range values (stoi out_of_range) are skipped; later legal row wins — CITED-DEV skip fold"
    );

    // --- bare "+" / "-" (sign with no digits) -> skipped (stoi invalid_argument). ---
    let path = write_conf("stoi_sign", "config MaxPayloads +\nconfig MaxPayloads -\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert_eq!(c.max_payloads, 100, "sign-only tokens keep the default — CITED-DEV skip fold");

    // --- a skipped assignment keeps a PRIOR legal value (no reset). ---
    let path = write_conf("stoi_prior", "config MaxPayloads 50\nconfig MaxPayloads abc\n");
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    assert_eq!(c.max_payloads, 50, "a throw-input line keeps the prior legal value (skip, not reset)");
}

// ---------------------------------------------------------------------------
// CRLF field parity (warning-free): getline keeps '\r' in the line; '\r' is
// whitespace to istringstream >>, so tokens parse identically. (The
// warning-bearing lone-"\r" line is asserted in rna_load_empty_item_warning,
// the single sink-owning test.)
// ---------------------------------------------------------------------------
#[test]
fn rna_load_crlf_field_parity() {
    let content = "pnd UpdateTimeout 88\r\n# comment\r\nconfig MaxPayloads 55\r\n";
    let path = write_conf("crlf", content);
    let m = mod_conf_with(&path);
    let c = load_rna_conf(Some(&m));
    let _ = fs::remove_file(&path);
    // '\r' is isspace -> token split unaffected: both rows parse.
    assert_eq!(c.update_timeout, 88, "CRLF: '\\r' is whitespace to >>, UpdateTimeout parses (cc:215-217)");
    assert_eq!(c.max_payloads, 55, "CRLF: MaxPayloads parses identically");
}

// ---------------------------------------------------------------------------
// Fresh-seat law: every call returns a FRESH RnaConfig (the ground
// `delete rna_conf; rna_conf = new RnaConfig;` cc:191-193 replace law) —
// state never leaks between calls.
// ---------------------------------------------------------------------------
#[test]
fn rna_load_fresh_seat_per_call() {
    let path = write_conf("fresh", "pnd UpdateTimeout 10\n");
    let m = mod_conf_with(&path);
    let c1 = load_rna_conf(Some(&m));
    assert_eq!(c1.update_timeout, 10, "first call parses 10");
    let _ = fs::remove_file(&path);
    // File now gone: a SECOND call must return pristine defaults, not the
    // previous call's values (ground delete+new law).
    let c2 = load_rna_conf(Some(&m));
    assert_eq!(c2.update_timeout, 3600, "second call is a FRESH seat (cc:191-193 delete+new law)");
    assert_eq!(c2.max_payloads, 100, "second call fresh defaults");
}