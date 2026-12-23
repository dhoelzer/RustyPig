//! Row 279 twin — helpers/sigsafe.cc (473 L, md5
//! `cf229b12281cf73accd8c450dbb52fa0`) + helpers/sigsafe.h (49 L, md5
//! `fde3245aa3a1b1e88d4cb2e3205ad3cb`) parity.
//!
//! TWIN-FROM-GROUND law: the ground TEST_CASE("sigsafe printer",
//! "[SigsafePrinter]") body (cc:281-470, under `#ifdef CATCH_TEST_BUILD`
//! cc:274-472) is re-parsed MECHANICALLY at runtime — the test vectors
//! (cc:285-309), the 17 SECTIONs (cc:312-469), the ground C format
//! expressions at both call sites (the snprintf oracle leg + the
//! printer leg, cc:316-317 etc.) and the hexdump expected builder
//! (cc:441-453) are all extracted from the ground .cc text; no expected
//! value is hand-computed.
//!
//! Oracle posture: the expected side runs the ground's own C face —
//! glibc `snprintf` with the ground's PRIu64/PRId64/PRIx64 formats
//! (folded mechanically: on this glibc PRIu64 = "llu", PRId64 = "lld",
//! PRIx64 = "llx" — the only PRI macros the ground test block uses) —
//! while the actual side drives the landed printer with the ground's
//! printer-face spec (cc:317 etc.). The ground feeds the two faces
//! DIFFERENT spec strings (PRI macro concatenation vs plain); the twin
//! tokenizes the section body and feeds each face its own expression.
//! The C-string comparison leg (`CHECK_THAT(expected, Equals(actual))`,
//! cc:318) compares up to the first NUL — `buf_str` mirrors that.
//!
//! Miri posture (house law 28): Miri does not implement `snprintf`
//! (probed 2026-12-22: "can't call foreign function `snprintf` on OS
//! `linux`") and its `fsync` only supports file-backed descriptors
//! (fd 1 is not file-backed under Miri), so the Miri gate runs this
//! suite with the 8 ground-oracle/stdout-dependent tests skipped —
//! `-- --skip oracle_numeric_battery --skip section_string --skip
//! section_null_string --skip section_padded_string --skip
//! section_all_together_now --skip section_hexdump --skip
//! section_flush_buffer --skip section_flush_fd`. The remaining 8 —
//! the ground inventories, the landing pins, the pure-Rust buffer
//! faces, and the unrecognized-specifier section (its expectation is
//! ground-parsed at cc:427, no oracle) — still run under Miri. The
//! skips are recorded in the commit message.

use snort3::helpers::sigsafe::SigSafePrinter;
use snort3::utils::cfmt::Arg;
use std::borrow::Cow;
use std::ffi::c_void;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// house twin plumbing (flag_context_parity_test.rs:6-70 template)
// ---------------------------------------------------------------------------

#[allow(dead_code)] // ground referenced only in documentation, never in code
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(path: &PathBuf) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Ground resolution (house law 4 + orchestrator directive): the ground
/// tree lives at `CARGO_MANIFEST_DIR + '/../snort3-src'` — from this
/// worktree that is the `/opt/data/wt/snort3-src` symlink to the
/// read-only `/opt/data/snort3-src` (precedent:
/// tests/ips_service_parity_test.rs:44/:80).
fn ground_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../snort3-src/src")
        .join(rel)
}

fn ground(rel: &str) -> String {
    read(&ground_path(rel))
}

fn landing() -> String {
    read(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/helpers/sigsafe.rs"),
    )
}

fn md5_rust(input: &[u8]) -> String {
    // minimal std-only MD5 (the era twins' sh-ape re-r-idd-en)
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
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn md5_hex(bytes: &[u8]) -> String {
    md5_rust(bytes)
}

/// The C-string face of a printer buffer: the bytes up to the first NUL
/// (the ground compares C strings — `CHECK_THAT(expected,
/// Equals(actual))`, cc:318 — compares up to the NUL, cc:196/:223).
fn buf_str(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).expect("ASCII")
}

// ---------------------------------------------------------------------------
// the ground C faces — the oracle side (the ground test's own snprintf)
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn snprintf(s: *mut c_void, n: usize, fmt: *const i8, ...) -> i32;
}

/// Run glibc snprintf over a NUL-terminated format (String::as_ptr is
/// NOT NUL-terminated — the first twin run read heap garbage past the
/// format, probed 2026-12-22) and return the bytes up to the NUL.
/// The ground test block runs exactly one varargs face per call site,
/// so one macro covers all four (probed against the ground's own C
/// faces on this glibc: PRIu64="llu", PRId64="lld", PRIx64="llx").
macro_rules! g_snprintf {
    ($fmt:expr $(, $args:expr)* $(,)?) => {{
        let mut buf = vec![0u8; 1024]; // cc:310 — char expected[1024]
        let c_fmt = std::ffi::CString::new($fmt).expect("no interior NUL in the ground format");
        let n = unsafe { snprintf(buf.as_mut_ptr() as *mut c_void, buf.len(), c_fmt.as_ptr(), $($args),*) };
        assert!(n >= 0 && (n as usize) < buf.len(), "g_snprintf fits the 1024-B ground buffer");
        String::from_utf8(buf[..n as usize].to_vec()).unwrap()
    }};
}

/// `snprintf(expected, sizeof(expected), fmt, v)` — the ground's own
/// oracle face (cc:316 etc.), one integer arg, 64-bit register pass.
fn g_snprintf_i(fmt: &str, v: i64) -> String {
    g_snprintf!(fmt, v)
}

/// `snprintf(expected, sizeof(expected), fmt, ptr)` — the %s legs
/// (cc:395/:403/:409/:459). A null ptr is the ground's nullptr leg
/// (cc:401); glibc renders it "(null)" — the same string the printer's
/// cc:173-174 face produces. The string operand goes through CString:
/// a Rust &str is NOT NUL-terminated (glibc would read past it into
/// adjacent rodata — the remaining three twin failures before this
/// fix, probed 2026-12-22).
fn g_snprintf_s(fmt: &str, s: Option<&str>) -> String {
    match s {
        Some(t) => {
            let c_s = std::ffi::CString::new(t).expect("no interior NUL in the ground operand");
            g_snprintf!(fmt, c_s.as_ptr())
        }
        None => g_snprintf!(fmt, std::ptr::null::<c_void>()),
    }
}

/// `snprintf(expected, sizeof(expected), fmt, v, v, "hex")` — the
/// cc:417-418 three-arg leg of the "all together now" section.
fn g_snprintf_all(fmt: &str, v: u64) -> String {
    g_snprintf!(fmt, v, v, "hex\0".as_ptr())
}

// ---------------------------------------------------------------------------
// mechanical ground parsing (TWIN-FROM-GROUND)
// ---------------------------------------------------------------------------

/// The ground test-vector block (cc:285-311): vectors + buffer sizes.
struct GroundTest {
    unsigned: Vec<u64>,
    signed: Vec<i64>,
    expected_size: usize,
    actual_size: usize,
}

fn ground_test(cc: &str) -> GroundTest {
    let vec = |decl: &str| -> Vec<String> {
        let body = cc
            .split(decl)
            .nth(1)
            .and_then(|s| s.split('{').nth(1))
            .and_then(|s| s.split('}').next())
            .unwrap_or_else(|| panic!("ground vector {decl} present (cc:285-309)"));
        body.lines()
            .map(|l| l.split("//").next().unwrap().trim().trim_end_matches(',').trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    };
    let size_of = |decl: &str| -> usize {
        cc.split(decl)
            .nth(1)
            .and_then(|s| s.split(']').next())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or_else(|| panic!("ground size {decl} (cc:310-311)"))
    };
    GroundTest {
        unsigned: vec("uint64_t unsigned_tests[]")
            .iter()
            .map(|l| {
                u64::from_str_radix(l.trim_start_matches("0x"), 16).expect("ground u64 literal (cc:285-294)")
            })
            .collect(),
        signed: vec("int64_t signed_tests[]")
            .iter()
            .map(|l| {
                let (neg, mag) = match l.strip_prefix('-') {
                    Some(m) => (true, m),
                    None => (false, l.as_str()),
                };
                let v = i64::from_str_radix(mag.trim_start_matches("0x"), 16).expect("ground i64 literal (cc:295-309)");
                if neg {
                    -v
                } else {
                    v
                }
            })
            .collect(),
        expected_size: size_of("char expected["),
        actual_size: size_of("char actual["),
    }
}

/// Every `SECTION("<name>")` of the ground TEST_CASE, in order (cc:312-469).
fn ground_sections(cc: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = cc;
    while let Some(p) = rest.find("SECTION(\"") {
        let after = &rest[p + "SECTION(\"".len()..];
        let end = after.find("\")").expect("SECTION name closed");
        out.push(after[..end].to_string());
        rest = &after[end + 2..];
    }
    assert!(!out.is_empty(), "the ground test block carries SECTIONs (cc:312-469)");
    out
}

/// The body of a ground SECTION: from its `{` up to the next SECTION
/// marker (or the TEST_CASE close).
fn section_body<'a>(cc: &'a str, name: &str) -> &'a str {
    let marker = format!("SECTION(\"{name}\")");
    let p = cc
        .find(&marker)
        .unwrap_or_else(|| panic!("ground section {name:?} present (cc:312-469)"));
    let open = cc[p..].find('{').expect("section body open");
    let end = cc[p + marker.len()..]
        .find("SECTION(\"")
        .map(|q| p + marker.len() + q)
        .unwrap_or(cc.len());
    &cc[p + open..end]
}

/// The ground's PRI macro names fold to this glibc's expansions
/// (mechanical: the only PRI macros the ground test block uses are the
/// three 64-bit ones — cc:316/:325/:334/:343/:352/:361/:370/:379/:388/
/// :417).
fn fold_pri(s: &str) -> String {
    s.replace("PRIu64", "llu")
        .replace("PRId64", "lld")
        .replace("PRIx64", "llx")
}

// ---- the section-body tokenizer (handles the ground's `"%" PRIu64`
// ---- literal-concatenation format expressions mechanically)

#[derive(Debug, PartialEq, Clone, Copy)]
enum Tok<'a> {
    Str(&'a str),
    Ident(&'a str),
    Punct(&'a str),
}

fn tokenize(s: &str) -> Vec<Tok<'_>> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i] as char;
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == '"' {
            // string literal — the ground test block's format pieces and
            // operands carry no escapes that matter to the scanner (the
            // hexdump builder's "\n"/" " legs are handled by their own
            // section test, not by this scanner)
            let start = i + 1;
            let mut j = start;
            while j < b.len() && b[j] != b'"' {
                j += 1;
            }
            out.push(Tok::Str(&s[start..j]));
            i = j + 1;
        } else if c.is_ascii_alphanumeric() || c == '_' {
            let start = i;
            while i < b.len() && (b[i] as char).is_ascii_alphanumeric() || (i < b.len() && b[i] == b'_') {
                i += 1;
            }
            out.push(Tok::Ident(&s[start..i]));
        } else {
            out.push(Tok::Punct(&s[i..i + 1]));
            i += 1;
        }
    }
    out
}

/// Parse the call arguments starting at `open` (which must be the Punct
/// "(" of a call): returns the per-argument token lists and the index
/// after the closing ")".
fn parse_call_args<'a>(toks: &[Tok<'a>], open: usize) -> (Vec<Vec<Tok<'a>>>, usize) {
    assert_eq!(toks[open], Tok::Punct("("), "call open paren");
    let mut args: Vec<Vec<Tok<'_>>> = Vec::new();
    let mut cur: Vec<Tok<'_>> = Vec::new();
    let mut depth = 0usize;
    let mut i = open + 1;
    loop {
        match toks[i] {
            Tok::Punct("(") | Tok::Punct("[") => {
                depth += 1;
                cur.push(toks[i]);
            }
            Tok::Punct(")") | Tok::Punct("]") => {
                if depth == 0 {
                    args.push(cur);
                    return (args, i + 1);
                }
                depth -= 1;
                cur.push(toks[i]);
            }
            Tok::Punct(",") if depth == 0 => {
                args.push(std::mem::take(&mut cur));
            }
            t => cur.push(t),
        }
        i += 1;
    }
}

/// Concatenate a format-expression token list: Str pieces verbatim,
/// Ident pieces folded through the PRI expansion.
fn concat_fmt(toks: &[Tok<'_>]) -> String {
    toks.iter()
        .map(|t| match t {
            Tok::Str(s) => s.to_string(),
            Tok::Ident(id) => fold_pri(id),
            Tok::Punct(p) => p.to_string(),
        })
        .collect()
}

/// The (expected_fmt, printer_fmt) pair of a section: the FIRST
/// `snprintf(` call's third argument (the oracle format, cc:316 — PRI
/// macros folded) and the FIRST `.printf(` call's first argument (the
/// printer format, cc:317 — plain). Both parsed mechanically from the
/// section body.
fn call_site_formats(body: &str) -> (String, String) {
    let toks = tokenize(body);
    // the snprintf oracle leg
    let sn = toks
        .iter()
        .position(|t| *t == Tok::Ident("snprintf"))
        .expect("the section carries the ground snprintf call (cc:316)");
    let (args, _) = parse_call_args(&toks, sn + 1);
    assert!(args.len() >= 3, "snprintf carries the format argument (cc:316)");
    let expected = concat_fmt(&args[2]);
    // the .printf printer leg (the Ident "printf" preceded by ".")
    let pr = toks
        .iter()
        .position(|t| *t == Tok::Ident("printf"))
        .expect("the section carries the printer printf call (cc:317)");
    assert_eq!(toks[pr - 1], Tok::Punct("."), "the printf leg is the member call (cc:317)");
    let (args, _) = parse_call_args(&toks, pr + 1);
    assert!(!args.is_empty(), "printf carries the format argument (cc:317)");
    let printer = concat_fmt(&args[0]);
    (expected, printer)
}

/// The first string-literal argument of the section's `.printf(` call
/// (the ground's string operand, e.g. "foobar" at cc:396).
fn printf_str_operand(body: &str) -> String {
    let toks = tokenize(body);
    let pr = toks
        .iter()
        .position(|t| *t == Tok::Ident("printf"))
        .expect("the section carries the printer printf call");
    let (args, _) = parse_call_args(&toks, pr + 1);
    args.iter()
        .skip(1)
        .find_map(|a| match a.as_slice() {
            [Tok::Str(s)] => Some(s.to_string()),
            _ => None,
        })
        .expect("the printf call carries a string operand")
}

// ---------------------------------------------------------------------------
// (1) ground identity — md5 + line counts of the read-only ground pair
// ---------------------------------------------------------------------------

#[test]
fn ground_identity() {
    let cc = ground("helpers/sigsafe.cc");
    let h = ground("helpers/sigsafe.h");
    assert_eq!(md5_hex(cc.as_bytes()), "cf229b12281cf73accd8c450dbb52fa0");
    assert_eq!(cc.lines().count(), 473);
    assert_eq!(md5_hex(h.as_bytes()), "fde3245aa3a1b1e88d4cb2e3205ad3cb");
    assert_eq!(h.lines().count(), 49);
    // the ground test block is Catch2-style under CATCH_TEST_BUILD (cc:274-283)
    assert!(cc.contains("#ifdef CATCH_TEST_BUILD"), "cc:274");
    assert!(cc.contains("TEST_CASE(\"sigsafe printer\", \"[SigsafePrinter]\")"), "cc:281");
}

/// The landing doc cites both ground identities verbatim + the mod arm.
#[test]
fn landing_doc_cites_ground_identity() {
    let l = landing();
    assert!(l.contains("cf229b12281cf73accd8c450dbb52fa0"), "the landing doc cites the ground .cc md5");
    assert!(l.contains("fde3245aa3a1b1e88d4cb2e3205ad3cb"), "the landing doc cites the ground .h md5");
    assert!(l.contains("473 L"), "the landing doc cites the ground .cc line count");
    assert!(l.contains("49 L"), "the landing doc cites the ground .h line count");
    let modrs = read(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/helpers/mod.rs"),
    );
    assert!(modrs.contains("pub mod sigsafe;"), "helpers/mod.rs arm");
    assert!(modrs.contains("cf229b12281cf73accd8c450dbb52fa0"), "helpers/mod.rs arm cites the ground md5s");
}

// ---------------------------------------------------------------------------
// (2) ground face inventory — the h:28-46 class faces, all present
// ---------------------------------------------------------------------------

#[test]
fn ground_face_inventory() {
    let h = ground("helpers/sigsafe.h");
    assert!(h.contains("class SO_PUBLIC SigSafePrinter"), "h:28 class face");
    assert!(h.contains("SigSafePrinter(char *buf, size_t size);"), "h:31 buffer ctor");
    assert!(h.contains("SigSafePrinter(int fd) : fd(fd) { }"), "h:32 fd ctor");
    assert!(h.contains("int flush();"), "h:34 flush");
    assert!(h.contains("void hex_dump(const uint8_t* data, unsigned len);"), "h:35 hex_dump");
    assert!(h.contains("void printf(const char* format, ...);"), "h:36 printf");
    assert!(h.contains("void write_string(const char* str);"), "h:39 write_string");
    assert!(h.contains("char* buf = nullptr;"), "h:42 member default");
    assert!(h.contains("size_t buf_size = 0;"), "h:43 member default");
    assert!(h.contains("size_t buf_idx = 0;"), "h:44 member default");
    assert!(h.contains("int fd = -1;"), "h:45 member default");

    let l = landing();
    assert!(l.contains("pub struct SigSafePrinter"), "landing struct");
    assert!(l.contains("pub fn new_buffer(buf: &'a mut [u8], size: usize)"), "landing buffer ctor (cc:207-210)");
    assert!(l.contains("pub fn new_fd(fd: RawFd)"), "landing fd ctor (h:32)");
    assert!(l.contains("pub fn flush(&self) -> i32"), "landing flush (cc:267-272)");
    assert!(l.contains("pub fn hex_dump(&mut self, data: &[u8])"), "landing hex_dump (cc:227-255)");
    assert!(l.contains("pub fn printf(&mut self, format: &str, args: &[Arg<'_>])"), "landing printf (cc:257-265)");
    assert!(l.contains("fn write_string(&mut self, str: &str)"), "landing write_string (cc:212-225)");
    // the static formatter faces (cc:38-197)
    assert!(l.contains("fn sigsafe_format_uint64_dec"), "landing dec formatter (cc:38-56)");
    assert!(l.contains("fn sigsafe_format_uint64_hex"), "landing hex formatter (cc:58-83)");
    assert!(l.contains("fn sigsafe_vsnprintf"), "landing vsnprintf (cc:85-197)");
    // the Arg-import law: the single home, not a fork
    assert!(l.contains("use crate::utils::cfmt::Arg;"), "Arg import law — the house single home");
    assert!(!l.contains("enum SigSafeArg"), "no forked arg enum (ONE-HOME law)");
}

// ---------------------------------------------------------------------------
// (3) the ground TEST_CASE("sigsafe printer") — the SECTION battery
// ---------------------------------------------------------------------------

/// cc:312-392 — the nine numeric SECTIONs (unsigned/padded/0-padded
/// decimal, signed/padded/0-padded signed decimal, hex/padded/0-padded
/// hex), every parsed vector element (cc:285-309). The expected side is
/// glibc snprintf with the ground's PRI format (cc:316); the actual side
/// is the landed printer with the ground's printer-face spec (cc:317).
/// The arg variant follows the ground's va_arg reads: %d reads int64
/// (cc:134) -> Arg::I, %u/%x read uint64 (cc:163/:183) -> Arg::U.
#[test]
fn oracle_numeric_battery() {
    let cc = ground("helpers/sigsafe.cc");
    let t = ground_test(&cc);
    for (name, signed) in NUMERIC_SECTIONS {
        let body = section_body(&cc, name);
        let (expected_spec, printer_spec) = call_site_formats(body);
        // the printer spec is the plain form of the ground PRI spec
        let expected_plain = fold_pri(&expected_spec);
        assert_eq!(
            printer_spec,
            expected_plain.replace("llu", "u").replace("lld", "d").replace("llx", "x"),
            "section {name:?}: the printer spec is the plain form (cc:316-317)"
        );
        let vec: Vec<i64> = if *signed {
            t.signed.clone()
        } else {
            t.unsigned.iter().map(|v| *v as i64).collect()
        };
        for (i, v) in vec.iter().enumerate() {
            // expected — the ground's own C oracle face (cc:316)
            let exp = g_snprintf_i(&expected_spec, *v);
            // actual — the landed printer (cc:317), ground buffer sizes (cc:310-311)
            let mut buf = vec![0u8; t.actual_size];
            {
                let mut ssp = SigSafePrinter::new_buffer(&mut buf, t.actual_size);
                let args = if *signed { [Arg::I(*v)] } else { [Arg::U(*v as u64)] };
                ssp.printf(&printer_spec, &args);
            }
            assert_eq!(buf_str(&buf), exp, "section {name:?} element {i} (v={v})");
        }
    }
}

/// cc:393-398 "string" — %s "foobar" (the ground's literal string arg,
/// cc:395-396).
#[test]
fn section_string() {
    let cc = ground("helpers/sigsafe.cc");
    let body = section_body(&cc, "string");
    let (expected_spec, printer_spec) = call_site_formats(body);
    assert_eq!(expected_spec, "%s", "cc:395 — the oracle format");
    assert_eq!(printer_spec, "%s", "cc:396 — the printer format");
    assert_eq!(printf_str_operand(body), "foobar", "cc:395-396 — the ground string operand");
    let exp = g_snprintf_s("%s", Some("foobar"));
    let mut buf = [0u8; 1024];
    {
        let mut ssp = SigSafePrinter::new_buffer(&mut buf, 1024);
        ssp.printf("%s", &[Arg::S(Some(Cow::Borrowed("foobar")))]);
    }
    assert_eq!(buf_str(&buf), exp, "cc:393-398");
    assert_eq!(exp, "foobar", "cc:393-398 — glibc %s of \"foobar\"");
}

/// cc:399-406 "null string" — %s nullptr renders "(null)" on BOTH faces
/// (glibc's own null-string rendering == the printer's cc:173-174 face).
#[test]
fn section_null_string() {
    let cc = ground("helpers/sigsafe.cc");
    let body = section_body(&cc, "null string");
    assert!(body.contains("const char* nullstr = nullptr;"), "cc:401 — the ground null operand");
    let (expected_spec, printer_spec) = call_site_formats(body);
    assert_eq!(expected_spec, "%s", "cc:403 — the oracle format");
    assert_eq!(printer_spec, "%s", "cc:404 — the printer format");
    let exp = g_snprintf_s("%s", None);
    let mut buf = [0u8; 1024];
    {
        let mut ssp = SigSafePrinter::new_buffer(&mut buf, 1024);
        ssp.printf("%s", &[Arg::S(None)]);
    }
    assert_eq!(buf_str(&buf), exp, "cc:399-406 — both faces render the null pointer");
    assert_eq!(exp, "(null)", "cc:399-406 — the cc:173-174 (null) face");
}

/// cc:407-412 "padded string" — %32s "foobar" (the ground's %s leg
/// ALWAYS space-pads — cc:176-177; the oracle is glibc %32s).
#[test]
fn section_padded_string() {
    let cc = ground("helpers/sigsafe.cc");
    let body = section_body(&cc, "padded string");
    let (expected_spec, printer_spec) = call_site_formats(body);
    assert_eq!(expected_spec, "%32s", "cc:409 — the oracle format");
    assert_eq!(printer_spec, "%32s", "cc:410 — the printer format");
    assert_eq!(printf_str_operand(body), "foobar", "cc:409-410 — the ground string operand");
    let exp = g_snprintf_s("%32s", Some("foobar"));
    let mut buf = [0u8; 1024];
    {
        let mut ssp = SigSafePrinter::new_buffer(&mut buf, 1024);
        ssp.printf("%32s", &[Arg::S(Some(Cow::Borrowed("foobar")))]);
    }
    assert_eq!(buf_str(&buf), exp, "cc:407-412");
    assert_eq!(exp, format!("{}foobar", " ".repeat(26)), "cc:407-412 — glibc %32s right-aligns");
}

/// cc:413-423 "all together now" — the three-arg leg over
/// unsigned_tests[] (cc:285-294). The expected side is glibc with the
/// ground's PRIu64/PRIx64 concatenation folded mechanically (cc:417);
/// the actual side is the printer with the ground's plain spec (cc:419).
#[test]
fn section_all_together_now() {
    let cc = ground("helpers/sigsafe.cc");
    let body = section_body(&cc, "all together now");
    let (ground_fmt, printer_fmt) = call_site_formats(body);
    assert_eq!(ground_fmt, "%llu is %llx in %s!", "cc:417-418 fold — the ground oracle format");
    assert_eq!(printer_fmt, "%u is %x in %s!", "cc:419-420 — the printer format");
    assert_eq!(printf_str_operand(body), "hex", "cc:418/:420 — the string operand");
    let t = ground_test(&cc);
    for (i, v) in t.unsigned.iter().enumerate() {
        let exp = g_snprintf_all(&ground_fmt, *v);
        let mut buf = [0u8; 1024];
        {
            let mut ssp = SigSafePrinter::new_buffer(&mut buf, 1024);
            ssp.printf(
                &printer_fmt,
                &[Arg::U(*v), Arg::U(*v), Arg::S(Some(Cow::Borrowed("hex")))],
            );
        }
        assert_eq!(buf_str(&buf), exp, "cc:413-423 element {i} (v={v})");
    }
}

/// cc:424-436 "unrecognized conversion specifiers" — for every char
/// 'A'..'z' EXCLUSIVE (cc:428 — c < 'z'), except the skip set parsed
/// from cc:430, the printer emits the format with the specifier
/// DELETED (the default: break; leg, cc:191-192, consumes no arg — the
/// 0xDEADBEEF arg at cc:433 is never read).
#[test]
fn section_unrecognized_conversion_specifiers() {
    let cc = ground("helpers/sigsafe.cc");
    let body = section_body(&cc, "unrecognized conversion specifiers");
    // cc:427 — the expected string: "Nothing to see here: ."
    let q: Vec<&str> = body.split('"').skip(1).step_by(2).collect();
    assert_eq!(q[0], "Nothing to see here: .", "cc:427");
    // cc:430 — if (c == 'd' || c == 's' || c == 'u' || c == 'x') continue;
    let skip_line = body
        .lines()
        .find(|l| l.contains("if (c =="))
        .expect("cc:430 skip leg present");
    let skip: Vec<char> = skip_line
        .split('\'')
        .skip(1)
        .step_by(2)
        .map(|s| s.chars().next().expect("quoted char"))
        .collect();
    assert_eq!(skip, vec!['d', 's', 'u', 'x'], "cc:430 — the skip set parses to d/s/u/x");
    // cc:428 — for (char c = 'A'; c < 'z'; c++)  (EXCLUSIVE ceiling)
    let lo = body.split("for (char c = '").nth(1).and_then(|s| s.chars().next()).expect("cc:428 loop floor");
    let hi = body.split("c < '").nth(1).and_then(|s| s.chars().next()).expect("cc:428 loop ceiling");
    assert_eq!((lo, hi), ('A', 'z'));
    // cc:432 — snprintf(format, ..., "Nothing to see here: %%%c.", c)
    assert!(body.contains("\"Nothing to see here: %%%c.\""), "cc:432 — the ground format builder");
    for c in (lo..hi).filter(|c| !skip.contains(c)) {
        let mut buf = [0u8; 1024];
        {
            let mut ssp = SigSafePrinter::new_buffer(&mut buf, 1024);
            ssp.printf(&format!("Nothing to see here: %{c}."), &[Arg::U(0xDEADBEEF)]);
        }
        assert_eq!(buf_str(&buf), q[0], "cc:424-436 for c={c:?}");
    }
}

/// cc:437-456 "hexdump" — data[i] = i for the parsed data[] size
/// (cc:439/:443); the expected string is built by RE-RUNNING THE
/// GROUND'S OWN BUILDER (cc:444-453) mechanically: newline every 16
/// (cc:446-447), space before even indices (cc:448-449), %02x bytes
/// (cc:451), trailing newline (cc:453) — no hand-computed expectation.
#[test]
fn section_hexdump() {
    let cc = ground("helpers/sigsafe.cc");
    let body = section_body(&cc, "hexdump");
    // cc:439 — uint8_t data[32]; cc:443 — data[i] = i;
    let data_len: usize = body
        .split("uint8_t data[")
        .nth(1)
        .and_then(|s| s.split(']').next())
        .and_then(|s| s.trim().parse().ok())
        .expect("cc:439 data size");
    let data: Vec<u8> = (0..data_len as u8).collect();
    // cc:444-453 — the ground's expected-builder, re-run mechanically
    let mut expected = String::new();
    for (i, &byte) in data.iter().enumerate() {
        let i = i as u32;
        if i > 0 {
            if i % 16 == 0 {
                expected.push('\n'); // cc:446-447
            } else if i % 2 == 0 {
                expected.push(' '); // cc:448-449
            }
        }
        expected.push_str(&g_snprintf_i("%02x", byte as i64)); // cc:451
    }
    expected.push('\n'); // cc:453
    let mut buf = [0u8; 1024];
    {
        let mut ssp = SigSafePrinter::new_buffer(&mut buf, 1024);
        ssp.hex_dump(&data);
    }
    assert_eq!(buf_str(&buf), expected, "cc:437-456 hexdump");
}

/// cc:457-464 "flush buffer" — printf("%32s", "test") then flush() on
/// the buffer face (the cc:271 return-0 leg); the buffer holds the
/// glibc %32s oracle result.
#[test]
fn section_flush_buffer() {
    let cc = ground("helpers/sigsafe.cc");
    let body = section_body(&cc, "flush buffer");
    let (expected_spec, printer_spec) = call_site_formats(body);
    assert_eq!(expected_spec, "%32s", "cc:459 — the oracle format");
    assert_eq!(printer_spec, "%32s", "cc:461 — the printer format");
    assert_eq!(printf_str_operand(body), "test", "cc:459-461 — the ground string operand");
    let exp = g_snprintf_s("%32s", Some("test"));
    let mut buf = [0u8; 1024];
    {
        let mut ssp = SigSafePrinter::new_buffer(&mut buf, 1024);
        ssp.printf("%32s", &[Arg::S(Some(Cow::Borrowed("test")))]);
        // cc:462 — ssp.flush() — the buffer face is the cc:271 return 0 leg
        assert_eq!(ssp.flush(), 0, "cc:457-464 — the buffer-face flush returns 0 (cc:271)");
    }
    assert_eq!(buf_str(&buf), exp, "cc:457-464");
}

/// cc:465-469 "flush fd" — SigSafePrinter(STDOUT_FILENO).flush() runs
/// the fsync(fd) leg (cc:269-270). The ground's section checks NOTHING
/// (cc:468 — a bare ssp.flush() call), and on this kernel fsync(1)
/// returns -1/EINVAL (probed 2026-12-22) — so the literal ground face
/// is exercised as an unchecked call, exactly as the ground does. The
/// fsync leg's return semantics (cc:270) are asserted on a regular
/// file, where fsync returns 0.
#[test]
fn section_flush_fd() {
    let cc = ground("helpers/sigsafe.cc");
    let body = section_body(&cc, "flush fd");
    assert!(body.contains("SigSafePrinter ssp(STDOUT_FILENO);"), "cc:467 — the ground fd face");
    assert!(body.contains("ssp.flush();"), "cc:468 — the ground flush call");
    // the literal ground face (cc:467-468) — unchecked, as the ground
    let stdout_printer = SigSafePrinter::new_fd(1);
    let _ = stdout_printer.flush();
    // the fsync leg (cc:269-270) on a regular file: the fd face's
    // write leg (cc:215-216) + flush leg (cc:270 -> 0)
    let path = std::env::temp_dir().join(format!("sigsafe_flush_fd_{}.txt", std::process::id()));
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .expect("create temp file");
    {
        let mut ssp = SigSafePrinter::new_fd(f.as_raw_fd());
        ssp.printf("%d", &[Arg::I(42)]);
        assert_eq!(ssp.flush(), 0, "cc:465-469 — the fd-face flush is the cc:270 fsync(fd) leg");
    }
    let _ = std::fs::remove_file(&path);
}

/// The SECTION inventory itself is ground-parsed: the ground test block
/// carries exactly these 17 SECTIONs, in this order (cc:312-469).
#[test]
fn ground_section_inventory() {
    let cc = ground("helpers/sigsafe.cc");
    let sections = ground_sections(&cc);
    assert_eq!(sections.len(), 17, "cc:312-469 — the ground test block carries 17 SECTIONs");
    let expected = [
        "unsigned decimal",
        "padded unsigned decimal",
        "0-padded unsigned decimal",
        "signed decimal",
        "padded signed decimal",
        "0-padded signed decimal",
        "hex",
        "padded hex",
        "0-padded hex",
        "string",
        "null string",
        "padded string",
        "all together now",
        "unrecognized conversion specifiers",
        "hexdump",
        "flush buffer",
        "flush fd",
    ];
    assert_eq!(sections, expected, "the ground SECTION order (cc:312-469)");
}

// ---------------------------------------------------------------------------
// (4) buffer-face semantics the ground SECTIONs exercise only partially
//     (the cc:207-225 faces: ctor zeroing, the clamp, accumulation)
// ---------------------------------------------------------------------------

/// The buffer ctor zeroes buf[0] (cc:209) and write_string clamps to
/// buf_size - buf_idx - 1 (cc:219-220) — the NUL terminator always fits.
#[test]
fn buffer_ctor_and_clamp_faces() {
    let mut buf = [0xAAu8; 8];
    {
        // cc:209 — the ctor zeroes the first byte (checked before any
        // write-face call can overwrite it)
        let _ssp = SigSafePrinter::new_buffer(&mut buf, 8);
    }
    assert_eq!(buf[0], 0, "cc:209 — the ctor zeroes the first byte");
    {
        let mut ssp = SigSafePrinter::new_buffer(&mut buf, 8);
        ssp.printf("%s", &[Arg::S(Some(Cow::Borrowed("0123456789")))]);
    }
    assert_eq!(buf[7], 0, "cc:223 — the NUL terminator always fits");
    assert_eq!(&buf[..7], b"0123456", "cc:219-221 — the clamp keeps 7 bytes");
}

/// Two successive printfs append (buf_idx advances, cc:222) — the
/// ground's own accumulation face (cc:460-461 reuses one printer).
#[test]
fn buffer_accumulation() {
    let mut buf = [0u8; 32];
    {
        let mut ssp = SigSafePrinter::new_buffer(&mut buf, 32);
        ssp.printf("%d", &[Arg::I(1)]);
        ssp.printf("%d", &[Arg::I(2)]);
        ssp.printf("%d", &[Arg::I(3)]);
    }
    assert_eq!(&buf[..3], b"123", "cc:222 — buf_idx advances across printf calls");
    assert_eq!(buf[3], 0, "cc:223 — NUL-terminated after the last write");
}

/// The numeric SECTION family (cc:312-392) and its vector face.
const NUMERIC_SECTIONS: &[(&str, bool)] = &[
    ("unsigned decimal", false),
    ("padded unsigned decimal", false),
    ("0-padded unsigned decimal", false),
    ("signed decimal", true),
    ("padded signed decimal", true),
    ("0-padded signed decimal", true),
    ("hex", false),
    ("padded hex", false),
    ("0-padded hex", false),
];

// ---------------------------------------------------------------------------
// (5) landing identity — pinned LAST (the TWIN PIN LAW), same session as
//     the production bytes. Ground pins use the absolute-path form per
//     house law 4; the landing pin resolves through CARGO_MANIFEST_DIR
//     (the search_common_parity_test.rs:358-369 / flow_ip_tracker
//     :162-178 precedent) because master still carries the 14-L stub —
//     a literal /opt/data/snort3-rust pin would pin the stub's bytes
//     until the orchestrator merges. Recorded as a deviation in the
//     final report.
// ---------------------------------------------------------------------------

#[test]
fn landing_identity() {
    let prod = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/helpers/sigsafe.rs");
    let bytes = std::fs::read(&prod).expect("read landing");
    assert_eq!(bytes.len(), 21016, "landing sigsafe.rs size drifted: expected 21016 B, got {}", bytes.len());
    assert_eq!(md5_hex(&bytes), "2ce61f0faea4a2a136131ed674fc2a63", "landing sigsafe.rs md5 drifted — re-measure and re-pin");
}
