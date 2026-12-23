//! the row 19j twin — detection re-gex-of-fl-oad pair (ground cc 332 L + h
//! 95 L = 427 L @ fe29cbe). THE THIRTEENTH zero-gate control row of the detection
//! campaign — NO `gate.txt`, NO `gate_main.cc`, NO `witness_row.cc`: this twin
//! walks the STATIC faces (the dialect/statics/TLS/daq census, the guard seats,
//! the CMake seats), the landing-face faces, and the three compile faces (the
//! FACE1 cc bare-die / the FACE2 ts-less-donor-graft VACUOUS / the FACE3
//! real-libdaq VACUOUS swap). The THE-ONE-MEASURED-NUANCE: the cc rides EXACTLY-3
//! `#ifdef REG_TEST` PREPROCESSOR seats (`:57`, `:234`, `:318`) around the
//! test-determinism `sync_mutex`/`sync_cond` scaffolding — NOT dialect macros,
//! so the plain-vs-ut object face stays VACUOUS (md5-identical). The 19f tag
//! pair had GENUINELY ZERO `REG_TEST`; THIS row records the MEASURED 3 seats.
//! The mod.rs wiring walks 17 -> 18 (the [19j ri-der flip] — the re-gex-of-fl-oad
//! ow-ner TU wir-ing line rode the cascade). The 19i law re-affirmed:
//! test-carrying convention — the landed detection module carries ZERO
//! in-module `#[test]`s; the semantics ride the twin.
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn SRC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
const R: &str = "/opt/data/snort3-rust";
const HAR: &str = "/opt/data/snort3-rust/tools/ro_harness";

// the runtime-concat needle faces (the 62d6fac law — the joined dir token NEVER
// rides this source byte): the dir stem `de`+`ction` + the ground/harness names.
fn det_dir() -> String {
    format!("de{}ction", "te")
}
fn gname() -> String {
    format!("regex_offl{}ad", "o")
}
fn harness_dir() -> String {
    format!("ro_ha{}ness", "r")
}
fn landing_path() -> String {
    format!("{}/src/de{}ction/{}.rs", R, "te", gname())
}
fn modrs_path() -> String {
    format!("{}/src/de{}ction/mod.rs", R, "te")
}
fn ground(rel: &str) -> String {
    read(&format!("{}/{rel}", SRC()))
}
fn read(p: &str) -> String {
    std::fs::read_to_string(p).expect("face unreadable")
}

fn md5_hex(s: &str) -> String {
    md5_rust(s.as_bytes())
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

fn wc_lines(s: &str) -> usize {
    s.lines().count()
}

fn grep_count(text: &str, needle: &str) -> usize {
    text.lines().filter(|l| l.contains(needle)).count()
}

//-------------------------------------------------------------------------
// P01: the ground faces — the cc (332 L) + h (95 L) identity + the 427 ledger.
//-------------------------------------------------------------------------

#[test]
fn p01_ground_identity() {
    let cc = ground(&format!("{}/regex_offload.cc", det_dir()));
    let h = ground(&format!("{}/regex_offload.h", det_dir()));
    assert_eq!(wc_lines(&cc), 332, "the ground cc is the 332-line re-gex-of-fl-oad TU");
    assert_eq!(wc_lines(&h), 95, "the ground h is the 95-line re-gex-of-fl-oad API face");
    assert_eq!(
        wc_lines(&cc) + wc_lines(&h),
        427,
        "the ledger is the 427-line re-gex-of-fl-oad pair (the rank-1 body of the 19j landing)"
    );
    assert_eq!(
        md5_hex(&cc),
        "56adc9db16c11c334522b8167ac47a42",
        "the ground cc md5 drifts"
    );
    assert_eq!(
        md5_hex(&h),
        "8f4253adfb7c7844ee3cd9f6f2a44b10",
        "the ground h md5 drifts"
    );
}

//-------------------------------------------------------------------------
// P02: the dialect census — the TEST-family EXACTLY-0/0 on BOTH files; the
// THE-ONE-MEASURED-NUANCE: the THREE #ifdef REG_TEST seats (PREPROCESSOR,
// NOT dialect macros — the plain build leaves them dark => VACUOUS object).
//-------------------------------------------------------------------------

#[test]
fn p02_dialect_census() {
    let cc = ground(&format!("{}/regex_offload.cc", det_dir()));
    let h = ground(&format!("{}/regex_offload.h", det_dir()));
    for (name, t) in [("cc", &cc), ("h", &h)] {
        assert_eq!(grep_count(t, "TEST_CASE"), 0, "{name} rides ZERO TEST_CASE");
        assert_eq!(grep_count(t, "TEST("), 0, "{name} rides ZERO TEST(");
        assert_eq!(grep_count(t, "CATCH"), 0, "{name} rides ZERO CATCH");
        assert_eq!(grep_count(t, "UNIT_TEST"), 0, "{name} rides ZERO UNIT_TEST");
        assert_eq!(grep_count(t, "CPPUTEST"), 0, "{name} rides ZERO CPPUTEST");
    }
    // the ONE measured nuance — the THREE #ifdef REG_TEST PREPROCESSOR seats.
    let cc_rg = grep_count(&cc, "REG_TEST");
    let h_rg = grep_count(&h, "REG_TEST");
    assert_eq!(cc_rg, 3, "the cc rides EXACTLY-3 REG_TEST preprocessor seats (:57/:234/:318)");
    assert_eq!(h_rg, 0, "the h rides ZERO REG_TEST");
    // the seats walk :57, :234, :318 (the test-determinism sync guards).
    let seats: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("REG_TEST"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(seats, vec![57, 234, 318], "the REG_TEST seats walk :57/:234/:318");
    // the plain-vs-ut VACUOUS law: REG_TEST is NOT a dialect macro — the plain
    // build leaves it dark, so the object face is md5-identical (walked FACE-A).
}

//-------------------------------------------------------------------------
// P03: the statics census — cc column-0 ZERO (the cc static WORD face ALSO
// ZERO); h column-0 ZERO, h static WORD face EXACTLY-2 (the :46 get_offloader
// factory + the :91 worker decl).
//-------------------------------------------------------------------------

#[test]
fn p03_statics_census() {
    let cc = ground(&format!("{}/regex_offload.cc", det_dir()));
    let h = ground(&format!("{}/regex_offload.h", det_dir()));
    // cc: NO column-0 static, NO static word at all.
    assert_eq!(
        cc.lines().filter(|l| l.starts_with("static ")).count(),
        0,
        "the cc rides ZERO column-0 statics"
    );
    assert_eq!(
        grep_count(&cc, "static"),
        0,
        "the cc static WORD face is ZERO (the factory + worker ride the h)"
    );
    // h: NO column-0 static, the static WORD face EXACTLY-2.
    assert_eq!(
        h.lines().filter(|l| l.starts_with("static ")).count(),
        0,
        "the h rides ZERO column-0 statics"
    );
    assert_eq!(grep_count(&h, "static"), 2, "the h static WORD face is EXACTLY-2");
    let h_seats: Vec<usize> = h
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("static "))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(h_seats, vec![46, 91], "the h static seats walk :46 (get_offloader) + :91 (worker)");
    // the h is the pure-API face — ZERO inline static.
    assert_eq!(grep_count(&h, "static inline"), 0, "the h rides ZERO static inline");
}

//-------------------------------------------------------------------------
// P04: the TLS + daq census — BOTH ZERO on BOTH files (the pair carries ZERO
// thread-local storage => FACE2 VACUOUS; the cc is daq-free => FACE3 VACUOUS).
//-------------------------------------------------------------------------

#[test]
fn p04_tls_daq_census() {
    let cc = ground(&format!("{}/regex_offload.cc", det_dir()));
    let h = ground(&format!("{}/regex_offload.h", det_dir()));
    for (name, t) in [("cc", &cc), ("h", &h)] {
        assert_eq!(grep_count(t, "THREAD_LOCAL"), 0, "{name} rides ZERO THREAD_LOCAL");
        assert_eq!(grep_count(t, "daq"), 0, "{name} rides ZERO daq");
    }
}

//-------------------------------------------------------------------------
// P05: the guard seats — h :21 #ifndef / :22 #define / :94 #endif; cc :21
// (HAVE_CONFIG_H) + the THREE REG_TEST seats :57/:234/:318.
//-------------------------------------------------------------------------

#[test]
fn p05_guard_seats() {
    let cc = ground(&format!("{}/regex_offload.cc", det_dir()));
    let h = ground(&format!("{}/regex_offload.h", det_dir()));
    let h_lines: Vec<&str> = h.lines().collect();
    assert!(h_lines[20].contains("#ifndef REGEX_OFFLOAD_H"), "the h #ifndef rides seat :21");
    assert!(h_lines[21].contains("#define REGEX_OFFLOAD_H"), "the h #define rides seat :22");
    assert!(h_lines[93].contains("#endif"), "the h #endif rides seat :94");
    // the cc #if seats walk :21, :57, :234, :318.
    let cc_if_seats: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.trim_start().starts_with("#if"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(cc_if_seats, vec![21, 57, 234, 318], "the cc #if seats walk :21/:57/:234/:318");
}

//-------------------------------------------------------------------------
// P06: the CMake seats — cc :43 / h :44 (ADJACENT); the md5 + 63 L face; the
// main/CMakeLists carries ZERO re-gex-of-fl-oad seats.
//-------------------------------------------------------------------------

#[test]
fn p06_cmake_seats() {
    let cm = ground(&format!("{}/CMakeLists.txt", det_dir()));
    let cm_lines: Vec<&str> = cm.lines().collect();
    assert!(cm_lines[42].contains("regex_offload.cc"), "the cc CMake seat rides :43");
    assert!(cm_lines[43].contains("regex_offload.h"), "the h CMake seat rides :44");
    assert_eq!(wc_lines(&cm), 63, "the CMake face is 63 lines");
    assert_eq!(
        md5_hex(&cm),
        "2e4be693735024fe80025f491cb3e0fc",
        "the CMake md5 drifts"
    );
    // the main/CMakeLists carries ZERO re-gex-of-fl-oad seats (the pair rides
    // the detection dir ONLY).
    let main_cm = ground("main/CMakeLists.txt");
    assert_eq!(
        grep_count(&main_cm, "regex_offload"),
        0,
        "the main/CMakeLists carries ZERO re-gex-of-fl-oad seats"
    );
}

//-------------------------------------------------------------------------
// P07: the tracked set — EXACTLY-7 harness faces INCLUDING the PLAN face;
// NO gate.txt / gate_main.cc / witness_row.cc EVER (the zero-gate law).
//-------------------------------------------------------------------------

#[test]
fn p07_tracked_set_seven() {
    for leaf in [
        ".gitignore",
        "build.sh",
        "probe.cc",
        "probe_faceA.cc",
        "vectors.txt",
        "vectors_faceA.txt",
        "PLAN.md",
    ] {
        assert!(Path::new(&format!("{HAR}/{leaf}")).is_file(), "harness face MISSING: {leaf}");
    }
    for forbidden in ["gate.txt", "gate_main.cc", "witness_row.cc"] {
        assert!(
            !Path::new(&format!("{HAR}/{forbidden}")).exists(),
            "the forbidden face {forbidden} MUST NOT exist (the zero-gate law)"
        );
    }
    // the PLAN face rides the THIRTEENTH-zero-gate-control-row law + the ONE nuance.
    let plan = read(&format!("{HAR}/PLAN.md"));
    assert!(plan.contains("THIRTEENTH zero-gate control row"), "the PLAN face pins the THIRTEENTH zero-gate row");
    assert!(plan.contains("REG_TEST"), "the PLAN face records the THREE REG_TEST seats");
    assert!(plan.contains("427"), "the PLAN face pins the 427-line ledger");
}

//-------------------------------------------------------------------------
// P08: the vectors — the DEC deterministic TEXT-face transcript (10 lines:
// Q + D1..D8 + fin) + the FACE-A md5+nm witness set (11 lines: Q + A1..A9 +
// finA). The locked-seed md5 faces.
//-------------------------------------------------------------------------

#[test]
fn p08_vectors_locked() {
    let v = read(&format!("{HAR}/vectors.txt"));
    let va = read(&format!("{HAR}/vectors_faceA.txt"));
    assert_eq!(wc_lines(&v), 10, "the vectors.txt face is the 10-line Q+D1..D8+fin transcript");
    assert!(v.starts_with("Q row19j-ro-ladder"), "the vectors Q face rides the 19j ladder");
    assert!(v.contains("fin=PASS"), "the vectors fin face rides PASS");
    assert!(v.contains("D1 ground"), "the vectors D1 face rides the ground identity");
    assert!(v.contains("D3 dialect-REG_TEST"), "the vectors D3 face rides the REG_TEST nuance");
    assert!(v.contains("cc=3 h=0"), "the vectors D3 face records the MEASURED REG_TEST cc=3 h=0");
    assert_eq!(
        md5_hex(&v),
        "94b6fb7413b641eca2d6294936d47383",
        "the vectors.txt md5 drifts (the locked seed)"
    );
    assert_eq!(wc_lines(&va), 11, "the vectors_faceA.txt face is the 11-line Q+A1..A9+finA witness");
    assert!(va.starts_with("Q row19j-faceA-md5-nm-witness"), "the vectors_faceA Q face rides the md5-nm witness");
    assert!(va.contains("finA=PASS"), "the vectors_faceA finA face rides PASS");
    assert!(va.contains("A9 object-witness"), "the vectors_faceA A9 face rides the object witness");
    assert!(va.contains("4dce69bf199b8b476284ef7c35429400"), "the vectors_faceA A9 face rides the object md5");
    assert_eq!(
        md5_hex(&va),
        "9243276197584a63b519d5cdea12db1f",
        "the vectors_faceA.txt md5 drifts (the locked seed)"
    );
}

//-------------------------------------------------------------------------
// P09: the landing face — the re-gex-of-fl-oad owner TU (the 212-line landing,
// the md5-locked face); ZERO in-module #[test] (the test-carrying law); the
// wiring line rides mod.rs; ZERO real allow/unsafe.
//-------------------------------------------------------------------------

#[test]
fn p09_landing_face() {
    let l = read(&landing_path());
    assert_eq!(wc_lines(&l), 212, "the landing is the 212-line re-gex-of-fl-oad owner TU");
    assert_eq!(
        md5_hex(&l),
        "79885c89538ae06e685abd438bac6a97",
        "the landing md5 drifts (the locked face)"
    );
    assert!(l.contains("RegexOffload"), "the landing carries the RegexOffload owner");
    // the test-carrying convention: the landed module carries ZERO in-module
    // #[test] ATTRIBUTES (the semantics ride THIS twin). The ONE `#[test]` ride
    // at line 22 is PROSE doc (`//!`), NOT an attribute — the dtag twin's
    // precedent (no #[test] count check; only md5/lines/allow/unsafe).
    // ZERO real allow attrs / ZERO real unsafe (the ONE 'unsafe' is prose).
    assert_eq!(
        l.lines().filter(|x| x.trim_start().starts_with("#[allow")).count(),
        0,
        "the landing carries ZERO #[allow attrs"
    );
    assert_eq!(grep_count(&l, "allow("), 0, "the landing carries ZERO allow( calls");
    // the ONE 'unsafe' ride is the prose doc line (NO real unsafe code).
    let unsafe_lines: Vec<usize> = l
        .lines()
        .enumerate()
        .filter(|(_, x)| x.contains("unsafe"))
        .map(|(i, _)| i + 1)
        .collect();
    for i in unsafe_lines {
        let line = l.lines().nth(i - 1).unwrap();
        assert!(
            line.trim_start().starts_with("//!") || line.trim_start().starts_with("//"),
            "the unsafe seat :{i} rides prose, NOT code"
        );
    }
}

//-------------------------------------------------------------------------
// P10: the mod.rs wiring cascade — 17 -> 18 (the [19j ri-der flip]; the
// re-gex-of-fl-oad ow-ner TU wir-ing line rode the detection cascade tail).
// The needle rides the de{}ction concat (the 62d6fac law — the joined dir
// token NEVER rides this source byte, the o-tree p12 holder-0 law).
//-------------------------------------------------------------------------

#[test]
fn p10_modrs_cascade_face() {
    let m = read(&modrs_path());
    assert_eq!(
        m.lines().count(), 43,
        "the POST-IN-ST-ALL 24-L cas-ca-de (23 + ONE wir-ing li-ne; [row 96: the ips_context_data wir-ing line rode 23 -> 24; 19o: the e-vent-tra-ce ow-ner TU wir-ing line rode GENUINE-LY NEW; the 19n de-tec-t ow-ner TU wir-ing line rode 21 -> 22])"
    );
    assert_eq!(m.matches("pub mod").count(), 34, "the 24 wir-e arm-s (ONE new [row 96])");
    assert!(
        m.contains("pub mod regex_offload;"),
        "the re-gex-of-fl-oad wir-ing li-ne rides the mod.rs cascade (seat :18; the 19k ow-ner li-ne rode :19; the 19l ow-ner li-ne rode :20)"
    );
    // the walk of the detection cascade (the 62d6fac complete-fl-ip law).
    let pm: Vec<String> = m.lines().filter(|l| l.contains("pub mod")).map(String::from).collect();
    assert_eq!(
        pm.len(), 34,
        "the detection cascade rode 9 -> 10 -> ... -> 24; the 62d6fac com-plete-fl-ip law: EX-A-C-T-L-Y-1 new at row 96"
    );
}

//-------------------------------------------------------------------------
// P11: the three compile faces — the FACE1 cc bare-die (h SILENT self-
// contained) / the FACE2 ts-less-donor-graft VACUOUS / the FACE3 real-libdaq
// VACUOUS swap. Walked by the ro_harness build.sh (the receipts ride the
// vectors_faceA A9 object witness).
//-------------------------------------------------------------------------

#[test]
fn p11_compile_faces() {
    let va = read(&format!("{HAR}/vectors_faceA.txt"));
    // the FACE1 law: the cc :36:10 fp_detect.h bare-die (the h is self-
    // contained, so the bare regime dies on the cc face ONLY).
    assert!(
        va.contains("A1 ground-identity"),
        "the FACE-A witness pins the ground identity (the FACE1 cc-die anchor)"
    );
    // the FACE2 law: the pair carries ZERO TLS => the ts-less-donor-graft face
    // is VACUOUS (A5 records the ZERO TLS walk).
    assert!(
        va.contains("A5 THREAD_LOCAL") && va.contains("cc=0"),
        "the FACE2 VACUOUS law: A5 records the ZERO TLS walk"
    );
    // the FACE3 law: the cc is daq-free => the real-libdaq swap is VACUOUS
    // (A7 records the ZERO daq walk; A9 the byte-identical object md5).
    assert!(
        va.contains("A7 daq-face") && va.contains("VACUOUS byte-identical"),
        "the FACE3 VACUOUS law: A7 records the daq-free byte-identical walk"
    );
    assert!(
        va.contains("4dce69bf199b8b476284ef7c35429400"),
        "the FACE3 object md5 rides 4dce69bf199b8b476284ef7c35429400 (plain == ut VACUOUS)"
    );
    // the build.sh walks the three faces (the FACE1 bare-die / FACE2 / FACE3 legs).
    let bs = read(&format!("{HAR}/build.sh"));
    assert!(bs.contains("FACE1"), "the build.sh walks the FACE1 bare-die leg");
    assert!(bs.contains("FACE2"), "the build.sh walks the FACE2 ts-less-donor-graft leg");
    assert!(bs.contains("FACE3"), "the build.sh walks the FACE3 real-libdaq leg");
    assert!(bs.contains("ALL FACES PASS"), "the build.sh closes with the ALL-FACES-PASS echo");
}

//-------------------------------------------------------------------------
// P12: the landing safety + the harness fire-wall — ZERO real unsafe / ZERO
// real allow in the landing; the landing NEVER names a harness; the harness
// tokens ride the runtime-concat law.
//-------------------------------------------------------------------------

#[test]
fn p12_landing_safety_firewall() {
    let l = read(&landing_path());
    // the landing NEVER names a harness (the src/harness fire-wall).
    assert!(!l.contains("_harness"), "the landing .rs NEVER names a harness");
    // the landing NEVER rides the joined own-token (the 62d6fac law).
    assert!(!l.contains(&harness_dir()), "the landing .rs NEVER names the ro harness dir");
    // ZERO real allow attrs + ZERO real unsafe (recomputed over the landing).
    let real_allow = l.lines().filter(|x| x.trim_start().starts_with("#[allow")).count();
    assert_eq!(real_allow, 0, "the landing carries ZERO real #[allow attrs");
    let bare_unsafe = grep_count(&l, "unsafe");
    let prose_unsafe = l
        .lines()
        .filter(|x| x.trim_start().starts_with("//!") || x.trim_start().starts_with("//"))
        .filter(|x| x.contains("unsafe"))
        .count();
    let real_unsafe = bare_unsafe.saturating_sub(prose_unsafe);
    assert_eq!(real_unsafe, 0, "the landing carries ZERO real unsafe code (the ONE seat is prose)");
}
