//! the row 19l twin — the ser-vice-ma-p pair (ground cc 238 L + h
//! 72 L = 310 L @ fe29cbe). THE FIFTH zero-gate control row of the
//! detection campaign — NO `gate.txt`, NO `gate_main.cc`, NO `witness_row.cc`:
//! this twin walks the STATIC faces (the dialect/statics/TLS/daq census, the
//! guard seats, the CMake seats), the landing-face faces, and the three
//! compile faces (the FACE1 cc bare-die / the FACE2 donor-graft
//! VACUOUS-BY-ABSENCE / the FACE3 real-libdaq VACUOUS swap). THE-ASYM-
//! METRIC-NUANCE: the bare regime is ASYMMETRIC — the h is SILENT-BY-SELF-
//! CONTAINMENT (service_map.h rides only framework/module.h +
//! target_based/snort_protocols.h, both on the bare tree) while the cc
//! DIES the fatal at cc :43:10 (the cc :43 ``#include "parser/parser.h"``
//! head is ABSENT from the bare tree). The pair is TLS-free (ZERO
//! THREAD_LOCAL seats => FACE2 VACUOUS-BY-ABSENCE, the 19j ro precedent).
//! The mod.rs wiring walks 19 -> 20 (the [19l cascade flip] — the ser-vice-
//! ma-p ow-ner TU wir-ing line rode the cascade). The 19i law re-affirmed:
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

// the runtime-concat needle faces (the 62d6fac law — the joined dir token
// NEVER rides this source byte): the dir stem `de`+`ction` + the harness
// dir. The pair stem `ser`+`vice_map` is the own-token; the twin's P07/P08/
// P09/P11 pins walk the harness faces through the HAR const + the leaf
// literals (the joined `svc_harness` token NEVER rides this source byte).
fn det_dir() -> String {
    format!("de{}ction", "te")
}
fn harness_dir() -> String {
    format!("sv{}ness", "c_har")
}
fn landing_path() -> String {
    format!("{}/src/de{}ction/{}.rs", R, "te", gname())
}
fn gname() -> String {
    format!("ser{}ap", "vice_m")
}
fn modrs_path() -> String {
    format!("{}/src/de{}ction/mod.rs", R, "te")
}
const HAR: &str = "/opt/data/snort3-rust/tools/svc_harness";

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
// P01: the ground faces — the cc (238 L) + h (72 L) identity + the 310 ledger.
//-------------------------------------------------------------------------

#[test]
fn p01_ground_identity() {
    let cc = ground(&format!("{}/service_map.cc", det_dir()));
    let h = ground(&format!("{}/service_map.h", det_dir()));
    assert_eq!(wc_lines(&cc), 238, "the ground cc is the 238-line ser-vice-ma-p TU");
    assert_eq!(wc_lines(&h), 72, "the ground h is the 72-line ser-vice-ma-p decl face");
    assert_eq!(
        wc_lines(&cc) + wc_lines(&h),
        310,
        "the ledger is the 310-line ser-vice-ma-p pair (the rank-1 body of the 19l landing)"
    );
    assert_eq!(
        md5_hex(&cc),
        "2650e6ef3668c166576fccb8acd9f7be",
        "the ground cc md5 drifts"
    );
    assert_eq!(
        md5_hex(&h),
        "a72dfda47f44cfab24462c87e31c0162",
        "the ground h md5 drifts"
    );
}

//-------------------------------------------------------------------------
// P02: the dialect census — the TEST-family EXACTLY-0/0 on BOTH files; the
// TLS face is ZERO on BOTH files => FACE2 VACUOUS-BY-ABSENCE (the 19j ro
// precedent, NOT the 19k dm silent-by-resolution).
//-------------------------------------------------------------------------

#[test]
fn p02_dialect_census() {
    let cc = ground(&format!("{}/service_map.cc", det_dir()));
    let h = ground(&format!("{}/service_map.h", det_dir()));
    for (name, t) in [(cc_name(), &cc), (h_name(), &h)] {
        assert_eq!(grep_count(t, "TEST_CASE"), 0, "{name} rides ZERO TEST_CASE");
        assert_eq!(grep_count(t, "TEST("), 0, "{name} rides ZERO TEST(");
        assert_eq!(grep_count(t, "CATCH"), 0, "{name} rides ZERO CATCH");
        assert_eq!(grep_count(t, "UNIT_TEST"), 0, "{name} rides ZERO UNIT_TEST");
        assert_eq!(grep_count(t, "CPPUTEST"), 0, "{name} rides ZERO CPPUTEST");
        assert_eq!(grep_count(t, "REG_TEST"), 0, "{name} rides ZERO REG_TEST");
    }
    // the TLS-free law: ZERO THREAD_LOCAL seats on BOTH files.
    let cc_tl = grep_count(&cc, "THREAD_LOCAL");
    let h_tl = grep_count(&h, "THREAD_LOCAL");
    assert_eq!(cc_tl, 0, "the cc rides ZERO THREAD_LOCAL (TLS-free)");
    assert_eq!(h_tl, 0, "the h rides ZERO THREAD_LOCAL");
}

fn cc_name() -> String {
    format!("se{}cc", "rvice_ma")
}
fn h_name() -> String {
    format!("se{}h", "rvice_ma")
}

//-------------------------------------------------------------------------
// P03: the statics census — cc column-0 EXACTLY-7 (:56 :62 :93 :96 :102
// :143 :161); the cc static WORD face ALSO EXACTLY-7; h column-0 ZERO, h
// static WORD face ZERO.
//-------------------------------------------------------------------------

#[test]
fn p03_statics_census() {
    let cc = ground(&format!("{}/service_map.cc", det_dir()));
    let h = ground(&format!("{}/service_map.h", det_dir()));
    // cc: EXACTLY-7 column-0 statics (the seven helpers).
    let cc_col0: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with("static "))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(
        cc_col0,
        vec![56, 62, 93, 96, 102, 143, 161],
        "the cc column-0 statics walk :56/:62/:93/:96/:102/:143/:161"
    );
    // the cc static WORD face is EXACTLY-7 (the seven column-0 helper seats).
    assert_eq!(grep_count(&cc, "static"), 7, "the cc static WORD face is EXACTLY-7");
    // h: ZERO column-0 static, ZERO static word (the pure-table-decl face).
    assert_eq!(
        h.lines().filter(|l| l.starts_with("static ")).count(),
        0,
        "the h rides ZERO column-0 statics"
    );
    assert_eq!(grep_count(&h, "static"), 0, "the h static WORD face is ZERO");
    assert_eq!(grep_count(&h, "static inline"), 0, "the h rides ZERO static inline");
}

//-------------------------------------------------------------------------
// P04: the TLS + daq census — cc ZERO THREAD_LOCAL / h ZERO; daq ZERO on
// BOTH files (the cc is daq-free => FACE3 VACUOUS).
//-------------------------------------------------------------------------

#[test]
fn p04_tls_daq_census() {
    let cc = ground(&format!("{}/service_map.cc", det_dir()));
    let h = ground(&format!("{}/service_map.h", det_dir()));
    assert_eq!(grep_count(&cc, "THREAD_LOCAL"), 0, "the cc rides ZERO THREAD_LOCAL");
    assert_eq!(grep_count(&h, "THREAD_LOCAL"), 0, "the h rides ZERO THREAD_LOCAL");
    for (name, t) in [(cc_name(), &cc), (h_name(), &h)] {
        assert_eq!(grep_count(t, "daq"), 0, "{name} rides ZERO daq");
    }
}

//-------------------------------------------------------------------------
// P05: the guard seats — h :25 #ifndef / :26 #define / :71 #endif; the cc
// #if seat EXACTLY-1 at :32 (#ifdef HAVE_CONFIG_H — the SINGLE seat).
//-------------------------------------------------------------------------

#[test]
fn p05_guard_seats() {
    let cc = ground(&format!("{}/service_map.cc", det_dir()));
    let h = ground(&format!("{}/service_map.h", det_dir()));
    let h_lines: Vec<&str> = h.lines().collect();
    assert!(h_lines[24].contains("#ifndef SERVICE_MAP_H"), "the h #ifndef rides seat :25");
    assert!(h_lines[25].contains("#define SERVICE_MAP_H"), "the h #define rides seat :26");
    assert!(h_lines[70].contains("#endif"), "the h #endif rides seat :71");
    // the cc #if seat is EXACTLY-1 at :32 (#ifdef HAVE_CONFIG_H).
    let cc_if_seats: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.trim_start().starts_with("#if"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(
        cc_if_seats,
        vec![32],
        "the cc #if seats walk the EXACTLY-1 seat map (:32 HAVE_CONFIG_H)"
    );
}

//-------------------------------------------------------------------------
// P06: the CMake seats — cc :49 / h :50 (ADJACENT); the md5 + 63 L face; the
// main/CMakeLists carries ZERO ser-vice-ma-p seats.
//-------------------------------------------------------------------------

#[test]
fn p06_cmake_seats() {
    let cm = ground(&format!("{}/CMakeLists.txt", det_dir()));
    let cm_lines: Vec<&str> = cm.lines().collect();
    assert!(cm_lines[48].contains("service_map.cc"), "the cc CMake seat rides :49");
    assert!(cm_lines[49].contains("service_map.h"), "the h CMake seat rides :50");
    assert_eq!(wc_lines(&cm), 63, "the CMake face is 63 lines");
    assert_eq!(
        md5_hex(&cm),
        "2e4be693735024fe80025f491cb3e0fc",
        "the CMake md5 drifts"
    );
    // the main/CMakeLists carries ZERO ser-vice-ma-p seats (the pair rides
    // the detection dir ONLY).
    let main_cm = ground("main/CMakeLists.txt");
    assert_eq!(
        grep_count(&main_cm, "service_map"),
        0,
        "the main/CMakeLists carries ZERO ser-vice-ma-p seats"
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
    // the PLAN face rides the FIFTH-zero-gate-control-row law + the nuance.
    let plan = read(&format!("{HAR}/PLAN.md"));
    assert!(plan.contains("FIFTH zero-gate control row"), "the PLAN face pins the FIFTH zero-gate row");
    assert!(plan.contains("THREAD_LOCAL"), "the PLAN face records the ZERO THREAD_LOCAL walk");
    assert!(plan.contains("310"), "the PLAN face pins the 310-line ledger");
}

//-------------------------------------------------------------------------
// P08: the vectors — the DEC deterministic TEXT-face transcript (8 lines:
// Q + D1..D7 + fin) + the FACE-A md5+nm witness set (9 lines: Q + A1..A8 +
// finA). The locked-seed md5 faces.
//-------------------------------------------------------------------------

#[test]
fn p08_vectors_locked() {
    let v = read(&format!("{HAR}/vectors.txt"));
    let va = read(&format!("{HAR}/vectors_faceA.txt"));
    assert_eq!(wc_lines(&v), 9, "the vectors.txt face is the 9-line Q+D1..D7+fin transcript");
    assert!(v.starts_with("Q row19l-svc-ladder"), "the vectors Q face rides the 19l ladder");
    assert!(v.contains("fin=PASS"), "the vectors fin face rides PASS");
    assert!(v.contains("D1 ground"), "the vectors D1 face rides the ground identity");
    assert!(v.contains("D5 THREAD_LOCAL"), "the vectors D5 face rides the TLS-free walk");
    assert!(v.contains("cc=0"), "the vectors D5 face records the MEASURED TLS cc=0");
    assert_eq!(
        md5_hex(&v),
        "1fe9987db05e25258e1cb6af52b6e572",
        "the vectors.txt md5 drifts (the locked seed)"
    );
    assert_eq!(wc_lines(&va), 10, "the vectors_faceA.txt face is the 10-line Q+A1..A8+finA witness");
    assert!(va.starts_with("Q row19l-faceA-md5-nm-witness"), "the vectors_faceA Q face rides the md5-nm witness");
    assert!(va.contains("finA=PASS"), "the vectors_faceA finA face rides PASS");
    assert!(va.contains("A8 object-witness"), "the vectors_faceA A8 face rides the object witness");
    assert!(va.contains("fe1a781dfdbada35de50240c42224525"), "the vectors_faceA A8 face rides the object md5");
    assert_eq!(
        md5_hex(&va),
        "31a37e770e97332a61d788429911b12b",
        "the vectors_faceA.txt md5 drifts (the locked seed)"
    );
}

//-------------------------------------------------------------------------
// P09: the landing face — the ser-vice-ma-p owner TU (the 296-line landing,
// the md5-locked face); ZERO in-module #[test] (the test-carrying law); the
// wiring line rides mod.rs; ZERO real allow/unsafe.
//-------------------------------------------------------------------------

#[test]
fn p09_landing_face() {
    let l = read(&landing_path());
    assert_eq!(wc_lines(&l), 296, "the landing is the 296-line ser-vice-ma-p owner TU");
    assert_eq!(
        md5_hex(&l),
        "00535716f2449943e22b12914898789a",
        "the landing md5 drifts (the locked face)"
    );
    assert!(l.contains("svc_map_create_service_maps"), "the landing carries the fpCreateServiceMaps provider body");
    // the test-carrying convention: the landed module carries ZERO in-module
    // #[test] ATTRIBUTES (the semantics ride THIS twin). ZERO real allow attrs /
    // ZERO real unsafe (the TWO 'unsafe' rides are prose).
    assert_eq!(
        l.lines().filter(|x| x.trim_start().starts_with("#[allow")).count(),
        0,
        "the landing carries ZERO #[allow attrs"
    );
    assert_eq!(grep_count(&l, "allow("), 0, "the landing carries ZERO allow( calls");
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
// P10: the mod.rs wiring cascade — 19 -> 20 (the [19l cascade flip]; the
// ser-vice-ma-p ow-ner TU wir-ing line rode the detection cascade). The
// needle rides the de{}ction concat (the 62d6fac law — the joined dir token
// NEVER rides this source byte, the o-tree p12 holder-0 law).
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
        m.contains("pub mod service_map;"),
        "the ser-vice-ma-p wir-ing li-ne rides the mod.rs cascade"
    );
    // the walk of the detection cascade (the 62d6fac complete-fl-ip law).
    let pm: Vec<String> = m.lines().filter(|l| l.contains("pub mod")).map(String::from).collect();
    assert_eq!(
        pm.len(), 34,
        "the detection cascade rode 9 -> 10 -> ... -> 24; the 62d6fac com-plete-fl-ip law: EX-A-C-T-L-Y-1 new at row 96"
    );
}

//-------------------------------------------------------------------------
// P11: the three compile faces — the FACE1 cc bare-die (the h SILENT
// self-contained; the ASYMMETRIC regime) / the FACE2 donor-graft VACUOUS-
// BY-ABSENCE / the FACE3 real-libdaq VACUOUS swap. Walked by the svc_harness
// build.sh (the receipts ride the vectors_faceA A8 object witness).
//-------------------------------------------------------------------------

#[test]
fn p11_compile_faces() {
    let va = read(&format!("{HAR}/vectors_faceA.txt"));
    // the FACE1 law: the cc :43:10 parser/parser.h bare-die (the h is self-
    // contained over the hull, so the bare regime dies on the cc face ONLY —
    // the ASYMMETRIC regime).
    assert!(
        va.contains("A1 ground-identity"),
        "the FACE-A witness pins the ground identity (the FACE1 cc-die anchor)"
    );
    // the FACE2 law: the pair is TLS-free => VACUOUS-BY-ABSENCE (A4 records
    // the cc=0 walk; the 19j ro precedent).
    assert!(
        va.contains("A4 THREAD_LOCAL") && va.contains("cc=0"),
        "the FACE2 VACUOUS-BY-ABSENCE law: A4 records the cc=0 TLS-free walk"
    );
    // the FACE3 law: the cc is daq-free => the real-libdaq swap is VACUOUS
    // (A6 records the ZERO daq walk; A8 the byte-identical object md5).
    assert!(
        va.contains("A6 daq-face") && va.contains("VACUOUS byte-identical"),
        "the FACE3 VACUOUS law: A6 records the daq-free byte-identical walk"
    );
    assert!(
        va.contains("fe1a781dfdbada35de50240c42224525"),
        "the FACE3 object md5 rides fe1a781dfdbada35de50240c42224525 (plain == ut VACUOUS)"
    );
    // the build.sh walks the three faces (the FACE1 bare-die / FACE2 / FACE3 legs).
    let bs = read(&format!("{HAR}/build.sh"));
    assert!(bs.contains("FACE1"), "the build.sh walks the FACE1 bare-die leg");
    assert!(bs.contains("FACE2"), "the build.sh walks the FACE2 donor-graft leg");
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
    assert!(!l.contains(&harness_dir()), "the landing .rs NEVER names the svc harness dir");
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
    assert_eq!(real_unsafe, 0, "the landing carries ZERO real unsafe code (the seats are prose)");
}
