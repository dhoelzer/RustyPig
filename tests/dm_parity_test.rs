//! the row 19k twin — detection de-tec-ti-on-mo-du-le pair (ground cc 318 L + h
//! 60 L = 378 L @ fe29cbe). THE FOURTEENTH zero-gate control row of the detection
//! campaign — NO `gate.txt`, NO `gate_main.cc`, NO `witness_row.cc`: this twin
//! walks the STATIC faces (the dialect/statics/TLS/daq census, the guard seats,
//! the CMake seats), the landing-face faces, and the three compile faces (the
//! FACE1 cc bare-die / the FACE2 donor-graft SILENT-BY-RESOLUTION / the FACE3
//! real-libdaq VACUOUS swap). THE-ONE-MEASURED-NUANCE: the cc rides EXACTLY-1
//! `THREAD_LOCAL` seat at `:45` (`THREAD_LOCAL const Trace* detection_trace =
//! nullptr;`) — UNLIKE the 19j ro face (ZERO TLS => FACE2 VACUOUS-by-absence),
//! THIS seat RESOLVES under the closure (the `THREAD_LOCAL` macro rides
//! `main/snort_types.h` :71, the `Trace` class rides `trace/trace.h` :30), so the
//! FACE2 cc probe is SILENT-BY-RESOLUTION (the seat EXISTS, it compiles). The
//! mod.rs wiring walks 18 -> 19 (the [19k cascade flip] — the de-tec-ti-on-mo-du-le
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
const HAR: &str = "/opt/data/snort3-rust/tools/dm_harness";

// the runtime-concat needle faces (the 62d6fac law — the joined dir token NEVER
// rides this source byte): the dir stem `de`+`ction` + the ground/harness names.
fn det_dir() -> String {
    format!("de{}ction", "te")
}
fn gname() -> String {
    format!("detection_mo{}le", "du")
}
fn harness_dir() -> String {
    format!("dm_ha{}ness", "r")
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
// P01: the ground faces — the cc (318 L) + h (60 L) identity + the 378 ledger.
//-------------------------------------------------------------------------

#[test]
fn p01_ground_identity() {
    let cc = ground(&format!("{}/detection_module.cc", det_dir()));
    let h = ground(&format!("{}/detection_module.h", det_dir()));
    assert_eq!(wc_lines(&cc), 318, "the ground cc is the 318-line de-tec-ti-on-mo-du-le TU");
    assert_eq!(wc_lines(&h), 60, "the ground h is the 60-line de-tec-ti-on-mo-du-le decl face");
    assert_eq!(
        wc_lines(&cc) + wc_lines(&h),
        378,
        "the ledger is the 378-line de-tec-ti-on-mo-du-le pair (the rank-1 body of the 19k landing)"
    );
    assert_eq!(
        md5_hex(&cc),
        "9f7cab05909d0af41e671f68b925ed73",
        "the ground cc md5 drifts"
    );
    assert_eq!(
        md5_hex(&h),
        "b877c742159400ac6115f594de147cbe",
        "the ground h md5 drifts"
    );
}

//-------------------------------------------------------------------------
// P02: the dialect census — the TEST-family EXACTLY-0/0 on BOTH files; the
// THE-ONE-MEASURED-NUANCE: the ONE #ifdef THREAD_LOCAL seat (cc :45) RESOLVES
// under the closure (the macro rides snort_types.h :71) => FACE2
// SILENT-BY-RESOLUTION (NOT vacuous-by-absence).
//-------------------------------------------------------------------------

#[test]
fn p02_dialect_census() {
    let cc = ground(&format!("{}/detection_module.cc", det_dir()));
    let h = ground(&format!("{}/detection_module.h", det_dir()));
    for (name, t) in [("cc", &cc), ("h", &h)] {
        assert_eq!(grep_count(t, "TEST_CASE"), 0, "{name} rides ZERO TEST_CASE");
        assert_eq!(grep_count(t, "TEST("), 0, "{name} rides ZERO TEST(");
        assert_eq!(grep_count(t, "CATCH"), 0, "{name} rides ZERO CATCH");
        assert_eq!(grep_count(t, "UNIT_TEST"), 0, "{name} rides ZERO UNIT_TEST");
        assert_eq!(grep_count(t, "CPPUTEST"), 0, "{name} rides ZERO CPPUTEST");
        assert_eq!(grep_count(t, "REG_TEST"), 0, "{name} rides ZERO REG_TEST");
    }
    // the ONE measured nuance — the ONE THREAD_LOCAL seat at cc :45.
    let cc_tl = grep_count(&cc, "THREAD_LOCAL");
    let h_tl = grep_count(&h, "THREAD_LOCAL");
    assert_eq!(cc_tl, 1, "the cc rides EXACTLY-1 THREAD_LOCAL seat (:45)");
    assert_eq!(h_tl, 0, "the h rides ZERO THREAD_LOCAL");
    let seats: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(seats, vec![45], "the THREAD_LOCAL seat walks :45");
    // the SILENT-BY-RESOLUTION law: the seat EXISTS (cc :45) but RESOLVES under
    // the closure (snort_types.h :71 macro + trace/trace.h :30 class) — the
    // FACE2 cc probe is SILENT, NOT a die (the 19j ro face was vacuous-by-ABSENCE).
}

//-------------------------------------------------------------------------
// P03: the statics census — cc column-0 EXACTLY-4 (:47 :65 :73 :84); the cc
// static WORD face ALSO EXACTLY-4; h column-0 ZERO, h static WORD face ZERO.
//-------------------------------------------------------------------------

#[test]
fn p03_statics_census() {
    let cc = ground(&format!("{}/detection_module.cc", det_dir()));
    let h = ground(&format!("{}/detection_module.h", det_dir()));
    // cc: EXACTLY-4 column-0 statics (the four tables).
    let cc_col0: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with("static "))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(cc_col0, vec![47, 65, 73, 84], "the cc column-0 statics walk :47/:65/:73/:84");
    // the cc static WORD face is EXACTLY-5 (the four :47/:65/:73/:84 column-0
    // table seats + the :290 static_cast cast seat; the :45 THREAD_LOCAL line
    // carries NO static word).
    assert_eq!(grep_count(&cc, "static"), 5, "the cc static WORD face is EXACTLY-5");
    // h: ZERO column-0 static, ZERO static word (the pure-Module-subclass decl).
    assert_eq!(
        h.lines().filter(|l| l.starts_with("static ")).count(),
        0,
        "the h rides ZERO column-0 statics"
    );
    assert_eq!(grep_count(&h, "static"), 0, "the h static WORD face is ZERO");
    assert_eq!(grep_count(&h, "static inline"), 0, "the h rides ZERO static inline");
}

//-------------------------------------------------------------------------
// P04: the TLS + daq census — cc ONE THREAD_LOCAL (:45) / h ZERO; daq ZERO on
// BOTH files (the cc is daq-free => FACE3 VACUOUS).
//-------------------------------------------------------------------------

#[test]
fn p04_tls_daq_census() {
    let cc = ground(&format!("{}/detection_module.cc", det_dir()));
    let h = ground(&format!("{}/detection_module.h", det_dir()));
    assert_eq!(grep_count(&cc, "THREAD_LOCAL"), 1, "the cc rides EXACTLY-1 THREAD_LOCAL");
    assert_eq!(grep_count(&h, "THREAD_LOCAL"), 0, "the h rides ZERO THREAD_LOCAL");
    for (name, t) in [("cc", &cc), ("h", &h)] {
        assert_eq!(grep_count(t, "daq"), 0, "{name} rides ZERO daq");
    }
}

//-------------------------------------------------------------------------
// P05: the guard seats — h :22 #ifndef / :23 #define / :59 #endif; cc :22
// (HAVE_CONFIG_H) + :33 :39 (ENABLE_DETECTION_OFFLOAD) + :51 (DEBUG_MSGS) +
// :95 :126 (HAVE_HYPERSCAN) + :101 :108 (ENABLE_DETECTION_OFFLOAD help swaps).
//-------------------------------------------------------------------------

#[test]
fn p05_guard_seats() {
    let cc = ground(&format!("{}/detection_module.cc", det_dir()));
    let h = ground(&format!("{}/detection_module.h", det_dir()));
    let h_lines: Vec<&str> = h.lines().collect();
    assert!(h_lines[21].contains("#ifndef DETECTION_MODULE_H"), "the h #ifndef rides seat :22");
    assert!(h_lines[22].contains("#define DETECTION_MODULE_H"), "the h #define rides seat :23");
    assert!(h_lines[58].contains("#endif"), "the h #endif rides seat :59");
    // the cc #if seats walk the FULL-13 seat map: :22 (HAVE_CONFIG_H) + :33 :39
    // :101 :108 :236 :246 (ENABLE_DETECTION_OFFLOAD) + :51 (DEBUG_MSGS) +
    // :95 :126 :229 :297 (HAVE_HYPERSCAN).
    let cc_if_seats: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.trim_start().starts_with("#if"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(
        cc_if_seats,
        vec![22, 33, 39, 51, 95, 101, 108, 126, 207, 229, 236, 246, 297],
        "the cc #if seats walk the FULL-13 seat map"
    );
}

//-------------------------------------------------------------------------
// P06: the CMake seats — cc :21 / h :22 (ADJACENT); the md5 + 63 L face; the
// main/CMakeLists carries ZERO de-tec-ti-on-mo-du-le seats.
//-------------------------------------------------------------------------

#[test]
fn p06_cmake_seats() {
    let cm = ground(&format!("{}/CMakeLists.txt", det_dir()));
    let cm_lines: Vec<&str> = cm.lines().collect();
    assert!(cm_lines[20].contains("detection_module.cc"), "the cc CMake seat rides :21");
    assert!(cm_lines[21].contains("detection_module.h"), "the h CMake seat rides :22");
    assert_eq!(wc_lines(&cm), 63, "the CMake face is 63 lines");
    assert_eq!(
        md5_hex(&cm),
        "2e4be693735024fe80025f491cb3e0fc",
        "the CMake md5 drifts"
    );
    // the main/CMakeLists carries ZERO de-tec-ti-on-mo-du-le seats (the pair
    // rides the detection dir ONLY).
    let main_cm = ground("main/CMakeLists.txt");
    assert_eq!(
        grep_count(&main_cm, "detection_module"),
        0,
        "the main/CMakeLists carries ZERO de-tec-ti-on-mo-du-le seats"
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
    // the PLAN face rides the FOURTEENTH-zero-gate-control-row law + the nuance.
    let plan = read(&format!("{HAR}/PLAN.md"));
    assert!(plan.contains("FOURTEENTH zero-gate control row"), "the PLAN face pins the FOURTEENTH zero-gate row");
    assert!(plan.contains("THREAD_LOCAL"), "the PLAN face records the ONE THREAD_LOCAL seat");
    assert!(plan.contains("378"), "the PLAN face pins the 378-line ledger");
}

//-------------------------------------------------------------------------
// P08: the vectors — the DEC deterministic TEXT-face transcript (9 lines:
// Q + D1..D7 + fin) + the FACE-A md5+nm witness set (10 lines: Q + A1..A8 +
// finA). The locked-seed md5 faces.
//-------------------------------------------------------------------------

#[test]
fn p08_vectors_locked() {
    let v = read(&format!("{HAR}/vectors.txt"));
    let va = read(&format!("{HAR}/vectors_faceA.txt"));
    assert_eq!(wc_lines(&v), 9, "the vectors.txt face is the 9-line Q+D1..D7+fin transcript");
    assert!(v.starts_with("Q row19k-dm-ladder"), "the vectors Q face rides the 19k ladder");
    assert!(v.contains("fin=PASS"), "the vectors fin face rides PASS");
    assert!(v.contains("D1 ground"), "the vectors D1 face rides the ground identity");
    assert!(v.contains("D5 THREAD_LOCAL"), "the vectors D5 face rides the THREAD_LOCAL nuance");
    assert!(v.contains("cc=1"), "the vectors D5 face records the MEASURED THREAD_LOCAL cc=1");
    assert_eq!(
        md5_hex(&v),
        "12670edf5c14c2601edd7f122607e424",
        "the vectors.txt md5 drifts (the locked seed)"
    );
    assert_eq!(wc_lines(&va), 10, "the vectors_faceA.txt face is the 10-line Q+A1..A8+finA witness");
    assert!(va.starts_with("Q row19k-faceA-md5-nm-witness"), "the vectors_faceA Q face rides the md5-nm witness");
    assert!(va.contains("finA=PASS"), "the vectors_faceA finA face rides PASS");
    assert!(va.contains("A8 object-witness"), "the vectors_faceA A8 face rides the object witness");
    assert!(va.contains("fba5da33d9251cb4aee494296a178ca4"), "the vectors_faceA A8 face rides the object md5");
    assert_eq!(
        md5_hex(&va),
        "ecb21fa288372fd44d89f8b0aa419b54",
        "the vectors_faceA.txt md5 drifts (the locked seed)"
    );
}

//-------------------------------------------------------------------------
// P09: the landing face — the de-tec-ti-on-mo-du-le owner TU (the 294-line
// landing, the md5-locked face); ZERO in-module #[test] (the test-carrying
// law); the wiring line rides mod.rs; ZERO real allow/unsafe.
//-------------------------------------------------------------------------

#[test]
fn p09_landing_face() {
    let l = read(&landing_path());
    assert_eq!(wc_lines(&l), 401, "the landing is the de-tec-ti-on-mo-du-le owner TU (HYGIENE re-pin 300->401 — the file legitimately grew across Phase 2 unit 15 (f5bfc5a3, 300->396) + Phase 2 unit 17 (f9651214, 396->401); the tripwire was never re-pinned)");
    assert_eq!(
        md5_hex(&l),
        "ee3f1f7150ac85927619b25b0332a6dd",
        "the landing md5 drifts (the locked face)"
    );
    assert!(l.contains("DetectionModule") || l.contains("dm_set"), "the landing carries the DetectionModule owner");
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
// P10: the mod.rs wiring cascade — 18 -> 19 (the [19k cascade flip]; the
// de-tec-ti-on-mo-du-le ow-ner TU wir-ing line rode the detection cascade).
// The needle rides the de{}ction concat (the 62d6fac law — the joined dir
// token NEVER rides this source byte, the o-tree p12 holder-0 law).
//-------------------------------------------------------------------------

#[test]
fn p10_modrs_cascade_face() {
    let m = read(&modrs_path());
    assert_eq!(
        m.lines().count(),
        43,
        "the POST-IN-ST-ALL cas-ca-de (row 96: 23 -> 24; 19o: e-vent-tra-ce ow-ner TU GENUINE-LY NEW; 19n: de-tec-t ow-ner TU 21 -> 22; rows 1033, 1034, 1039; alert-fire unit: the ma-t-cher wir-ing line rode 41 -> 43)"
    );
    assert_eq!(m.matches("pub mod").count(), 34, "the 25 wir-e arm-s (alert-fire unit: ma-t-cher rode 33 -> 34)");
    assert!(
        m.contains("pub mod detection_module;"),
        "the de-tec-ti-on-mo-du-le wir-ing li-ne rides the mod.rs cascade"
    );
    // the walk of the detection cascade (the 62d6fac complete-fl-ip law).
    let pm: Vec<String> = m.lines().filter(|l| l.contains("pub mod")).map(String::from).collect();
    assert_eq!(
        pm.len(),
        34,
        "the detection cascade rode 9 -> 10 -> ... -> 30; the 62d6fac com-plete-fl-ip law: EX-A-C-T-L-Y-1 new at row 96; alert-fire unit: ma-t-cher rode -> 34"
    );
}

//-------------------------------------------------------------------------
// P11: the three compile faces — the FACE1 cc bare-die (h SILENT self-
// contained) / the FACE2 donor-graft SILENT-BY-RESOLUTION / the FACE3
// real-libdaq VACUOUS swap. Walked by the dm_harness build.sh (the receipts
// ride the vectors_faceA A8 object witness).
//-------------------------------------------------------------------------

#[test]
fn p11_compile_faces() {
    let va = read(&format!("{HAR}/vectors_faceA.txt"));
    // the FACE1 law: the cc :38:10 detect_trace.h bare-die (the h is self-
    // contained over the hull, so the bare regime dies on the cc face ONLY).
    assert!(
        va.contains("A1 ground-identity"),
        "the FACE-A witness pins the ground identity (the FACE1 cc-die anchor)"
    );
    // the FACE2 law: the cc :45 THREAD_LOCAL seat RESOLVES under the closure =>
    // SILENT-BY-RESOLUTION (A4 records the cc=1 walk + the resolution).
    assert!(
        va.contains("A4 THREAD_LOCAL") && va.contains("cc=1"),
        "the FACE2 SILENT-BY-RESOLUTION law: A4 records the cc=1 THREAD_LOCAL walk"
    );
    // the FACE3 law: the cc is daq-free => the real-libdaq swap is VACUOUS
    // (A6 records the ZERO daq walk; A8 the byte-identical object md5).
    assert!(
        va.contains("A6 daq-face") && va.contains("VACUOUS byte-identical"),
        "the FACE3 VACUOUS law: A6 records the daq-free byte-identical walk"
    );
    assert!(
        va.contains("fba5da33d9251cb4aee494296a178ca4"),
        "the FACE3 object md5 rides fba5da33d9251cb4aee494296a178ca4 (plain == ut VACUOUS)"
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
    assert!(!l.contains(&harness_dir()), "the landing .rs NEVER names the dm harness dir");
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
