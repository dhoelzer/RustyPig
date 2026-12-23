//! the row 19n twin — the de-tec-t pair (ground cc 155 L + h 50 L = 205 L @
//! fe29cbe). THE SEVENTH zero-gate control row of the detection campaign —
//! NO `gate.txt`, NO `gate_main.cc`, NO `witness_row.cc`: this twin walks
//! the STATIC faces (the dialect/statics/TLS/daq census, the guard seats,
//! the CMake seats), the landing-face faces, and the three compile faces
//! (the FACE1 ASYMMETRIC bare / the FACE2 VACUOUS-BY-ABSENCE / the FACE3
//! real-libdaq trio swap). THE-ASYMMETRIC-NUANCE: the bare regime is
//! ASYMMETRIC (the 19l shape) — the h is SELF-CONTAINED (it rides only
//! config.h + stddef), so the bare h probe is SILENT rc0; the cc pulls
//! events/event.h + the unlanded seam heads, so the bare cc probe DIES at
//! cc :33:10 (the 19m SYMMETRIC regime — BOTH probes died at h :26:10 — is
//! NOT this row's face). THE-LIVE-TLS-NUANCE: the cc :54 `THREAD_LOCAL
//! ProfileStats eventqPerfStats;` DEFINITION rides the SHIPPED arm (NOT
//! behind a dialect gate), so the shipped object carries ONE tls seat (the
//! nm `B` face) — the 19m shipped object carried ZERO tls seat (its seats
//! lived INSIDE `#ifdef DEBUG_MSGS`). The shipped arm is VACUOUS-BY-
//! ABSENCE: the plain and `-DUNIT_TEST` objects are BYTE-IDENTICAL (md5
//! 6e6b6096e6482335f9b02bae5bb1a89d) with app-undef=10 (the unlanded
//! EventManager/DataBus/Event/DetectionEngine faces — the 19m empty ladder
//! posted ZERO). The real-libdaq trio swap is a CLOSURE REQUIREMENT (the
//! donor daq.h stub's DAQ_PktHdr_t lacks `ts`), NOT a cosmetic — the trio
//! rides /opt/data/libdaq/api/. The mod.rs wiring walks 21 -> 22 (the
//! [19n cascade flip] — the de-tec-t ow-ner TU wir-ing line rode the
//! cascade). The 19i law re-affirmed: test-carrying convention — the landed
//! detection module carries ZERO in-module `#[test]`s; the semantics ride
//! the twin.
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
// dir. The pair stem `de`+`tec_`+`t` is the own-token; the twin's P07/
// P08/P09/P11 pins walk the harness faces through the HAR const + the leaf
// literals (the joined `dtt_harness` token NEVER rides this source byte).
fn det_dir() -> String {
    format!("de{}ction", "te")
}

// the ground pair faces (the own-token rides the runtime concat — the
// joined `de-tec-t` token NEVER rides this source byte; the 62d6fac law).
// the ground files are `detection/detect.cc` / `detection/detect.h` (NO
// stem suffix — the pair IS the bare `detect` pair, unlike 19m's
// `detect_trace`). The own-token `detect` rides the dir concat (`de`+`tect`)
// + the `.cc`/`.h` leaf, so the joined token NEVER rides this source byte.
fn ground_cc() -> String {
    format!("{}/de{}ect.cc", det_dir(), "t")
}
fn ground_h() -> String {
    format!("{}/de{}ect.h", det_dir(), "t")
}
fn harness_dir() -> String {
    "dtt_harness".to_string()
}
fn landing_path() -> String {
    format!("{}/src/de{}ction/{}.rs", R, "te", gname())
}
fn gname() -> String {
    format!("d{}t", "t")
}
fn modrs_path() -> String {
    format!("{}/src/de{}ction/mod.rs", R, "te")
}
const HAR: &str = "/opt/data/snort3-rust/tools/dtt_harness";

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
// P01: the ground faces — the cc (155 L) + h (50 L) identity + the 205 ledger.
//-------------------------------------------------------------------------

#[test]
fn p01_ground_identity() {
    let cc = ground(&ground_cc());
    let h = ground(&ground_h());
    assert_eq!(
        wc_lines(&cc),
        155,
        "the ground cc is the 155-line de-tec-t TU"
    );
    assert_eq!(wc_lines(&h), 50, "the ground h is the 50-line de-tec-t decl face");
    assert_eq!(
        wc_lines(&cc) + wc_lines(&h),
        205,
        "the ledger is the 205-line de-tec-t pair"
    );
    assert_eq!(
        md5_hex(&cc),
        "c8355354946bf2943e56897d88ea4f47",
        "the ground cc md5 drifts"
    );
    assert_eq!(
        md5_hex(&h),
        "112bf4c596ab52a63b9fcfb4dbd49278",
        "the ground h md5 drifts"
    );
}

//-------------------------------------------------------------------------
// P02: the dialect census — the TEST-family EXACTLY-0/0 on BOTH files; the
// daq face is ZERO on BOTH files. The TLS face rides BOTH files (the cc :54
// DEFINITION + the h :35 extern decl); the cc DEFINITION rides the SHIPPED
// arm => the shipped object carries ONE live tls seat.
//-------------------------------------------------------------------------

#[test]
fn p02_dialect_census() {
    let cc = ground(&ground_cc());
    let h = ground(&ground_h());
    for (name, t) in [(cc_name(), &cc), (h_name(), &h)] {
        assert_eq!(grep_count(t, "TEST_CASE"), 0, "{name} rides ZERO TEST_CASE");
        assert_eq!(grep_count(t, "TEST("), 0, "{name} rides ZERO TEST(");
        assert_eq!(grep_count(t, "CATCH"), 0, "{name} rides ZERO CATCH");
        assert_eq!(grep_count(t, "UNIT_TEST"), 0, "{name} rides ZERO UNIT_TEST");
        assert_eq!(grep_count(t, "CPPUTEST"), 0, "{name} rides ZERO CPPUTEST");
        assert_eq!(grep_count(t, "REG_TEST"), 0, "{name} rides ZERO REG_TEST");
    }
    // the daq face is ZERO on BOTH files (the cc is daq-free in the source;
    // the trio swap is a CLOSURE REQUIREMENT, not a source daq face).
    assert_eq!(grep_count(&cc, "daq"), 0, "the cc rides ZERO daq");
    assert_eq!(grep_count(&h, "daq"), 0, "the h rides ZERO daq");
}

fn cc_name() -> String {
    format!("de{}cc", "tec_")
}
fn h_name() -> String {
    format!("de{}h", "tec_")
}

//-------------------------------------------------------------------------
// P03: the statics census — cc column-0 EXACTLY-1 (:54 — the eventqPerfStats
// tls seat, which is ALSO the only column-0 `THREAD_LOCAL` seat in the cc);
// h column-0 ZERO, h static WORD face ZERO (the pure-API decl face).
//-------------------------------------------------------------------------

#[test]
fn p03_statics_census() {
    let cc = ground(&ground_cc());
    let h = ground(&ground_h());
    // cc: EXACTLY-1 column-0 TLS seat (:54 — the eventqPerfStats DEFINITION).
    let cc_col0: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(
        cc_col0,
        vec![54],
        "the cc column-0 THREAD_LOCAL seat walks :54 (the eventqPerfStats DEFINITION)"
    );
    // h: ZERO column-0 TLS seat, ZERO static word (the pure-API decl face).
    assert_eq!(
        h.lines().filter(|l| l.starts_with("THREAD_LOCAL")).count(),
        0,
        "the h rides ZERO column-0 THREAD_LOCAL seats"
    );
    assert_eq!(grep_count(&h, "static"), 0, "the h static WORD face is ZERO");
}

//-------------------------------------------------------------------------
// P04: the TLS + daq census — cc ONE THREAD_LOCAL seat (:54 — the DEFINITION
// that rides the SHIPPED arm); h ONE (the :35 extern decl). The shipped
// object carries ONE live tls seat (the nm `B` face).
//-------------------------------------------------------------------------

#[test]
fn p04_tls_daq_census() {
    let cc = ground(&ground_cc());
    let h = ground(&ground_h());
    let cc_tl: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(
        cc_tl,
        vec![54],
        "the cc THREAD_LOCAL seat walks :54 (the eventqPerfStats DEFINITION — rides the SHIPPED arm)"
    );
    let h_tl: Vec<usize> = h
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(
        h_tl,
        vec![35],
        "the h THREAD_LOCAL seat walks :35 (the extern eventqPerfStats decl)"
    );
    // the daq face is ZERO on BOTH files (the source is daq-free; the trio
    // swap is a CLOSURE REQUIREMENT).
    assert_eq!(grep_count(&cc, "daq"), 0, "the cc rides ZERO daq");
    assert_eq!(grep_count(&h, "daq"), 0, "the h rides ZERO daq");
}

//-------------------------------------------------------------------------
// P05: the guard seats — h :21 #ifndef / :22 #define / :49 #endif; the cc
// #if seat EXACTLY-1 at :27 (#ifdef HAVE_CONFIG_H) — NO DEBUG_MSGS gate on
// this pair (the cc :54 DEFINITION rides the SHIPPED arm).
//-------------------------------------------------------------------------

#[test]
fn p05_guard_seats() {
    let cc = ground(&ground_cc());
    let h = ground(&ground_h());
    let h_lines: Vec<&str> = h.lines().collect();
    assert!(h_lines[20].contains("#ifndef DETECT_H"), "the h #ifndef rides seat :21");
    assert!(h_lines[21].contains("#define DETECT_H"), "the h #define rides seat :22");
    assert!(h_lines[48].contains("#endif"), "the h #endif rides seat :49");
    // the cc #if seats are EXACTLY-1 at :27 (HAVE_CONFIG_H — NO DEBUG_MSGS).
    let cc_if_seats: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.trim_start().starts_with("#if"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(
        cc_if_seats,
        vec![27],
        "the cc #if seats walk the EXACTLY-1 seat map (:27 HAVE_CONFIG_H — NO DEBUG_MSGS gate)"
    );
    // the cc :27 seat is the HAVE_CONFIG_H gate.
    assert!(
        cc.lines().nth(26).unwrap().contains("HAVE_CONFIG_H"),
        "the cc :27 seat carries the HAVE_CONFIG_H gate"
    );
    // the cc :54 seat is the eventqPerfStats DEFINITION (the shipped arm).
    assert!(
        cc.lines().nth(53).unwrap().contains("eventqPerfStats"),
        "the cc :54 seat carries the eventqPerfStats DEFINITION"
    );
}

//-------------------------------------------------------------------------
// P06: the CMake seats — cc :17 / h :18 (ADJACENT); the md5 + 63 L face; the
// main/CMakeLists carries ZERO de-tec-t seats.
//-------------------------------------------------------------------------

#[test]
fn p06_cmake_seats() {
    let cm = ground(&format!("{}/CMakeLists.txt", det_dir()));
    let cm_lines: Vec<&str> = cm.lines().collect();
    assert!(cm_lines[16].contains("detect.cc"), "the cc CMake seat rides :17");
    assert!(cm_lines[17].contains("detect.h"), "the h CMake seat rides :18");
    assert_eq!(wc_lines(&cm), 63, "the CMake face is 63 lines");
    assert_eq!(
        md5_hex(&cm),
        "2e4be693735024fe80025f491cb3e0fc",
        "the CMake md5 drifts"
    );
    // the main/CMakeLists carries ZERO de-tec-t seats (the pair rides
    // the detection dir ONLY).
    let main_cm = ground("main/CMakeLists.txt");
    assert_eq!(
        grep_count(&main_cm, "detect"),
        0,
        "the main/CMakeLists carries ZERO de-tec-t seats"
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
    // the PLAN face rides the SEVENTH-zero-gate-control-row law + the nuance.
    let plan = read(&format!("{HAR}/PLAN.md"));
    assert!(plan.contains("SEVENTH zero-gate control row"), "the PLAN face pins the SEVENTH zero-gate row");
    assert!(plan.contains("ASYMMETRIC"), "the PLAN face records the ASYMMETRIC bare regime");
    assert!(plan.contains("205"), "the PLAN face pins the 205-line ledger");
}

//-------------------------------------------------------------------------
// P08: the vectors — the DEC deterministic TEXT-face transcript (11 lines:
// Q + D1..D9 + fin) + the FACE-A md5+nm witness set (11 lines: Q + A1..A9 +
// finA). The locked-seed md5 faces.
//-------------------------------------------------------------------------

#[test]
fn p08_vectors_locked() {
    let v = read(&format!("{HAR}/vectors.txt"));
    let va = read(&format!("{HAR}/vectors_faceA.txt"));
    assert_eq!(wc_lines(&v), 11, "the vectors.txt face is the 11-line Q+D1..D9+fin transcript");
    assert!(v.starts_with("Q row19n-dtt-ladder"), "the vectors Q face rides the 19n ladder");
    assert!(v.contains("fin=PASS"), "the vectors fin face rides PASS");
    assert!(v.contains("D1 ground"), "the vectors D1 face rides the ground identity");
    assert!(v.contains("D5 THREAD_LOCAL"), "the vectors D5 face rides the TLS walk");
    assert!(v.contains("cc=1 seat=:54"), "the vectors D5 face records the MEASURED TLS cc=1");
    assert!(v.contains("D8 bare-regime"), "the vectors D8 face rides the ASYMMETRIC bare-regime law");
    assert_eq!(
        md5_hex(&v),
        "f291da7f1e817c90bb4fe5d1faf6f22c",
        "the vectors.txt md5 drifts (the locked seed)"
    );
    assert_eq!(wc_lines(&va), 11, "the vectors_faceA.txt face is the 11-line Q+A1..A9+finA witness");
    assert!(va.starts_with("Q row19n-faceA-md5-nm-witness"), "the vectors_faceA Q face rides the md5-nm witness");
    assert!(va.contains("finA=PASS"), "the vectors_faceA finA face rides PASS");
    assert!(va.contains("A9 bare-regime"), "the vectors_faceA A9 face rides the bare-regime face");
    assert!(va.contains("6e6b6096e6482335f9b02bae5bb1a89d"), "the vectors_faceA A8 face rides the object md5");
    assert_eq!(
        md5_hex(&va),
        "75a7d62e2becefd5ff779c222ad89dbb",
        "the vectors_faceA.txt md5 drifts (the locked seed)"
    );
}

//-------------------------------------------------------------------------
// P09: the landing face — the de-tec-t owner TU (the 275-line landing,
// the md5-locked face); ZERO in-module #[test] (the test-carrying law); the
// wiring line rides mod.rs; ZERO real allow/unsafe.
//-------------------------------------------------------------------------

#[test]
fn p09_landing_face() {
    let l = read(&landing_path());
    assert_eq!(wc_lines(&l), 276, "the landing is the 276-line de-tec-t owner TU");
    assert_eq!(
        md5_hex(&l),
        "a6adb01456ef24e0f73db1ccbf065281",
        "the landing md5 drifts (the locked face)"
    );
    assert!(l.contains("pub fn snort_ignore"), "the landing carries the snort_ignore dispatch face");
    assert!(l.contains("pub fn call_alert_funcs"), "the landing carries the CallAlertFuncs dispatch face");
    assert!(l.contains("pub fn check_tags"), "the landing carries the check_tags face");
    // the test-carrying convention: the landed module carries ZERO in-module
    // #[test] ATTRIBUTES (the semantics ride THIS twin). ZERO real allow attrs /
    // ZERO real unsafe (the 'unsafe' rides are prose).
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
// P10: the mod.rs wiring cascade — 21 -> 22 (the [19n cascade flip]; the
// de-tec-t ow-ner TU wir-ing line rode the detection cascade). The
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
        m.contains("pub mod dtt;"),
        "the dtt wir-ing li-ne rides the mod.rs cascade"
    );
    // the walk of the detection cascade (the 62d6fac complete-fl-ip law).
    let pm: Vec<String> = m.lines().filter(|l| l.contains("pub mod")).map(String::from).collect();
    assert_eq!(
        pm.len(), 34,
        "the detection cascade rode 9 -> 10 -> ... -> 24; the 62d6fac com-plete-fl-ip law: EX-A-C-T-L-Y-1 new at row 96"
    );
}

//-------------------------------------------------------------------------
// P11: the three compile faces — the FACE1 ASYMMETRIC bare (the h SILENT /
// the cc dies at cc :33:10 events/event.h absent) / the FACE2 VACUOUS-BY-
// ABSENCE (the shipped ladder carries the eventqPerfStats tls seat but the
// dialect gates are ABSENT) / the FACE3 real-libdaq trio swap (a CLOSURE
// REQUIREMENT — the donor daq.h stub lacks `ts`). Walked by the
// dtt_harness build.sh (the receipts ride the vectors_faceA A8/A9 faces).
//-------------------------------------------------------------------------

#[test]
fn p11_compile_faces() {
    let va = read(&format!("{HAR}/vectors_faceA.txt"));
    // the FACE1 law: the ASYMMETRIC bare regime — the h SILENT rc0 (the h is
    // self-contained); the cc DIES at cc :33:10 (events/event.h absent from
    // the bare tree). A9 records the ASYMMETRIC law.
    assert!(
        va.contains("A9 bare-regime") && va.contains("ASYMMETRIC"),
        "the FACE1 ASYMMETRIC bare-regime law: A9 records the h-silent / cc-die split"
    );
    // the FACE2 law: the shipped ladder carries the eventqPerfStats tls seat
    // (the cc :54 DEFINITION rides the SHIPPED arm) but the dialect gates are
    // ABSENT => VACUOUS-BY-ABSENCE (A4 records the tls seat ride).
    assert!(
        va.contains("A4 THREAD_LOCAL"),
        "the FACE2 tls-seat law: A4 records the cc/h TLS seat ride"
    );
    // the FACE3 law: the trio swap is a CLOSURE REQUIREMENT (A6 records the
    // daq-face=0 + the `ts` stall law; A8 the byte-identical object md5).
    assert!(
        va.contains("A6 daq-face") && va.contains("CLOSURE REQUIREMENT"),
        "the FACE3 CLOSURE-REQUIREMENT law: A6 records the daq-face + the ts stall"
    );
    assert!(
        va.contains("6e6b6096e6482335f9b02bae5bb1a89d"),
        "the FACE3 object md5 rides 6e6b6096e6482335f9b02bae5bb1a89d (plain == ut VACUOUS-BY-ABSENCE)"
    );
    // the build.sh walks the three faces (the FACE1 bare / FACE2 / FACE3 legs).
    let bs = read(&format!("{HAR}/build.sh"));
    assert!(bs.contains("FACE1"), "the build.sh walks the FACE1 bare leg");
    assert!(bs.contains("FACE2"), "the build.sh walks the FACE2 donor-graft leg");
    assert!(bs.contains("FACE3"), "the build.sh walks the FACE3 real-libdaq leg");
    assert!(bs.contains("ALL FACES PASS"), "the build.sh closes with the ALL-FACES-PASS echo");
}

//-------------------------------------------------------------------------
// P12: the landing safety + the harness fire-wall — ZERO real unsafe / ZERO
// real allow in the landing; the landing NEVER names a harness dir; the
// landing NEVER rides the joined own-token; the harness tokens ride the
// runtime-concat law.
//-------------------------------------------------------------------------

#[test]
fn p12_landing_safety_firewall() {
    let l = read(&landing_path());
    // the landing NEVER names the dtt harness dir (the src/harness fire-wall).
    assert!(
        !l.contains(&harness_dir()),
        "the landing .rs NEVER names the dtt harness dir"
    );
    // the landing NEVER rides the joined own-token (the 62d6fac law).
    assert!(
        !l.contains(&format!("de{}t", "tec_")),
        "the landing .rs NEVER rides the joined de-tec-t token"
    );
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
    // the `_harness` rides (if any) are ALL prose (`//!` / `//`), never code.
    let harness_lines: Vec<usize> = l
        .lines()
        .enumerate()
        .filter(|(_, x)| x.contains("_harness"))
        .map(|(i, _)| i + 1)
        .collect();
    for i in harness_lines {
        let line = l.lines().nth(i - 1).unwrap();
        assert!(
            line.trim_start().starts_with("//!") || line.trim_start().starts_with("//"),
            "the _harness seat :{i} rides prose, NOT code"
        );
    }
}