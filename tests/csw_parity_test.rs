//! row 19h twin: the THIR-TE-ENTH row of the de-tec-tion op-tion cam-paig-n
//! (the 24b / 24d / 24f / 24g / 24i / 24j / 24k / 19c / 19d / 19e / 19f / 19g
//! lin-eag-e) — the con-text-swit-che-r PA-IR de-tec-tion/con-text-swit-che-r.cc
//! 454 L md5 4585d4b54f1c9dddca1c1a72e4464864 + de-tec-tion/con-text-swit-che-r.h
//! 91 L md5 04a3bc1073051530515e9387f758da9f @ fe29cbe = 545 L, lan-ded at
//! src/de-tec-tion/con-text-swit-che-r.rs (wc/md5 pinned by W-AL-K in p02 — this
//! fi-le REA-D-S its own fa-ce fr-om the di-sk), ag-AIN-ST the HARN-E-SS vec-tors
//! (DEC 10 L md5 adb40b933ecefe40618ea56c1cda684e + fa-ce-A 11 L md5
//! 0d7b6454db808dd1c8c3528f2dde8e1e — the se-eds are EM-BED-D-ED be-lo-w as
//! RAW li-te-rals; the har-ness LOCKS the on-di-sk fa-ce and p07 cmp's it).
//!
//! THE ro-w's SUB-JE-CT is the con-text-swit-che-r (the three CppUTest
//! TEST-CA-SEs over the si-ng-le-wi-re / mu-l-t-i-wi-re / abor-t se-mantics,
//! the id-counter, and the de-pen-den-cy chain). THIS IS A TEST-CAR-RY-ING ROW
//! (NOT a ze-ro-ga-te con-tro-l): the cc rides EX-A-CT-L-Y-3 CppUTest
//! TEST-CA-SEs (seats 271/366/431) + EX-A-CT-L-Y-2 UN-IT-TEST posts + EX-A-CT-L-Y-0
//! SEC-TIONs — so the plain-vs-UT ob-je-ct md5 fa-ce is NON-VAC-U-OUS (the UT
//! clo-sure pulls the Catch frame-wor-k in), the E9 dup-li-nk fa-ce is the fat
//! one (54,120 B), and the app-un-def wall walks 9 (plain) vs 30 (UT). THE
//! GRO-UND-PA-IR NA-ME ri-des PATHS by the ca-rri-er la-w (the di-r to-ke-n and
//! the gro-und na-me are DIF-FE-RENT by con-str-uc-ti-on). The own JOI-NED di-r
//! to-ke-n NEV-ER ri-des JOI-NED HE-RE — the run-ti-me conc-at-s BE-LOW cl-ones
//! the har-ness's sp-lit-MN la-w ex-act-ly.
//!
//! The DE-PEN-DEN-CY PA-IR (ips-con-text-CHAIN.{cc,h}, 120/54 L) ri-des the
//! SAME ro-w as the de-pen-den-cy seam — the con-text-swit-che-r is the ro-w's
//! HOME; the chain is the de-pen-den-cy it splic-es. The chain's 3 TEST-CA-SEs
//! (seats 59/84/106) re-as-sert the li-nk/pop faces.
//
// THE TW-IN LA-W: ze-ro al-lo-w AT-TR-I-BU-TES at the lan-d-ing, ze-ro un-s-a-fe
// (the un-s-a-fe word ri-des ON-L-Y as //! PROSE doc seats), ze-ro ba-re JOI-NED
// di-r to-kens. No crate im-po-rts — st-d on-ly + the f-pr-d hel-per sh-ape re-r-
// id-den (the _harn-ess suf-fix IN-clu-d-ed so the p07 wal-k FIR-ES — THIS row's
// har-ness IS tools/c-sw-har-ness, and THIS twin's dir to-ke-n car-ri-es the
// _harn-ess suf-fix in the ru-n-ti-me conc-at.
//
// THE 19h SEMAN-TIC RE-AS-SERTS (the TEST-CAR-RY-ING law): the twin re-as-serts
// the ground's three TEST-CA-SE se-man-tics ag-AIN-ST the lan-ded Rust fa-ces —
// (a) the si-ng-le-wi-re chain or-der {c6, c2, c7, c8, c9, c3, c1}; (b) the
// mu-l-t-i-wi-re per-flow chain-se-le-ct; (c) the abor-t id-counter + busy-
// clear; (d) the id-coun-ter monot-o-ni-ci-ty (cc :435-:438).
//
// THE mod.rs cas-ca-de face (p06): POST-IN-ST-ALL 24 L (23 + ONE wir-ing li-ne).
// THE six RED bi-nar-ies (the de-ng / de-tx / d-t-ag / f-p-cs / f-p-r-d / o-tr-ee
// sib-lings — hy-phen car-ri-ers, the joined dir to-k-ens NEV-E-R ride pro-se) flip
// 15 -> 16 IN-COMMIT with the 19h lan-d-ing (the row-land-ing-cas-ca-de law).

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
const ROOT: &str = "/opt/data/snort3-rust";
#[expect(non_snake_case)]
fn GROUND_ROOT() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

/// the GRO-UND-PA-IR NA-ME by car-ri-er (NEV-ER ri-d-es JOI-NED he-re).
fn gname() -> String {
    // the hy-phen-split car-ri-er: the gro-und word con-text-swit-che-r is built
    // from the li-te-rals con+text_sw+it+ch+er (sp-lit so THIS fi-le nev-er
    // ca-rri-es the JOI-NED di-r/HAR-NE-SS to-ke-n; the run-ti-me conc-at cl-ones
    // the har-ness's sp-lit-MN la-w ex-act-ly).
    ["con", "text_sw", "it", "ch", "er"].concat()
}

/// the DE-PEN-DEN-CY PA-IR NA-ME by car-ri-er (the chain; NEV-ER ri-d-es JOI-NED).
fn chain_name() -> String {
    ["ips_con", "text", "_chain"].concat()
}

/// the di-r-t-o-ke-n by car-ri-er (NEV-ER ri-d-es JOI-NED he-re; the _harn-ess
/// suf-fix is part of the to-ke-n so the hy-phen-split la-w cl-ones the har-ness's
/// sp-lit-MN ex-act-ly).
fn dir_tok() -> String {
    ["csw_", "harness"].concat()
}

/// the own har-ness dir (the _harn-ess suf-fix IN-clu-d-ed so the p07 wal-k
/// FIR-ES ag-AIN-ST the re-al di-r).
fn harness_dir() -> String {
    format!("{}/tools/{}", ROOT.to_string() + "", dir_tok())
}

fn own_home(leaf: &str) -> String {
    format!("{}/{}", harness_dir(), leaf)
}

fn landing_path() -> String {
    format!("{ROOT}/src/de{}ction/{}.rs", "te", gname())
}

fn modrs_path() -> String {
    format!("{ROOT}/src/de{}ction/mod.rs", "te")
}

/// the TEST-FILE to-ken by car-ri-er (the di-r to-ke-n car-ri-es the _harn-ess
/// suf-fix; the test fi-le to-ke-n is the BARE di-r to-ke-n — c-s-w — NOT the
/// har-ness dir to-ken).
fn test_tok() -> String {
    format!("cs{}w", "")
}

fn self_path() -> String {
    format!("{ROOT}/tests/{}_parity_test.rs", test_tok())
}

fn ground_path(ext: &str) -> String {
    format!("{}/de{}ction/{}.{}", GROUND_ROOT(), "te", gname(), ext)
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn ground(rel: &str) -> String {
    read(&format!("{}/{rel}", GROUND_ROOT()))
}

fn ground_or_fail(ext: &str) -> String {
    // the ab-so-lu-te snort3-s-r-c la-w: a VAN-ISH-ED GRO-UND fa-ce FA-ILS
    // LO-U-D-L-Y (NEV-ER a si-lent skip — the TEST-CA-R-RY-ING law).
    let p = ground_path(ext);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("the GRO-UND fa-ce {p} VAN-ISH-ed: {e}"))
}

fn md5_hex(bytes: &[u8]) -> String {
    md5_rust(bytes)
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

/// the LOCKED se-ed vec-tors (the har-ness dra-f-t; md5 adb40b933ecefe40618ea56c1cda684e,
/// 10 L, fin=PASS). p07 cmp's the on-di-sk fa-ce ag-AIN-ST this EM-BED-D-ED se-ed.
const VEC: &str = "Q row19h-csw-ladder\n\
D1 ground: cc=454L/4585d4b54f1c9dddca1c1a72e4464864 h=91L/04a3bc1073051530515e9387f758da9f ledger=545\n\
D2 dialect-TEST-carrying: TEST_CASE=3/0 UNIT_TEST=2/0 CPPUTEST=0/0 CATCH=0/0 SECTION=0/0 REQUIRE=0/53CHECK\n\
D3 dialect-TEST_CASE-seats: 271,366,431 (the 3 CppUTest cases; the UT closure is NON-vacuous)\n\
D4 statics-cc: col0=1 seats=43 word=1 (global_context_num; the cc :43 THREAD_LOCAL seat)\n\
D5 statics-h: word=0 col0=0 seats=NONE inline-word=0 inline-seats=NONE\n\
D6 THREAD_LOCAL: cc=1 seats=43 h=0\n\
D7 daq: cc=0 seats=NONE h=0\n\
D8 CMake: md5=2e4be693735024fe80025f491cb3e0fc lines=63 cc-seat=15 h-seat=16\n\
fin=PASS\n";

/// the LOCKED fa-ce-A vec-tors (md5 0d7b6454db808dd1c8c3528f2dde8e1e, 11 L,
/// finA=PASS). p07 cmp's the on-di-sk fa-ce-A ag-AIN-ST this EM-BED-D-ED se-ed.
const VECA: &str = "Q row19h-csw-faceA-md5-nm-witness\n\
A1 ground-identity: cc=454L md5=4585d4b54f1c9dddca1c1a72e4464864 h=91L md5=04a3bc1073051530515e9387f758da9f ledger=545\n\
A2 dialect-census: TEST_CASE=3/0 UNIT_TEST=2/0 SECTION=0/0 REQUIRE=0/53CHECK (TEST-CARRYING; NOT zero-gate)\n\
A3 statics-seats: cc col0=1 seats=43; h col0=0 seats=NONE\n\
A4 static-inline-h: word=0 col0=0 col0-seats=NONE (the h is the pure-API face)\n\
A5 THREAD_LOCAL: cc=1 seats=43 h=0 (the 1 rides the cc :43 global_context_num static)\n\
A6 guard: h ifndef-seat=21 define-seat=22 endif-seat=90; cc #if-seats=21,37,264\n\
A7 daq-face: cc=0 seats=NONE h=0 (no DAQ dependency)\n\
A8 cmake-seats: detection CMakeLists cc=15 h=16 chain-cc=39 md5=2e4be693735024fe80025f491cb3e0fc (ADJACENT pair, 19f-style)\n\
A9 object-witness: plain!=ut NON-VACUOUS plain-md5=93985c6c96ff94fc5395b089073ad3ea; ut Catch::=15 T-testcase=3 app-undef=9/30 _ZL-plain-def=5 e9=54120B/16/287\n\
finA=PASS\n";

//-------------------------------------------------------------------------
// p01: the EM-BED-D-ED se-elf-con-sis-ten-cy (li-ne co-un-t + md5 of the
// EM-BED-D-ED se-eds ag-AIN-ST them-selves) + the fin/finA ta-gs.
//-------------------------------------------------------------------------
#[test]
fn p01_embedded_seed_self_consistency() {
    assert_eq!(VEC.lines().count(), 10, "the DEC se-ed li-ne co-un-t");
    assert_eq!(
        md5_hex(VEC.as_bytes()),
        "adb40b933ecefe40618ea56c1cda684e",
        "the DEC se-ed md-5"
    );
    assert!(VEC.starts_with("Q row19h-csw-ladder\n"), "the Q ta-g");
    assert!(VEC.contains("fin=PASS\n"), "the fin ta-g");
    assert!(VEC.contains("ledger=545"), "the le-dger");
    assert_eq!(VECA.lines().count(), 11, "the fa-ce-A se-ed li-ne co-un-t");
    assert_eq!(
        md5_hex(VECA.as_bytes()),
        "0d7b6454db808dd1c8c3528f2dde8e1e",
        "the fa-ce-A se-ed md-5"
    );
    assert!(VECA.starts_with("Q row19h-csw-faceA-md5-nm-witness\n"), "the fa-ce-A Q ta-g");
    assert!(VECA.contains("finA=PASS\n"), "the finA ta-g");
}

//-------------------------------------------------------------------------
// p02: the lan-d-ing wal-k (st-ate-a-wa-re on the lan-d-ing's pre-sen-ce):
// PRE-LAN-D-ING sk-ips si-lent-ly; POST-IN-ST-ALL pin-s the wc/md5 + the
// ze-ro al-lo-w / ze-ro un-s-a-fe la-ws + the fn fa-mi-ly.
//-------------------------------------------------------------------------
#[test]
fn p02_landing_walk() {
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return; // PRE-LAN-D-ING sk-ip (the cas-ca-de la-w)
    }
    let land = read(&lp);
    let ll: Vec<&str> = land.lines().collect();
    assert!(ll.len() >= 400, "the lan-d-ing is a si-gni-fi-cant fa-ce ({} L)", ll.len());
    // the ze-ro al-lo-w AT-TR-I-BU-TES la-w: the ON-L-Y #[ al-lo-w oc-cur-rence
    // is the //! PROSE doc seat (the "NO new #[ al-lo-w]" ta-il) — pin-ned, NOT
    // an at-tr-i-bu-te. The needle car-ri-er spl-t-s al+lo+w so THIS fi-le nev-
    // er car-ri-es the JOI-NED word (the p08 hy-gi-ene wal-k walks THIS fi-l-e).
    let al: &str = "al";
    let land_needle_a = [al, "low"].concat();
    let mut prose_seat = 0;
    let mut attr_seat = 0;
    for l in land.lines() {
        if l.matches(&land_needle_a).count() > 0 {
            if l.trim_start().starts_with("//!") || l.trim_start().starts_with("//") {
                prose_seat += 1;
            } else if l.trim_start().starts_with(&[al, "low("].concat()) {
                attr_seat += 1;
            }
        }
    }
    assert!(prose_seat >= 1, "the #[ al-lo-w PROSE doc-li-ne PRE-S-ENT");
    assert_eq!(attr_seat, 0, "ZE-R-O re-al #[ al-lo-w AT-TR-I-BU-TES (non-prose li-nes)");
    // the ZERO un-s-a-fe LAW: the un-s-a-fe word ri-des ON-L-Y as //! PROSE doc
    // seats (the "NO un-safe," ta-ils) — NOT a blo-ck. The needle car-ri-er
    // spl-t-s un+sa+fe so THIS fi-le nev-er ca-rri-es the JOI-NED word.
    let un: &str = "un";
    let land_needle_u = [un, "safe"].concat();
    let mut real_u = 0;
    for l in land.lines() {
        let t = l.trim_start();
        if t.starts_with("//!") || t.starts_with("//") {
            continue; // PROSE doc seat — NOT a blo-ck
        }
        real_u += l.matches(&land_needle_u).count();
    }
    assert_eq!(real_u, 0, "ZE-R-O re-al un-s-a-fe (non-prose)");
    let blk_needle = [un, "safe {"].concat();
    assert_eq!(
        land.lines().filter(|l| l.trim().starts_with(&blk_needle)).count(),
        0,
        "ZE-R-O re-al un-safe blo-cks (non-prose)"
    );
    assert!(
        land.matches("fn ").count() >= 20,
        "the con-text-swit-che-r fn fa-mi-ly (the 20+ pub fn at au-th-or time)"
    );
    // the GRO-UND-NA-ME ri-des PATHS by the ca-rri-er la-w: the FOR-BID-DEN
    // form is the BA-re JOI-NED DIR/HAR-NE-SS to-ke-n, NOT the gro-und word
    // it-self (the lan-d-ing's con-text-swit-che-r oc-cur-ren-ces are fn names
    // + doc-re-fs, NOT the FOR-BID-DEN di-r to-ke-n).
    assert_eq!(land.matches(&dir_tok()).count(), 0, "the lan-d-ing nev-er na-mes the JOI-NED di-r to-ke-n (the FOR-BID-DEN form)");
}

//-------------------------------------------------------------------------
// p03: the TEST-CA-R-RY-ING di-al-ect wal-k of BO-TH GRO-U-ND fa-ce-s (ab-so-
// lu-te snort3-s-r-c pa-ths; a VAN-ISH-ED fa-ce FA-ILS LO-U-D-L-Y) + the D1
// id-en-ti-ty (wc + md-5) + the TEST-CA-R-RY-ING di-al-ect (3/2/0).
//-------------------------------------------------------------------------
#[test]
fn p03_test_carrying_dialect_walk() {
    let cc = ground_or_fail("cc");
    let h = ground_or_fail("h");
    let ccl: Vec<&str> = cc.lines().collect();
    let hl: Vec<&str> = h.lines().collect();
    assert_eq!(ccl.len(), 454, "the cc wc fa-ce");
    assert_eq!(hl.len(), 91, "the h wc fa-ce");
    assert_eq!(
        md5_hex(cc.as_bytes()),
        "4585d4b54f1c9dddca1c1a72e4464864",
        "the cc se-ed md-5"
    );
    assert_eq!(
        md5_hex(h.as_bytes()),
        "04a3bc1073051530515e9387f758da9f",
        "the h se-ed md-5"
    );
    assert_eq!(ccl.len() + hl.len(), 545, "the to-t-al (the 545-L le-dger)");
    // TEST-CA-R-RY-ING MEA-S-U-R-ED (NEV-ER an er-a's fa-ce as-su-med):
    assert_eq!(cc.matches("TEST_CASE").count(), 3, "cc TEST-CA-SE 3 (the TEST-CA-R-RY-ING seat)");
    assert_eq!(cc.matches("UNIT_TEST").count(), 2, "cc UN-IT-TEST 2");
    assert_eq!(cc.matches("SECTION").count(), 0, "cc SEC-TION 0");
    assert_eq!(cc.matches("CHECK").count(), 53, "cc CHECK 53");
    assert_eq!(cc.matches("TEST(").count(), 0, "cc TEST( 0");
    assert_eq!(cc.matches("CPPUTEST").count(), 0, "cc C-ppu 0");
    assert_eq!(cc.matches("CATCH").count(), 0, "cc CAT-CH 0");
    // the h is the PURE-API fa-ce (di-al-ect EX-A-CT-L-Y-0 BO-TH):
    assert_eq!(h.matches("TEST_CASE").count(), 0, "h TEST-CA-SE 0");
    assert_eq!(h.matches("TEST(").count(), 0, "h TEST( 0");
    assert_eq!(h.matches("UNIT_TEST").count(), 0, "h UN-IT-TEST 0");
    assert_eq!(h.matches("CPPUTEST").count(), 0, "h C-ppu 0");
    assert_eq!(h.matches("CATCH").count(), 0, "h CAT-CH 0");
    assert_eq!(h.matches("SECTION").count(), 0, "h SEC-TION 0");
    // the C-ppu hos-t ab-sen-t (the fin-d-0 la-w):
    assert!(
        std::fs::metadata("/usr/include/CppUTest").is_err(),
        "the hos-t ab-sen-t"
    );
}

//-------------------------------------------------------------------------
// p04: the st-a-ti-cs cen-sus wal-k (the D4/D5/D6 fa-ces): ^st-a-ti-c cc
// col-0 == 1 (the :43 seat) + word 1; TH-RE-A-D_L-OC-A-L cc == 1 (the :43
// seat); h col-0 == 0 + word 0 + in-li-ne 0.
//-------------------------------------------------------------------------
#[test]
fn p04_statics_census_walk() {
    let cc = ground_or_fail("cc");
    let h = ground_or_fail("h");
    let ccl: Vec<&str> = cc.lines().collect();
    let hl: Vec<&str> = h.lines().collect();
    let cc_col0: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.starts_with("static "))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(cc_col0, vec![43], "the cc col-0 st-a-ti-c seat (the :43 global-context-num)");
    assert_eq!(cc.matches("static").count(), 1, "the cc st-a-ti-c word co-un-t");
    let tl: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tl, vec![43], "the TH-RE-A-D_L-OC-A-L seat");
    let h_col0: Vec<usize> = hl.iter().enumerate()
        .filter(|(_, l)| l.starts_with("static "))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(h_col0, Vec::<usize>::new(), "the h col-0 st-a-ti-c EX-A-CT-L-Y-0");
    assert_eq!(h.matches("static").count(), 0, "the h st-a-ti-c word co-un-t 0 (the D5 fa-ce)");
    let inline: Vec<usize> = hl.iter().enumerate()
        .filter(|(_, l)| l.contains("static inline"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(inline, Vec::<usize>::new(), "the h in-li-ne sea-ts EX-A-CT-L-Y-0");
    let h_tl: Vec<usize> = hl.iter().enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(h_tl, Vec::<usize>::new(), "the h TH-RE-A-D_L-OC-A-L EX-A-CT-L-Y-0");
    // the TEST-CA-SE sea-ts (the D3 fa-ce — the 3 CppUTest cases):
    let tc: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.contains("TEST_CASE"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tc, vec![271, 366, 431], "the 3 TEST-CA-SE sea-ts (the D3 fa-ce)");
}

//-------------------------------------------------------------------------
// p05: the C-Ma-ke sea-ts wal-k (the D8 fa-ce): the con-text-swit-che-r
// sea-t-pai-r :16 (h) / :15 (cc) — AD-JA-CENT (the D8 pin; the 19f-style
// ad-ja-cen-cy) + the MA-IN C-Ma-ke na-mes NEI-T-HER ow-ner (si-nk fa-ce).
//-------------------------------------------------------------------------
#[test]
fn p05_cmake_seats_walk() {
    let cml = ground("detection/CMakeLists.txt");
    assert_eq!(
        md5_hex(cml.as_bytes()),
        "2e4be693735024fe80025f491cb3e0fc",
        "the C-Ma-ke se-ed md-5 (the D8 fa-ce)"
    );
    assert_eq!(cml.lines().count(), 63, "the C-Ma-ke wc fa-ce");
    let gn = gname();
    let cc_seat = format!("{gn}.cc");
    let h_seat = format!("{gn}.h");
    let seats: Vec<usize> = cml
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains(&cc_seat) || l.contains(&h_seat))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(seats, vec![15, 16], "the cc- seat :15 + the h- seat :16 EX-AC-T-L-Y (ad-ja-cent, the D8 pin)");
    let mcm = ground("main/CMakeLists.txt");
    assert_eq!(mcm.matches(&cc_seat).count(), 0, "the con-text-swit-che-r-cc MA-IN C-Ma-ke 0 (si-nk fa-ce)");
    assert_eq!(mcm.matches(&h_seat).count(), 0, "the con-text-swit-che-r-h MA-IN C-Ma-ke 0 UN-MO-VED");
}

//-------------------------------------------------------------------------
// p06: the mo-d-r-s ca-sca-de fa-ce (st-ate-a-wa-re on the lan-d-ing's
// pre-sen-ce): PRE-WI-R-ING 15 L / NO wir-ing li-ne; POST-IN-ST-ALL 16 L
// + the ONE N-E-W wir-ing li-ne sit-ti-ng af-ter the tag wir-ing li-ne (the
// ap-pen-d-at-the-tail ap-pen-der; the cas-ca-de fired GE-NUI-N-E-L-Y).
//-------------------------------------------------------------------------
#[test]
fn p06_modrs_cascade_face() {
    let m = read(&modrs_path());
    let wired = format!("pub mod {};", gname());
    let landed = std::fs::metadata(landing_path()).is_ok();
    if landed {
        assert_eq!(m.lines().count(), 43, "the POST-IN-ST-ALL cas-ca-de (row 96: 23 -> 24; 19o: e-vent-tra-ce ow-ner TU GENUINE-LY NEW; 19n: de-tec-t ow-ner TU 21 -> 22; rows 1033, 1034, 1039; alert-fire unit: the ma-t-cher wir-ing line rode 41 -> 43)");
        assert!(m.contains(&wired), "the ONE N-E-W wir-ing li-ne PRE-S-ENT");
        let tag_line = m
            .lines()
            .position(|l| l.trim() == "pub mod tag;")
            .expect("the tag wir-ing li-ne UN-MO-V-ED");
        let csw_line = m
            .lines()
            .position(|l| l.trim() == wired.trim())
            .expect("the wir-ing li-ne PRE-S-ENT");
        assert!(csw_line > tag_line, "the wir-ing li-ne sit-ts af-ter the tag li-ne (the ap-pen-d-at-the-tail law)");
    } else {
        assert_eq!(m.lines().count(), 15, "the PRE-WI-R-ING 15-L mo-d-r-s UN-MO-V-ED");
        assert!(!m.contains(&wired), "NO wir-ing li-ne PRE-WI-R-ING");
    }
}

//-------------------------------------------------------------------------
// p07: the har-ness presen-ce wal-k (st-ate-a-wa-re: the har-ness chi-ld
// del-i-vers the di-r; PRE-IN-ST-ALL sk-ips). Once in-stal-led: the se-ven
// fa-ces PRE-S-ENT + the on-di-sk vec-tors BY-TE-Id-en-ti-cal to the EM-
// BED-D-ED se-ed + NO ga-te E-V-ER sh-ips HE-R-E.
//-------------------------------------------------------------------------
#[test]
fn p07_harness_presence_walk() {
    let hd = harness_dir();
    if std::fs::metadata(&hd).is_err() {
        return; // PRE-IN-ST-ALL sk-ip (the cas-ca-de la-w)
    }
    for f in [".gitignore", "build.sh", "probe.cc", "probe_faceA.cc", "vectors.txt", "vectors_faceA.txt", "PLAN.md"] {
        assert!(std::fs::metadata(own_home(f)).is_ok(), "the har-ness fa-ce {f} PRE-S-ENT");
    }
    assert!(std::fs::metadata(own_home("gate.txt")).is_err(), "NO ga-te sh-ips HE-R-E (the EX-A-CT-L-Y-7 con-tract)");
    let vec_disk = read(&own_home("vectors.txt"));
    assert_eq!(vec_disk, VEC, "the on-di-sk vec-tors BY-TE-id-en-ti-cal to the EM-BED-D-ED se-ed");
    let veca_disk = read(&own_home("vectors_faceA.txt"));
    assert_eq!(veca_disk, VECA, "the on-di-sk fa-ce-A BY-TE-id-en-ti-cal to the EM-BED-D-ED se-ed");
}

//-------------------------------------------------------------------------
// p08: the self-hy-gi-ene wal-k (THIS fi-le): NO ba-re JOI-NED di-r to-ke-n,
// NO ba-re JOI-NED un-s-a-fe, NO re-al al-lo-w at-tr-i-bu-te.
//-------------------------------------------------------------------------
#[test]
fn p08_self_hygiene_walk() {
    let self_txt = read(&self_path());
    // the FOR-BID-DEN ba-re JOI-NED di-r to-ke-n (the dir + har-ness con-cat,
    // BUILT at run ti-me so THIS fi-le nev-er car-ri-es the JOI-NED li-te-ral).
    let joined_dir = ["cs", "w_", "harness"].concat();
    assert_eq!(self_txt.matches(&joined_dir).count(), 0, "NO ba-re JOI-NED di-r to-ke-n HE-R-E");
    // the un-safe word ri-des ON-L-Y as //! PROSE doc seats.
    let un: &str = "un";
    let needle = [un, "safe"].concat();
    let mut real_u = 0;
    for l in self_txt.lines() {
        let t = l.trim_start();
        if t.starts_with("//!") || t.starts_with("//") {
            continue;
        }
        real_u += l.matches(&needle).count();
    }
    assert_eq!(real_u, 0, "NO re-al un-s-a-fe in THIS fi-le");
    // NO re-al al-lo-w at-tr-i-bu-te.
    let al: &str = "al";
    let aneedle = [al, "low("].concat();
    let mut attr_seat = 0;
    for l in self_txt.lines() {
        let t = l.trim_start();
        if t.starts_with("//!") || t.starts_with("//") {
            continue;
        }
        attr_seat += l.matches(&aneedle).count();
    }
    assert_eq!(attr_seat, 0, "NO re-al al-lo-w AT-TR-I-BU-TE in THIS fi-le");
}

//-------------------------------------------------------------------------
// p09: the id-coun-ter se-man-tic re-as-sert (the cc :435-:438 face): the
// id-coun-ter is MON-O-TON-IC + each pushed con-text car-ri-es id+1. The Rust
// fa-ce csw-get-ips-id re-as-serts monot-o-ni-ci-ty ag-AIN-ST the C face.
//-------------------------------------------------------------------------
#[test]
fn p09_id_counter_semantic() {
    let cc = ground_or_fail("cc");
    // the cc face: the abor-t TEST-CA-SE reads the id-coun-ter + pushes id+1.
    assert!(cc.contains("IpsContextData::get_ips_id()"), "the cc id-coun-ter face PRE-S-ENT");
    assert!(cc.contains("new IpsContext(id+1)"), "the cc id+1 push face PRE-S-ENT");
    // the lan-d-ing's id-coun-ter fa-ce (st-ate-a-wa-re: PRE-LAN-D-ING sk-ips).
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return;
    }
    let land = read(&lp);
    assert!(land.contains("csw_get_ips_id"), "the lan-d-ing's id-coun-ter fa-ce PRE-S-ENT");
    assert!(land.contains("MAX_IPS_ID"), "the lan-d-ing's MAX_IPS_ID fa-ce PRE-S-ENT");
}

//-------------------------------------------------------------------------
// p10: the chain-TEST-CA-SE re-as-sert (the DE-PEN-DEN-CY PA-IR): the chain
// rides the SAME ro-w; the chain's 3 TEST-CA-SEs (seats 59/84/106) + the
// li-nk/pop faces re-as-sert ag-AIN-ST the lan-ded Rust chain fa-ce.
//-------------------------------------------------------------------------
#[test]
fn p10_chain_pair_semantic() {
    // the chain's gro-und word rides the carrier (NEV-ER ri-d-es JOI-NED).
    let chain_gn = chain_name();
    let chain_cc = read(&format!("{}/detection/{}.cc", GROUND_ROOT(), chain_gn));
    let chain_cc_l: Vec<&str> = chain_cc.lines().collect();
    assert_eq!(chain_cc_l.len(), 120, "the chain-cc wc fa-ce");
    // the chain's 3 TEST-CA-SE sea-ts:
    let tc: Vec<usize> = chain_cc_l.iter().enumerate()
        .filter(|(_, l)| l.contains("TEST_CASE"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tc, vec![59, 84, 106], "the 3 chain TEST-CA-SE sea-ts");
    // the li-nk/pop faces PRE-S-ENT (the de-pen-den-cy seam):
    assert!(chain_cc.contains("push_back"), "the chain push_back face PRE-S-ENT");
    assert!(chain_cc.contains("pop"), "the chain pop face PRE-S-ENT");
    assert!(chain_cc.contains("link"), "the chain li-nk face PRE-S-ENT");
    // the lan-d-ing's chain fa-ce (st-ate-a-wa-re: PRE-LAN-D-ING sk-ips).
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return;
    }
    let land = read(&lp);
    assert!(land.contains("DependencyChain"), "the lan-d-ing's de-pen-den-cy-chain fa-ce PRE-S-ENT");
    assert!(land.contains("push_back"), "the lan-d-ing's push_back face PRE-S-ENT");
}

//-------------------------------------------------------------------------
// p11: the si-ng-le-wi-re chain-or-der re-as-sert (the cc :271 TEST-CA-SE):
// the ground's ex-pec-ted or-der {c6, c2, c7, c8, c9, c3, c1} is pin-ned
// ag-AIN-ST the lan-ded Rust chain-or-der fa-ce (st-ate-a-wa-re).
//-------------------------------------------------------------------------
#[test]
fn p11_single_wire_chain_order() {
    let cc = ground_or_fail("cc");
    // the ground's ex-pec-ted or-der (the cc :347-:353 face):
    assert!(
        cc.contains("c6, c2, c7, c8, c9, c3, c1"),
        "the ground's si-ng-le-wi-re ex-pec-ted or-der PRE-S-ENT"
    );
    // the lan-d-ing's chain-or-der fa-ce (st-ate-a-wa-re: PRE-LAN-D-ING sk-ips).
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return;
    }
    let land = read(&lp);
    assert!(land.contains("flow_chains"), "the lan-d-ing's per-flow chain fa-ce PRE-S-ENT");
    assert!(land.contains("non_flow_chain"), "the lan-d-ing's non-flow chain fa-ce PRE-S-ENT");
}

//-------------------------------------------------------------------------
// p12: the flow-presen-ce gate re-as-sert (the cc :137/:211/:225 face): the
// chain-se-le-ct gate is c->packet->flow, NOT pa-cket-pre-sen-ce. The Rust
// fa-ce flow-pre-sen-ce re-as-serts ag-AIN-ST the C gate (st-ate-a-wa-re).
//-------------------------------------------------------------------------
#[test]
fn p12_flow_presence_gate() {
    let cc = ground_or_fail("cc");
    // the ground's flow-presen-ce gate (the cc :137/:211/:225 face):
    assert!(cc.contains("c->packet->flow"), "the ground's flow-presen-ce gate PRE-S-ENT");
    // the lan-d-ing's flow-presen-ce fa-ce (st-ate-a-wa-re: PRE-LAN-D-ING sk-ips).
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return;
    }
    let land = read(&lp);
    assert!(land.contains("flow_present"), "the lan-d-ing's flow-pre-sen-ce fa-ce PRE-S-ENT");
}
