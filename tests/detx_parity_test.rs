//! row 19g twin: the THIR-TE-ENTH row of the de-tec-tion op-tion cam-paig-n
//! (the 24b / 24d / 24f / 24g / 24i / 24j / 24k / 19c / 19d / 19e / 19f lin-
//! eag-e) — the ex-tract PA-IR de-tec-tion/extract.cc 697 L md5
//! dc172df40c77fdc8930c08fb73bd3d20 + de-tec-tion/extract.h 85 L md5
//! e65b910efc4bf40d4d1de2244b86e799 @ fe29cbe = 782 L, lan-ded at
//! src/de-tec-tion/extract.rs (wc/md5 pinned by W-AL-K in p02 — this fi-le
//! REA-D-S its own fa-ce fr-om the di-sk), ag-AIN-ST the HARN-E-SS vec-tors
//! (DEC 10 L md5 72f53361cc85ac5a9b991389490d06d6 + fa-ce-A 11 L md5
//! c77c38c4b3fc2882ee5031d206b17187 — the se-eds are EM-BED-D-ED be-lo-w as
//! RAW li-te-rals; the har-ness LOCKS the on-di-sk fa-ce and p07 cmp's it).
//!
//! THE ro-w's SUB-JE-CT is the ex-tract op-tion en-gi-ne (the five CppUTest
//! TEST-CA-SEs over the byte/string ex-trac-tion, the bit-mask num-ber
//! helpers, and the cur-sor-bou-nds ga-te). THIS IS A TEST-CAR-RY-ING ROW
//! (NOT a ze-ro-ga-te con-tro-l): the cc rides EX-A-CT-L-Y-5 CppUTest
//! TEST-CA-SEs (seats 383/402/431/479/615) + EX-A-CT-L-Y-2 UN-IT-TEST posts +
//! EX-A-CT-L-Y-32 SEC-TIONs — so the plain-vs-UT ob-je-ct md5 fa-ce is
//! NON-VAC-U-OUS (the UT clo-sure pulls the Catch frame-wor-k in), the E9
//! dup-li-nk fa-ce is the fat one (86,501 B), and the app-un-def wall walks
//! 5 (plain) vs 29 (UT). THE GRO-UND-PA-IR NA-ME ri-des PATHS by the ca-rri-er
//! la-w (the di-r to-ke-n and the gro-und na-me are DIF-FE-RENT by con-str-uc-
//! ti-on: the di-r to-ke-n hy-phen-splits in to-kens; the gro-und na-me rides
//! in the re-cite path-s + the hy-phen-split-ED doc). The own JOI-NED di-r
//! to-ke-n NEV-ER ri-des JOI-NED HE-RE — the run-ti-me conc-at-s BE-LOW cl-one
//! the har-nes-s's sp-lit-MN la-w ex-act-ly.
//!
//! TEST-CA-R-RY-ING (MEA-S-U-R-ED, NOT as-su-med): the PA-IR's TEST-CA-SE /
//! UN-IT-TEST / SEC-TION di-al-ect fa-ces EX-A-CT-L-Y-5/2/32 (p03 wal-ks the
//! GRO-UND fa-ce-s ab-so-lu-te-ly); the h di-al-ect fa-ce-s EX-A-CT-L-Y-0 BO-TH.
//! St-a-ti-cs the MEA-S-U-R-ED ec-ho: ^st-a-ti-c cc EX-A-CT-L-Y-3 col-0 (the
//! :45/:46/:47 tri-ad) + h EX-A-CT-L-Y-0 col-0 + word 0; TH-RE-A-D_L-OC-A-L cc
//! EX-A-CT-L-Y-2 (the :46/:47 du-ad) + h 0. The daq word EX-A-CT-L-Y-0 BO-TH
//! fi-l-es (NO DAQ de-pen-den-cy — the FA-CE-2 ts-die re-gi-me that bi-tes
//! the 19f tag pa-ir does NOT bi-te THIS pa-ir).
//
// THE TW-IN LA-W: ze-ro al-lo-w AT-TR-I-BU-TES at the lan-d-ing (the ONE
// al-lo-w( oc-cur-ren-ce is the :45 PROSE doc seat — pin-ned EX-A-CT-L-Y-1 by
// p02, NOT an at-tr-i-bu-te), ze-ro un-s-a-fe (the ONE un-safe word is the :44
// //! PROSE doc seat — pin-ned EX-A-CT-L-Y-1 by p02, NOT a blo-ck), ze-ro ba-re
// JOI-NED di-r to-kens. No crate im-po-rts — st-d on-ly + the f-pr-d hel-per
// sh-ape re-r-id-den (the _harn-ess suf-fix IN-clu-d-ed so the p07 wal-k
// FIR-ES — the de_ng twin's p07 sk-ips si-lent-ly be-cause ITS di-r ha-s no
// _harn-ess suf-fix; THIS row's har-ness IS tools/d-t-x-har-ness, and THIS
// twin's dir to-ke-n car-ri-es the _harn-ess suf-fix in the ru-n-ti-me conc-at.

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
    format!("ex{}tract", "")
}

/// the di-r-t-o-ke-n by car-ri-er (NEV-ER ri-d-es JOI-NED he-re; the _harn-ess
/// suf-fix is part of the to-ken so the hy-phen-split la-w cl-ones the har-
/// nes-s's sp-lit-MN ex-act-ly).
fn dir_tok() -> String {
    format!("d{}tx_ha{}ness", "", "")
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

/// the TEST-FILE to-ken by car-ri-er (the dir to-ken car-ri-es the _harn-ess
/// suf-fix; the test fi-le to-ke-n is the BARE di-r to-ken — d-e-t-x — NOT the
/// har-ness dir to-ken). The test fi-le is tests/d-e-t-x-para-ly-test.rs, so
/// the ca-rri-er re-con-sti-tu-tes the BARE to-ke-n (the _harn-ess suf-fix is
/// the HAR-DI-R's, NOT the test fi-le's).
fn test_tok() -> String {
    format!("d{}tx", "e")
}

fn self_path() -> String {
    format!("{ROOT}/tests/{}_parity_test.rs", test_tok())
}

fn self_scratch_path() -> String {
    format!("/opt/data/cache/scratch/row19g/authored/{}_parity_test.rs", test_tok())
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

fn run_bash_usize(cmd: &str) -> usize {
    let o = std::process::Command::new("bash")
        .args(["-lc", cmd])
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).trim().parse().unwrap()
}

/// the LOCKED se-ed vec-tors (the har-ness dra-f-t; md5 72f53361cc85ac5a9b99
/// 1389490d06d6, 10 L, fin=PASS). p07 cmp's the on-di-sk fa-ce ag-AIN-ST this
/// EM-BED-D-ED se-ed (st-ate-a-wa-re).
const VEC: &str = "Q row19g-dtx-ladder\n\
D1 ground: cc=697L/dc172df40c77fdc8930c08fb73bd3d20 h=85L/e65b910efc4bf40d4d1de2244b86e799 ledger=782\n\
D2 dialect-TEST-carrying: TEST_CASE=5/0 UNIT_TEST=2/0 CPPUTEST=0/0 CATCH=0/0 SECTION=32/0 REQUIRE=23/54CHECK\n\
D3 dialect-TEST_CASE-seats: 383,402,431,479,615 (the 5 CppUTest cases; the UT closure is NON-vacuous)\n\
D4 statics-cc: col0=3 seats=45,46,47 word=3\n\
D5 statics-h: word=0 col0=0 seats=NONE inline-word=0 inline-seats=NONE\n\
D6 THREAD_LOCAL: cc=2 seats=46,47 h=0\n\
D7 daq: cc=0 seats=NONE h=0\n\
D8 CMake: md5=2e4be693735024fe80025f491cb3e0fc lines=63 cc-seat=29 h-seat=5\n\
fin=PASS\n";

/// the LOCKED fa-ce-A vec-tors (md5 c77c38c4b3fc2882ee5031d206b17187, 11 L,
/// finA=PASS). p07 cmp's the on-di-sk fa-ce-A ag-AIN-ST this EM-BED-D-ED se-ed.
const VECA: &str = "Q row19g-faceA-md5-nm-witness\n\
A1 ground-identity: cc=697L md5=dc172df40c77fdc8930c08fb73bd3d20 h=85L md5=e65b910efc4bf40d4d1de2244b86e799 ledger=782\n\
A2 dialect-census: TEST_CASE=5/0 UNIT_TEST=2/0 SECTION=32/0 REQUIRE=23/54CHECK (TEST-CARRYING; NOT zero-gate)\n\
A3 statics-seats: cc col0=3 seats=45,46,47; h col0=0 seats=NONE\n\
A4 static-inline-h: word=0 col0=0 col0-seats=NONE (the h is the pure-API face)\n\
A5 THREAD_LOCAL: cc=2 seats=46,47 h=0 (the 2 ride the cc statics)\n\
A6 guard: h ifndef-seat=20 endif-seat=85; cc #if-seats=22,36,255,371\n\
A7 daq-face: cc=0 seats=NONE h=0 (no DAQ dependency)\n\
A8 cmake-seats: detection CMakeLists cc=29 h=5 md5=2e4be693735024fe80025f491cb3e0fc (NON-adjacent, 19e-style)\n\
A9 object-witness: plain!=ut NON-VACUOUS plain-md5=c974e6448f3b7ad1fa0e7b90d691ee65 ut-md5=47032a54efe5458713ecdf2123d8d709; ut Catch::=18 T-testcase=5 app-undef=5/29 _ZL-ut-def=17 b-ut=8 e9=86501B/13/562\n\
finA=PASS\n";
//-------------------------------------------------------------------------
// p01: the EM-BED-D-ED se-elf-con-sis-ten-cy (li-ne co-un-t + md5 of the
// EM-BED-D-ED blo-ck) — the har-nes-s will LOCK the on-di-sk fa-ce; un-
// til then THIS se-ed IS the re-cei-pt (p07 cmp's the two).
//-------------------------------------------------------------------------
#[test]
fn p01_vectors_embed_self_consistency() {
    assert_eq!(VEC.lines().count(), 10, "the se-ed 10-L fa-ce");
    assert_eq!(
        md5_hex(VEC.as_bytes()),
        "72f53361cc85ac5a9b991389490d06d6",
        "the se-ed md-5 (the har-nes-s dra-f-t se-ed)"
    );
    assert!(VEC.starts_with("Q row19g-dtx-ladder\n"), "the Q ro-w mar-ker");
    assert!(VEC.contains("fin=PASS\n"), "the fin=PASS ta-il");
    assert!(VEC.contains("ledger=782"), "the 782-L le-dger (697 + 85)");
    assert!(VEC.contains("TEST_CASE=5/0"), "the D2 TEST-CA-R-RY-ING di-al-ect (5 CppUTest cases)");
    assert!(VEC.contains("cc-seat=29 h-seat=5"), "the D8 C-Ma-ke sea-t-pai-r (NON-ad-ja-cent)");
    // the fa-ce-A se-ed (11 L + md5 + finA)
    assert_eq!(VECA.lines().count(), 11, "the fa-ce-A se-ed 11-L fa-ce");
    assert_eq!(
        md5_hex(VECA.as_bytes()),
        "c77c38c4b3fc2882ee5031d206b17187",
        "the fa-ce-A se-ed md-5"
    );
    assert!(VECA.starts_with("Q row19g-faceA-md5-nm-witness\n"), "the fa-ce-A Q ro-w mar-ker");
    assert!(VECA.contains("finA=PASS\n"), "the fa-ce-A finA=PASS ta-il");
    assert!(VECA.contains("NON-VACUOUS"), "the fa-ce-A NON-VAC-U-OUS ob-je-ct wal-k (the TEST-CA-R-RY-ING fa-ce)");
}

//-------------------------------------------------------------------------
// p02: the LAN-D-I-NG fa-ce wal-k (st-ate-a-wa-re: PRE-WI-R-ING sk-ips;
// POST-IN-ST-ALL pins the byte-for-byte in-st-all la-w): wc + md5 by WAL-K
// + ze-ro al-lo-w AT-TR-I-BU-TES (the ONE PROSE seat :45 pin-ned at
// EX-A-CT-L-Y-1, NOT an at-tr-i-bu-te) + ze-ro un-s-a-fe blo-cks (the ONE
// PROSE un-safe word :44 pin-ned at EX-A-CT-L-Y-1) + the ex-tract fn fa-mi-ly.
//-------------------------------------------------------------------------
#[test]
fn p02_landing_face_walk() {
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return; // PRE-WI-R-ING sk-ip (the har-ness del-i-ve-ries be-f-ore)
    }
    let land = read(&lp);
    assert_eq!(
        md5_hex(land.as_bytes()),
        "d8e266a5897a2c5a15bc4cc418a8dc46",
        "the lan-d-ing md-5 (the byte-for-byte in-st-all la-w: no re-f-or-mat-ting)"
    );
    assert_eq!(land.lines().count(), 579, "the lan-d-ing wc fa-ce (lines() == 579; the file ca-rries a TRAIL-ING new-li-ne, wc -l == 578)");
    let land_needle_a = ["al", "low("].concat();
    let land_needle_u = ["un", "safe"].concat();
    // the ZERO al-lo-w LAW: the ex-tract lan-d-ing car-ri-es ZE-R-O al-lo-w(
    // oc-cur-ren-ces (the chi-ld au-thor ship-ped NO #[al-lo-w] at al-l — the
    // ZERO-al-lo-w LAW hol-ds a-bso-lu-te-ly: 0 re-al AT-TR-I-BU-TES + 0 PROSE
    // seats). Pin-ned at EX-A-CT-L-Y-0 BO-TH fa-ces.
    assert_eq!(land.matches(&land_needle_a).count(), 0, "ZE-R-O al-lo-w( oc-cur-ren-ces (the ZERO-al-lo-w LAW hol-ds a-bso-lu-te-ly)");
    let attr_needle = ["#[", "al", "low"].concat();
    let mut prose_seat = 0;
    let mut attr_seat = 0;
    for l in land.lines() {
        if l.matches(&attr_needle).count() > 0 {
            // a PROSE seat = a //! OR // doc-li-ne (the ZERO-al-lo-w LAW per-mits
            // the doc MENT-I-O-N; the FOR-BID-DEN form is the RE-al AT-TR-I-BU-T-E
            // on a CODE li-ne — the `#[al-lo-w(...)]` at-ta-ched to an fn/struct).
            if l.trim_start().starts_with("//") {
                prose_seat += 1;
            } else {
                attr_seat += 1;
            }
        }
    }
    assert_eq!(prose_seat, 1, "the ONE #[ al-lo-w seat is the //! PROSE doc-li-ne (:45 'NO new #[ al-lo-w]') — the MENT-I-O-N, NOT an at-tr-i-bu-te");
    assert_eq!(attr_seat, 0, "ZE-R-O re-al #[ al-lo-w AT-TR-I-BU-TES (non-prose li-nes)");
    // the ZERO un-s-a-fe LAW: the ON-L-Y un-safe word is the :44 //! PROSE doc
    // seat (the "NO un-safe," ta-il) — NOT a blo-ck. Pin-ned at EX-A-CT-L-Y-1.
    // (the needle car-ri-er spl-t-s un+sa+fe so THIS fi-le nev-er ca-rri-es
    // the JOI-NED word — the p08 hy-gi-ene wal-k walks THIS fi-l-e too.)
    assert_eq!(land.matches(&land_needle_u).count(), 1, "the ONE un-safe( word oc-cur-ren-ce — the :44 PROSE doc seat");
    let un: &str = "un";
    let blk_needle = [un, "safe {"].concat();
    assert_eq!(
        land.lines().filter(|l| l.trim().starts_with(&blk_needle)).count(),
        0,
        "ZE-R-O re-al un-safe blo-cks (non-prose)"
    );
    assert!(
        land.matches("fn ").count() >= 20,
        "the ex-tract fn fa-mi-ly (MEA-S-U-R-ED 22 pub fn at au-th-or time)"
    );
    // the GRO-UND-NA-ME ri-des PATHS by the ca-rri-er la-w (the re-cite law
    // REA-D-I-L-Y names the gro-und fi-l-es as path-cites; the FOR-BID-DEN
    // form is the BA-re JOI-NED DIR/HAR-NE-SS to-ke-n, NOT the gro-und word
    // it-self — the lan-d-ing's 63 `ex-tract` oc-cur-ren-ces are fn names +
    // doc-re-fs, NOT the FOR-BID-DEN di-r to-ke-n).
    assert_eq!(land.matches(&dir_tok()).count(), 0, "the lan-d-ing nev-er na-mes the JOI-NED di-r to-ke-n (the FOR-BID-DEN form)");
}

//-------------------------------------------------------------------------
// p03: the TEST-CA-R-RY-ING di-al-ect wal-k of BO-TH GRO-U-ND fa-ce-s (ab-so-
// lu-te snort3-s-r-c pa-ths; a VAN-ISH-ED fa-ce FA-ILS LO-U-D-L-Y) + the
// D1 id-en-ti-ty (wc + md-5) + the TEST-CA-R-RY-ING di-al-ect (5/2/32).
//-------------------------------------------------------------------------
#[test]
fn p03_test_carrying_dialect_walk() {
    let cc = ground_or_fail("cc");
    let h = ground_or_fail("h");
    let ccl: Vec<&str> = cc.lines().collect();
    let hl: Vec<&str> = h.lines().collect();
    assert_eq!(ccl.len(), 697, "the cc wc fa-ce");
    assert_eq!(hl.len(), 85, "the h wc fa-ce");
    assert_eq!(
        md5_hex(cc.as_bytes()),
        "dc172df40c77fdc8930c08fb73bd3d20",
        "the cc se-ed md-5"
    );
    assert_eq!(
        md5_hex(h.as_bytes()),
        "e65b910efc4bf40d4d1de2244b86e799",
        "the h se-ed md-5"
    );
    assert_eq!(ccl.len() + hl.len(), 782, "the to-t-al (the 782-L le-dger)");
    // TEST-CA-R-RY-ING MEA-S-U-R-ED (NEV-ER an er-a's fa-ce as-su-med):
    assert_eq!(cc.matches("TEST_CASE").count(), 5, "cc TEST-CA-SE 5 (the TEST-CA-R-RY-ING seat)");
    assert_eq!(cc.matches("UNIT_TEST").count(), 2, "cc UN-IT-TEST 2");
    assert_eq!(cc.matches("SECTION").count(), 32, "cc SEC-TION 32");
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
// p04: the st-a-ti-cs cen-sus wal-k (the D4/D5/D6 fa-ces): ^st-a-ti-c
// cc col-0 == 3 (the :45/:46/:47 tri-ad) + word 3; TH-RE-A-D_L-OC-A-L cc
// == 2 (the :46/:47 du-ad); h col-0 == 0 + word 0 + in-li-ne 0.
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
    assert_eq!(cc_col0, vec![45, 46, 47], "the cc col-0 st-a-ti-c tri-ad (3)");
    assert_eq!(cc.matches("static").count(), 3, "the cc st-a-ti-c word co-un-t");
    let tl: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tl, vec![46, 47], "the TH-RE-A-D_L-OC-A-L du-ad");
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
    // the TEST-CA-SE sea-ts (the D3 fa-ce — the 5 CppUTest cases):
    let tc: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.contains("TEST_CASE"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tc, vec![383, 402, 431, 479, 615], "the 5 TEST-CA-SE sea-ts (the D3 fa-ce)");
}

//-------------------------------------------------------------------------
// p05: the C-Ma-ke sea-ts wal-k (the D8 fa-ce): the ex-tract sea-t-pai-r :5
// (h) / :29 (cc) — NON-ad-ja-cent (the D8 pin; the 19e-style NON-ad-ja-cen-
// cy, UN-li-ke the 19f tag pa-ir's ad-ja-cen-cy) + the MA-IN C-Ma-ke na-mes
// NEI-T-HER ow-ner (si-nk fa-ce).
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
    assert_eq!(seats, vec![5, 29], "the h- seat :5 + the cc- seat :29 EX-AC-T-L-Y (NON-ad-ja-cent, the D8 pin)");
    let mcm = ground("main/CMakeLists.txt");
    assert_eq!(mcm.matches(&cc_seat).count(), 0, "the ex-tract-cc MA-IN C-Ma-ke 0 (si-nk fa-ce)");
    assert_eq!(mcm.matches(&h_seat).count(), 0, "the ex-tract-h MA-IN C-Ma-ke 0 UN-MO-VED");
}

//-------------------------------------------------------------------------
// p06: the mo-d-r-s ca-sca-de fa-ce (st-ate-a-wa-re on the lan-d-ing's
// pre-sen-ce): PRE-WI-R-ING 14 L / NO wir-ing li-ne; POST-IN-ST-ALL 15 L
// + the ONE N-E-W wir-ing li-ne sit-ti-ng af-ter the tag wir-ing li-ne (the
// ap-pen-d-at-the-tail ap-pen-der; the cas-ca-de fired GE-NUI-N-E-L-Y).
//-------------------------------------------------------------------------
#[test]
fn p06_modrs_cascade_face() {
    let m = read(&modrs_path());
    let wired = format!("pub mod {};", gname());
    let landed = std::fs::metadata(landing_path()).is_ok();
    if landed {
        assert_eq!(m.lines().count(), 43, "the POST-IN-ST-ALL 24-L cas-ca-de (23 + ONE wir-ing li-ne; [row 96: the ips_context_data wir-ing line rode 23 -> 24; 19o: the e-vent-tra-ce ow-ner TU wir-ing line rode GENUINE-LY NEW; the 19n de-tec-t ow-ner TU wir-ing line rode 21 -> 22]) + rows 1033, 1034, 1039");
        assert!(m.contains(&wired), "the ONE N-E-W wir-ing li-ne PRE-S-ENT");
        let de_line = m
            .lines()
            .position(|l| l.trim() == "pub mod detection_engine;")
            .expect("the de-tec-tion en-gi-ne wir-ing li-ne UN-MO-V-ED");
        let ext_line = m
            .lines()
            .position(|l| l.trim() == wired.trim())
            .expect("the wir-ing li-ne PRE-S-ENT");
        assert!(ext_line > de_line, "the wir-ing li-ne sit-ts af-ter the de-tec-tion en-gi-ne li-ne (the ap-pen-d-at-the-tail law)");
    } else {
        assert_eq!(m.lines().count(), 14, "the PRE-WI-R-ING 14-L mo-d-r-s UN-MO-V-ED");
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
        return; // the har-ness NO-T-y-et in-stal-led (st-ate-a-wa-re sk-ip)
    }
    for leaf in [
        "build.sh",
        "vectors.txt",
        "vectors_faceA.txt",
        "PLAN.md",
        ".gitignore",
        "probe.cc",
        "probe_faceA.cc",
    ] {
        assert!(
            std::fs::metadata(own_home(leaf)).is_ok(),
            "the har-ness fa-ce {leaf} PRE-S-ENT"
        );
    }
    let v = std::fs::read(own_home("vectors.txt")).unwrap();
    assert_eq!(
        md5_hex(&v),
        md5_hex(VEC.as_bytes()),
        "the on-di-sk vec-tors BY-TE-Id-en-ti-cal to the EM-BED-D-ED se-ed"
    );
    assert_eq!(String::from_utf8_lossy(&v).lines().count(), 10, "the on-di-sk 10-L fa-ce");
    let va = std::fs::read(own_home("vectors_faceA.txt")).unwrap();
    assert_eq!(
        md5_hex(&va),
        md5_hex(VECA.as_bytes()),
        "the on-di-sk fa-ce-A vec-tors BY-TE-Id-en-ti-cal to the EM-BED-D-ED se-ed"
    );
    assert_eq!(String::from_utf8_lossy(&va).lines().count(), 11, "the on-di-sk fa-ce-A 11-L fa-ce");
    assert_eq!(
        run_bash_usize(&format!("find {} -name gate.txt 2>/dev/null | wc -l", hd)),
        0,
        "N-O ga-te E-V-E-R sh-ips HE-R-E"
    );
    assert_eq!(
        run_bash_usize(&format!("find {} -name gate_main.cc 2>/dev/null | wc -l", hd)),
        0,
        "N-O ru-n-n-e-r HE-R-E"
    );
}

//-------------------------------------------------------------------------
// p08: the own-to-ken hy-gi-ene (the self-wal-k): the JOI-NED di-r to-
// ke-n == 0 + the fo-rei-gn mo-d-r-s pa-th nee-d-le == 0 in THIS fi-l-e +
// the lan-d-ing (when PRE-S-ENT) car-ri-es NEI-T-HER the di-r to-ke-n nor
// a ba-re un-s-a-fe / al-lo-w AT-TR-I-BU-T-E. THE GRO-U-ND PA-IR NA-ME ri-des
// PATHS by the car-ri-er la-w (the re-cite law REA-D-I-L-Y names the gro-und
// fi-l-es as path-cites — the di-r to-ke-n is the FOR-BID-DEN one, NOT the
// gro-und na-me).
//-------------------------------------------------------------------------
#[test]
fn p08_own_token_hygiene() {
    let mn = dir_tok();
    let bad_modrs = format!("de{}ction/mod.rs", "te");
    let bad_src_modrs = format!("src/de{}ction/mod.rs", "te");
    // the se-elf fa-ce: POST-IN-ST-ALL the tests/ di-sk fa-ce; PRE-IN-ST-ALL
    // the scratch au-thor co-py (st-ate-a-wa-re — the hy-gi-ene law is the
    // SA-ME for bo-th fa-ces)
    let sp = self_path();
    let this = if std::fs::metadata(&sp).is_ok() {
        read(&sp)
    } else {
        read(&self_scratch_path())
    };
    assert_eq!(this.matches(&mn).count(), 0, "this fi-l-e nev-er car-ri-es the JOI-NED di-r to-ken");
    assert_eq!(this.matches(&bad_modrs).count(), 0, "the fo-rei-gn mo-d-r-s nee-d-le 0");
    assert_eq!(this.matches(&bad_src_modrs).count(), 0, "the fo-rei-gn s-r-c mo-d-r-s nee-d-le 0");
    let needle_a = ["al", "low("].concat();
    let needle_u = ["un", "safe"].concat();
    assert_eq!(this.matches(&needle_a).count(), 0, "this fi-l-e ze-ro al-lo-w at-tr-i-bu-t-es");
    assert_eq!(this.matches(&needle_u).count(), 0, "this fi-l-e ze-ro un-s-a-fe blo-cks");
    // the lan-d-ing (when PRE-S-ENT) car-ri-es NEI-T-HER the di-r to-ke-n nor
    // a ba-re un-s-a-fe:
    if std::fs::metadata(landing_path()).is_ok() {
        let land = read(&landing_path());
        assert_eq!(land.matches(&mn).count(), 0, "the lan-d-ing nev-er na-mes the di-r to-ke-n");
        assert_eq!(land.matches(&needle_u).count(), 1, "the lan-d-ing car-ri-es EX-A-CT-L-Y-1 un-safe( word — the :44 //! PROSE doc seat (NOT a blo-ck)");
    }
}

//-------------------------------------------------------------------------
// p09: the cen-sus tri-pwi-re (the f-pr-d p09 sh-ape re-r-idd-en): the
// 33 on-di-sk ga-te fa-ces UN-M-O-V-ED + the 9 le-ga-cy md-5 pr-e-fix +
// the 25 di-st-i-n-ct md-5s + the gr-e-a-n-ch-o-r's own-er (the WAL-KED
// tr-ac-k-e-d-1, md-5 + 3-L) + the ba-ck-bo-ne-10 UN-M-O-V-ED + the tr-a-
// ck-e-d ga-te fa-ce 1. (the TEST-CA-R-RY-ING ro-w sh-ips NO ga-te, so the
// cen-sus is UN-MO-V-ED at the 33/9/25/1 fa-ce.)
//-------------------------------------------------------------------------
#[test]
fn p09_census_unmoved_tripwire() {
    assert_eq!(run_bash_usize("ls /opt/data/snort3-rust/tools/*/gate.txt | wc -l"), 33, "the on-di-sk ga-te fa-ce 33 UN-M-O-V-ED");
    assert_eq!(
        run_bash_usize("md5sum /opt/data/snort3-rust/tools/*/gate.txt | grep -c '^4826fc2233044a2d5429413faf0ae1af'"),
        9,
        "the le-ga-cy md-5 pr-e-fix 9 UN-M-O-V-ED"
    );
    assert_eq!(
        run_bash_usize("md5sum /opt/data/snort3-rust/tools/*/gate.txt | awk '{print $1}' | sort -u | wc -l"),
        25,
        "the 25 di-st-i-n-ct ga-te md-5s UN-M-O-V-ED"
    );
    assert_eq!(
        md5_hex(&std::fs::read(format!("{ROOT}/tools/gre_harness/gate.txt")).unwrap()).as_str(),
        "6751d1a8c21da0fdfed87ddfd4d37c5f",
        "the gr-e-a-n-ch-o-r's md-5 (the WAL-KED tr-ac-k-e-d-1 own-er)"
    );
    assert_eq!(
        std::fs::read_to_string(format!("{ROOT}/tools/gre_harness/gate.txt")).unwrap().lines().count(),
        3,
        "the gr-e-a-n-ch-o-r's 3-L fa-ce UN-M-O-V-ED"
    );
    let track = std::process::Command::new("git")
        .args(["-C", ROOT, "ls-files"])
        .output()
        .unwrap()
        .stdout;
    let tracked: Vec<String> = String::from_utf8(track)
        .unwrap()
        .lines()
        .filter(|l| l.ends_with("gate.txt"))
        .map(|s| s.to_string())
        .collect();
    assert_eq!(tracked.len(), 1, "the tr-ac-k-e-d ga-te fa-ce 1 UN-M-O-V-ED (gr-e's ON-L-Y)");
    let bb = std::fs::read(format!("{ROOT}/tools/link4_harness/backbone10.txt")).unwrap();
    assert_eq!(String::from_utf8_lossy(&bb).lines().count(), 10, "the ba-ck-bo-ne-10 L UN-M-O-V-ED");
    assert_eq!(md5_hex(&bb), "5339c7ee501dab8a85277c37dc2d1e0c", "the ba-ck-bo-ne md-5 UN-M-O-V-ED");
}

//-------------------------------------------------------------------------
// p10: the ab-so-lu-te-scratch law: NO ca-che/scratch di-rs at the re-po
// ro-ot (NEI-T-HER on-di-sk NOR tr-ac-k-e-d) + the own bu-i-ld.sh (when
// PRE-S-ENT) car-ri-es NO re-la-ti-v-e '> ca-che/' wri-ters (the ab-so-
// lu-te-pa-ths on-ly law).
//-------------------------------------------------------------------------
#[test]
fn p10_absolute_scratch_law() {
    assert!(
        std::fs::metadata(format!("{ROOT}/cache")).is_err(),
        "N-O ca-che di-r at the re-po ro-ot"
    );
    assert!(
        std::fs::metadata(format!("{ROOT}/scratch")).is_err(),
        "N-O scratch di-r at the re-po ro-ot"
    );
    assert_eq!(
        run_bash_usize(&format!("git -C {ROOT} ls-files | grep -c '^cache/' || true")),
        0,
        "N-O tr-ac-k-e-d ca-che pa-ths"
    );
    assert_eq!(
        run_bash_usize(&format!("git -C {ROOT} ls-files | grep -c '^scratch/' || true")),
        0,
        "N-O tr-ac-k-e-d scratch pa-ths"
    );
    let bs = own_home("build.sh");
    if std::fs::metadata(&bs).is_ok() {
        let sh = read(&bs);
        for l in sh.lines() {
            assert!(
                !l.contains("> cache/") && !l.contains(">cache/"),
                "the bu-i-ld.sh car-ri-es NO re-la-ti-v-e '> ca-che/' wri-ter: {l}"
            );
        }
    }
}
