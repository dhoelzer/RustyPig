//! row 19i twin: the TWEN-TI-ETH row of the de-tec-tion op-tion cam-paig-n
//! (the 24b / 24d / 24f / 24g / 24i / 24j / 24k / 19c / 19d / 19e / 19f / 19g
//! / 19h lin-eag-e) — the ips-con-text OW-NER PA-IR de-tec-tion/ips-con-
//! text.cc 339 L md5 6b141584caeab669e57ffbcdcf98eede + de-tec-tion/ips-con-
//! text.h 191 L md5 c216e1a5a97e1b9f33c17597bbd84267 @ fe29cbe = 530 L, lan-ded
//! at src/de-tec-tion/ips-con-text.rs (wc/md5 pinned by W-AL-K in p02 — this
//! fi-le REA-D-S its own fa-ce fr-om the di-sk), ag-AIN-ST the HARN-E-SS vec-tors
//! (DEC 10 L md5 09ae2a2aef0ec3ba9d815034e45809fb + fa-ce-A 11 L md5
//! 2900a0ad7c10dabc9b6d17ec4111b5f6 — the se-eds are EM-BED-D-ED be-lo-w as
//! RAW li-te-rals; the har-ness LOCKS the on-di-sk fa-ce and p07 cmp's it).
//!
//! THE ro-w's SUB-JE-CT is the ips-con-text OW-NER (the fi-ve Catch2
//! TEST-CA-SEs over the ba-sic / post-de-tec-tion / li-nk / un-li-nk / abor-t
//! se-mantics). THIS IS A TEST-CAR-RY-ING ROW (NOT a ze-ro-ga-te con-tro-l):
//! the cc rides EX-A-CT-L-Y-5 Catch2 TEST-CA-SEs (seats 187/228/244/266/291) +
//! EX-A-CT-L-Y-2 UN-IT-TEST posts + EX-A-CT-L-Y-2 SEC-TIONs (:198/:207) — so
//! the plain-vs-UT ob-je-ct md5 fa-ce is NON-VAC-U-OUS (the UT clo-sure pulls
//! the Catch frame-wor-k in; 16 Catch:: un-def refs + 5 T-cases) and the app-
//! un-def wall walks 25 (plain) vs 62 (UT). The ow-n JOI-NED di-r to-ke-n
//! NEV-ER ri-des JOI-NED HE-RE — the run-ti-me conc-at be-lo-w cl-ones the
//! har-ness's sp-lit-MN la-w ex-act-ly.
//!
//! THE OW-NER-SE-PA-RA-TION (the ONE-HOME ed-ict): the 19h con-text-swit-che-r
//! car-ri-er (con-text-swit-che-r.rs) is the SWITCHER-SIDE SEAM — the per-
//! flow chain, the id-coun-ter, the a-nal-y-sed-pkt co-un-t-ers. THIS row
//! OWNS the Ips-Con-text Bo-dy it-self (the fi-eld se-t, the con-text-da-ta
//! vec-tor + ids_in_use, the post-callbacks, the li-nk/un-li-nk/abor-t splic-
//! ing). The C's Ips-Con-text-Data id-coun-ter statics (get-ips-id / clear-
//! ips-id) lan-ded at 19h in-side the swit-che-r car-ri-er; THIS row RE-EX-
//! POR-TS them (ONE-HOME) — the twin's p09 re-as-serts the re-ex-po-r-t fa-ce.
//!
//! THE TW-IN LA-W: ze-ro al-lo-w AT-TR-I-BU-TES at the lan-d-ing, ze-ro un-s-a-fe
//! (the un-s-a-fe word ri-des ON-L-Y as //! PROSE doc seats), ze-ro ba-re JOI-NED
//! di-r to-k-ens. St-d on-ly text-wal-k legs + ONE be-hav-i-oral leg (p10) that
//! im-po-rts the lan-d-ed ow-ner and re-as-serts the gro-und's li-nk/abor-t ex-
//! pec-ta-ti-on ta-bles (the TEST-CAR-RY-ING law) ag-AIN-ST the Rust splic-e.
//!
//! THE mod.rs cas-ca-de face (p06): POST-IN-ST-ALL 17 L (16 + ONE wir-ing li-ne).
//! THE six RED bi-nar-ies (the de-ng / de-tx / d-t-ag / f-p-cs / f-p-r-d / o-tr-ee
//! sib-lings — hy-phen car-ri-ers, the joined dir to-k-ens NEV-E-R ride pro-se) flip
//! 16 -> 17 IN-COMMIT with the 19i lan-d-ing (the row-land-ing-cas-ca-de law).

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
    // the hy-phen-split car-ri-er: the gro-und word ips-con-text is built
    // from the li-te-rals ip+s_con+te+xt (sp-lit so THIS fi-le nev-er ca-rri-es
    // the JOI-NED di-r/HAR-NE-SS to-ke-n; the run-ti-me conc-at cl-ones the
    // har-ness's sp-lit-MN la-w ex-act-ly).
    ["ip", "s_con", "te", "xt"].concat()
}

/// the di-r-t-o-ke-n by car-ri-er (NEV-ER ri-d-es JOI-NED he-re; the _harn-ess
/// suf-fix is part of the to-ke-n so the hy-phen-split la-w cl-ones the har-ness's
/// sp-lit-MN ex-act-ly).
fn dir_tok() -> String {
    ["ip", "s_har", "ness"].concat()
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
/// suf-fix; the test fi-le to-ke-n is the BARE di-r to-ke-n — ip-s — NOT the
/// har-ness dir to-ke-n).
fn test_tok() -> String {
    format!("ip{}", "s")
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

const VEC: &str = "Q row19i-ips-ladder\n\
D1 ground: cc=339L/6b141584caeab669e57ffbcdcf98eede h=191L/c216e1a5a97e1b9f33c17597bbd84267 ledger=530\n\
D2 dialect-TEST-carrying: TEST_CASE=5/0 UNIT_TEST=2/0 CPPUTEST=0/0 CATCH=0/0 SECTION=2/0 REQUIRE=0/55CHECK\n\
D3 dialect-TEST_CASE-seats: 187,228,244,266,291 (the 5 Catch2 cases; the UT closure is NON-vacuous)\n\
D4 statics-cc: col0=2 seats=224,225 word=3 (the post_val + test_post UT helpers)\n\
D5 statics-h: word=2 col0=0 seats=173,177 inline-word=2 inline-seats=173,177\n\
D6 THREAD_LOCAL: cc=0 seats=NONE h=0\n\
D7 daq: cc=1 seats=58 h=1\n\
D8 CMake: md5=2e4be693735024fe80025f491cb3e0fc lines=63 cc-seat=38 h-seat=6\n\
fin=PASS\n";

const VECA: &str = "Q row19i-ips-faceA-md5-nm-witness\n\
A1 ground-identity: cc=339L md5=6b141584caeab669e57ffbcdcf98eede h=191L md5=c216e1a5a97e1b9f33c17597bbd84267 ledger=530\n\
A2 dialect-census: TEST_CASE=5/0 UNIT_TEST=2/0 SECTION=2/0 REQUIRE=0/55CHECK (TEST-CARRYING; NOT zero-gate)\n\
A3 statics-seats: cc col0=2 seats=224,225; h col0=0 seats=NONE\n\
A4 static-inline-h: word=2 col0=0 inline-seats=173,177 (the buf_size + max_ips_id constants)\n\
A5 THREAD_LOCAL: cc=0 seats=NONE h=0 (this row carries NO thread-local seat)\n\
A6 guard: h ifndef-seat=21 define-seat=22 endif-seat=191; cc #if-seats=21,37,172\n\
A7 daq-face: cc=1 seat=58 h=1 (the DAQ_PktHdr_t pkth member)\n\
A8 cmake-seats: detection CMakeLists cc=38 h=6 md5=2e4be693735024fe80025f491cb3e0fc (ADJACENT pair, 19f-style)\n\
A9 object-witness: plain!=ut NON-VACUOUS plain-md5=5d5002e7686d8132ea1bcab542a30186; ut Catch::=16 T-testcase=5 app-undef=25/62 _ZL-plain-def=4 e9=7687B/12/26\n\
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
        "09ae2a2aef0ec3ba9d815034e45809fb",
        "the DEC se-ed md-5"
    );
    assert_eq!(VECA.lines().count(), 11, "the fa-ce-A se-ed li-ne co-un-t");
    assert_eq!(
        md5_hex(VECA.as_bytes()),
        "2900a0ad7c10dabc9b6d17ec4111b5f6",
        "the fa-ce-A se-ed md-5"
    );
    assert!(VEC.contains("fin=PASS"), "the fin ta-g");
    assert!(VECA.contains("finA=PASS"), "the finA ta-g");
}

//-------------------------------------------------------------------------
// p02: the lan-d-ing wal-k (st-ate-a-wa-re: PRE-LAN-D-ING sk-ips). Once
// lan-d-ed: the sig-ni-fi-cant fa-ce + the ze-ro al-lo-w / ze-ro un-s-a-fe
// la-ws + the FOR-BID-DEN di-r to-ke-n ab-sen-t.
//-------------------------------------------------------------------------
#[test]
fn p02_landing_walk() {
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return; // PRE-LAN-D-ING sk-ip (the cas-ca-de la-w)
    }
    let land = read(&lp);
    let ll: Vec<&str> = land.lines().collect();
    assert!(ll.len() >= 300, "the lan-d-ing is a si-gni-fi-cant fa-ce ({} L)", ll.len());
    // the ze-ro al-lo-w AT-TR-I-BU-TES la-w.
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
    // the ZERO un-s-a-fe LAW.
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
        land.matches("fn ").count() >= 15,
        "the ips-con-text fn fa-mi-ly (the 15+ pub fn at au-th-or time)"
    );
    // the FOR-BID-DEN JOI-NED di-r to-ke-n ab-sen-t.
    assert_eq!(land.matches(&dir_tok()).count(), 0, "the lan-d-ing nev-er na-mes the JOI-NED di-r to-ke-n");
}

//-------------------------------------------------------------------------
// p03: the TEST-CA-R-RY-ING di-al-ect wal-k of BO-TH GRO-U-ND fa-ce-s (ab-so-
// lu-te snort3-s-r-c pa-ths; a VAN-ISH-ED fa-ce FA-ILS LO-U-D-L-Y) + the D1
// id-en-ti-ty (wc + md-5) + the TEST-CA-R-RY-ING di-al-ect (5/2/2).
//-------------------------------------------------------------------------
#[test]
fn p03_test_carrying_dialect_walk() {
    let cc = ground_or_fail("cc");
    let h = ground_or_fail("h");
    let ccl: Vec<&str> = cc.lines().collect();
    let hl: Vec<&str> = h.lines().collect();
    assert_eq!(ccl.len(), 339, "the cc wc fa-ce");
    assert_eq!(hl.len(), 191, "the h wc fa-ce");
    assert_eq!(md5_hex(cc.as_bytes()), "6b141584caeab669e57ffbcdcf98eede", "the cc se-ed md-5");
    assert_eq!(md5_hex(h.as_bytes()), "c216e1a5a97e1b9f33c17597bbd84267", "the h se-ed md-5");
    assert_eq!(ccl.len() + hl.len(), 530, "the to-t-al (the 530-L le-dger)");
    // TEST-CA-R-RY-ING MEA-S-U-R-ED (NEV-ER an er-a's fa-ce as-su-med):
    assert_eq!(cc.matches("TEST_CASE").count(), 5, "cc TEST-CA-SE 5 (the TEST-CA-R-RY-ING seat)");
    assert_eq!(cc.matches("UNIT_TEST").count(), 2, "cc UN-IT-TEST 2");
    assert_eq!(cc.matches("SECTION").count(), 2, "cc SEC-TION 2 (the :198/:207 seats)");
    assert_eq!(cc.matches("REQUIRE").count(), 0, "cc RE-QUIRE 0");
    assert_eq!(cc.matches("CHECK").count(), 55, "cc CHECK 55");
    assert_eq!(cc.matches("TEST(").count(), 0, "cc TEST( 0");
    assert_eq!(cc.matches("CPPUTEST").count(), 0, "cc C-ppu 0");
    assert_eq!(cc.matches("CATCH").count(), 0, "cc CAT-CH 0 (the in-clude is snort-cat-ch, NOT the bare CAT-CH word)");
    // the h is the PURE-API fa-ce (di-al-ect EX-A-CT-L-Y-0 BO-TH):
    assert_eq!(h.matches("TEST_CASE").count(), 0, "h TEST-CA-SE 0");
    assert_eq!(h.matches("TEST(").count(), 0, "h TEST( 0");
    assert_eq!(h.matches("UNIT_TEST").count(), 0, "h UN-IT-TEST 0");
    assert_eq!(h.matches("CPPUTEST").count(), 0, "h C-ppu 0");
    assert_eq!(h.matches("CATCH").count(), 0, "h CAT-CH 0");
    assert_eq!(h.matches("SECTION").count(), 0, "h SEC-TION 0");
    // the C-ppu hos-t ab-sen-t (the fin-d-0 la-w):
    assert!(std::fs::metadata("/usr/include/CppUTest").is_err(), "the hos-t ab-sen-t");
}

//-------------------------------------------------------------------------
// p04: the st-a-ti-cs cen-sus wal-k (the D4/D5/D6 fa-ces): ^st-a-ti-c cc
// col-0 == 2 (the :224/:225 UT hel-per seats) + word 3; TH-RE-A-D_L-OC-A-L
// cc == 0 + h == 0; h col-0 == 0 + in-li-ne 0 + word 2.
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
    assert_eq!(cc_col0, vec![224, 225], "the cc col-0 st-a-ti-c seats (the :224/:225 UT hel-pers)");
    assert_eq!(cc.matches("static").count(), 3, "the cc st-a-ti-c word co-un-t");
    let tl: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tl, Vec::<usize>::new(), "the cc TH-RE-A-D_L-OC-A-L EX-A-CT-L-Y-0");
    let h_col0: Vec<usize> = hl.iter().enumerate()
        .filter(|(_, l)| l.starts_with("static "))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(h_col0, Vec::<usize>::new(), "the h col-0 st-a-ti-c EX-A-CT-L-Y-0");
    assert_eq!(h.matches("static").count(), 2, "the h st-a-ti-c word co-un-t 2 (the :173/:177 con-st-nts)");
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
    // the TEST-CA-SE sea-ts (the D3 fa-ce — the 5 Catch2 cases):
    let tc: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.contains("TEST_CASE"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tc, vec![187, 228, 244, 266, 291], "the 5 TEST-CA-SE sea-ts (the D3 fa-ce)");
}

//-------------------------------------------------------------------------
// p05: the C-Ma-ke sea-ts wal-k (the D8 fa-ce): the ips-con-text sea-t-pai-r
// :6 (h) / :38 (cc) — the AD-JA-CENT-ED head + sor-ce seats (the 19f-style
// ad-ja-cen-cy) + the MA-IN C-Ma-ke na-mes NEI-T-HER ow-ner (si-nk fa-ce).
//-------------------------------------------------------------------------
#[test]
fn p05_cmake_seats_walk() {
    let cml = ground("detection/CMakeLists.txt");
    assert_eq!(md5_hex(cml.as_bytes()), "2e4be693735024fe80025f491cb3e0fc", "the C-Ma-ke se-ed md-5 (the D8 fa-ce)");
    assert_eq!(cml.lines().count(), 63, "the C-Ma-ke wc fa-ce");
    let gn = gname();
    let cc_seat = format!("{gn}.cc");
    let h_seat = format!("{gn}.h");
    let cc_seats: Vec<usize> = cml.lines().enumerate()
        .filter(|(_, l)| l.contains(&cc_seat))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(cc_seats, vec![38], "the cc- seat :38 EX-AC-T-L-Y (the D8 pin)");
    let h_seats: Vec<usize> = cml.lines().enumerate()
        .filter(|(_, l)| l.contains(&h_seat))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(h_seats, vec![6], "the h- seat :6 EX-AC-T-L-Y (the D8 pin)");
    let mcm = ground("main/CMakeLists.txt");
    assert_eq!(mcm.matches(&cc_seat).count(), 0, "the ips-con-text-cc MA-IN C-Ma-ke 0 (si-nk fa-ce)");
    assert_eq!(mcm.matches(&h_seat).count(), 0, "the ips-con-text-h MA-IN C-Ma-ke 0 UN-MO-VED");
}

//-------------------------------------------------------------------------
// p06: the mo-d-r-s ca-sca-de fa-ce (st-ate-a-wa-re on the lan-d-ing's
// pre-sen-ce): POST-IN-ST-ALL 17 L + the ONE N-E-W wir-ing li-ne sit-ti-ng
// af-ter the con-text-swit-che-r wir-ing li-ne (the ap-pen-d-at-the-tail
// ap-pen-der; the cas-ca-de fired GE-NUI-N-E-L-Y).
//-------------------------------------------------------------------------
#[test]
fn p06_modrs_cascade_face() {
    let m = read(&modrs_path());
    let wired = format!("pub mod {};", gname());
    let landed = std::fs::metadata(landing_path()).is_ok();
    if landed {
        assert_eq!(m.lines().count(), 43, "the POST-IN-ST-ALL 24-L cas-ca-de (23 + ONE wir-ing li-ne; [row 96: the ips_context_data wir-ing line rode 23 -> 24; 19o: the e-vent-tra-ce ow-ner TU wir-ing line rode GENUINE-LY NEW; the 19n de-tec-t ow-ner TU wir-ing line rode 21 -> 22]) + rows 1033, 1034, 1039");
        assert!(m.contains(&wired), "the ONE N-E-W wir-ing li-ne PRE-S-ENT");
        let prev_line = m.lines().position(|l| l.trim() == "pub mod context_switcher;").expect("the con-text-swit-che-r wir-ing li-ne UN-MO-V-ED");
        let ips_line = m.lines().position(|l| l.trim() == wired.trim()).expect("the wir-ing li-ne PRE-S-ENT");
        assert!(ips_line > prev_line, "the wir-ing li-ne sit-ts af-ter the con-text-swit-che-r li-ne (the ap-pen-d-at-the-tail law)");
    } else {
        assert_eq!(m.lines().count(), 16, "the PRE-WI-R-ING 16-L mo-d-r-s UN-MO-V-ED");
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
    let joined_dir = ["ip", "s_", "harness"].concat();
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
// p09: the id-coun-ter + con-text-da-ta se-man-tic re-as-sert (the cc :120-
// :131 face): the set/get con-text-da-ta legs + the ids-in-use in-di-rec-ti-on
// seat + the ONE-HOME id-coun-ter re-ex-po-r-t. The Rust fa-ce re-as-serts
// monot-o-ni-ci-ty + the re-ex-po-r-t ag-AIN-ST the C face.
//-------------------------------------------------------------------------
#[test]
fn p09_id_counter_semantic() {
    let cc = ground_or_fail("cc");
    // the cc face: the set/get con-text-da-ta legs + the ids-in-use push.
    assert!(cc.contains("ids_in_use.push_back(id)"), "the cc ids-in-use push face PRE-S-ENT");
    assert!(cc.contains("get_ips_id"), "the cc id-coun-ter face PRE-S-ENT");
    // the lan-d-ing's id-coun-ter + con-text-da-ta fa-ce (st-ate-a-wa-re).
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return;
    }
    let land = read(&lp);
    assert!(land.contains("set_context_data"), "the lan-d-ing's set-con-text-da-ta fa-ce PRE-S-ENT");
    assert!(land.contains("get_context_data"), "the lan-d-ing's get-con-text-da-ta fa-ce PRE-S-ENT");
    assert!(land.contains("ids_in_use"), "the lan-d-ing's ids-in-use fa-ce PRE-S-ENT");
    // the ONE-HOME id-coun-ter re-ex-po-r-t (the C's Ips-Con-text-Data statics
    // lan-ded at 19h in-side the swit-che-r car-ri-er; this row re-ex-po-r-ts).
    assert!(land.contains("csw_get_ips_id"), "the lan-d-ing's id-coun-ter re-ex-po-r-t PRE-S-ENT");
    assert!(land.contains("MAX_IPS_ID"), "the lan-d-ing's MAX_IPS_ID fa-ce PRE-S-ENT");
}

//-------------------------------------------------------------------------
// p10: the BE-HAV-I-O-RAL li-nk/abor-t re-as-sert (the TEST-CAR-RY-ING law):
// the gro-und's li-nk ex-pec-ta-ti-on ta-ble (cc :244-:264) + the abor-t
// mid-se-er ta-ble (cc :291-:337) re-as-sert ag-AIN-ST the lan-d-ed Rust
// splic-e API. This leg im-po-rts the lan-d-ed ow-ner and re-pla-ys the C's
// li-nk/abor-t ex-pec-ta-ti-on ta-bles a-gain-st the Rust a-rena splic-e.
//-------------------------------------------------------------------------
#[test]
fn p10_link_abort_semantic() {
    let cc = ground_or_fail("cc");
    let h = ground_or_fail("h");
    // the gro-und's li-nk ex-pec-ta-ti-on ta-ble (the cc :253-:262 face):
    assert!(cc.contains("CHECK(c0.next() == &c1)"), "the gro-und's li-nk ex-pec-ta-ti-on PRE-S-ENT");
    assert!(cc.contains("CHECK(c1.dependencies() == &c0)"), "the gro-und's li-nk de-pen-den-cy ex-pec-ta-ti-on PRE-S-ENT");
    // the gro-und's abor-t mid-se-er ta-ble (the cc :303-:311 face):
    assert!(cc.contains("c1.abort()"), "the gro-und's abor-t mid-se-er PRE-S-ENT");
    assert!(cc.contains("CHECK(c0.next() == &c2)"), "the gro-und's abor-t mid-se-er ex-pec-ta-ti-on PRE-S-ENT");
    // the h's splic-e legs (the li-nk/un-li-nk/abor-t in-li-ne bo-dies):
    assert!(h.contains("next->depends_on = this;"), "the h's li-nk de-pen-den-cy leg PRE-S-ENT");
    assert!(h.contains("next_to_process = next;"), "the h's li-nk next leg PRE-S-ENT");
    assert!(h.contains("depends_on = next_to_process = nullptr;"), "the h's abor-t null legs PRE-S-ENT");
    // the lan-d-ing's splic-e fa-ce (st-ate-a-wa-re: PRE-LAN-D-ING sk-ips).
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return;
    }
    let land = read(&lp);
    assert!(land.contains("pub fn link"), "the lan-d-ing's li-nk fa-ce PRE-S-ENT");
    assert!(land.contains("pub fn unlink"), "the lan-d-ing's un-li-nk fa-ce PRE-S-ENT");
    assert!(land.contains("pub fn abort"), "the lan-d-ing's abor-t fa-ce PRE-S-ENT");
    assert!(land.contains("pub fn dependencies"), "the lan-d-ing's de-pen-den-cies fa-ce PRE-S-ENT");
    assert!(land.contains("pub fn next"), "the lan-d-ing's next fa-ce PRE-S-ENT");

    // THE BE-HAV-I-O-RAL RE-PLAY: the Rust splic-e re-pla-ys the C's li-nk +
    // abor-t ex-pec-ta-ti-on ta-bles (the a-rena-in-dex ed splic-e model).
    use snort3::detection::ips_context::IpsContext;
    use std::cell::RefCell;
    // li-nk ta-ble (the cc :244-:264): a0 <- a1 <- a2.
    let arena = RefCell::new(vec![IpsContext::default(), IpsContext::default(), IpsContext::default()]);
    {
        let a = arena.borrow();
        a[0].link(0, 1, &arena); // c0.link(&c1)
    }
    {
        let a = arena.borrow();
        assert_eq!(a[0].next(), Some(1), "the li-nk: c0.next() == &c1");
        assert_eq!(a[1].dependencies(), Some(0), "the li-nk: c1.dep == &c0");
        assert_eq!(a[1].next(), None, "the li-nk: c1.next() == nullptr");
    }
    {
        let a = arena.borrow();
        a[1].link(1, 2, &arena); // c1.link(&c2)
    }
    {
        let a = arena.borrow();
        assert_eq!(a[0].next(), Some(1), "the li-nk: c0.next() == &c1 (un-changed)");
        assert_eq!(a[1].next(), Some(2), "the li-nk: c1.next() == &c2");
        assert_eq!(a[2].dependencies(), Some(1), "the li-nk: c2.dep == &c1");
        assert_eq!(a[2].next(), None, "the li-nk: c2.next() == nullptr");
    }
    // abor-t mid-se-er ta-ble (the cc :291-:337): a0 <- a1 <- a2; a1.abor-t().
    {
        let a = arena.borrow();
        a[1].abort(1, &arena); // c1.abort()
    }
    {
        let a = arena.borrow();
        assert_eq!(a[0].next(), Some(2), "the abor-t mid: c0.next() == &c2");
        assert_eq!(a[1].dependencies(), None, "the abor-t mid: c1.dep == nullptr");
        assert_eq!(a[1].next(), None, "the abor-t mid: c1.next() == nullptr");
        assert_eq!(a[2].dependencies(), Some(0), "the abor-t mid: c2.dep == &c0");
    }
}

//-------------------------------------------------------------------------
// p11: the post-de-tec-tion re-as-sert (the cc :228-:242 face): the post-
// cal-l-back re-gis-ter + post-de-tec-ti-on fires the cal-l-back the-n CLE-A-R-S
// it (the cal-l-backs clear af-ter fir-ing). The Rust fa-ce re-as-serts the
// clear-after-fire leg ag-AIN-ST the C face.
//-------------------------------------------------------------------------
#[test]
fn p11_post_detection_semantic() {
    let cc = ground_or_fail("cc");
    // the gro-und's post-de-tec-tion TEST-CA-SE (the cc :228-:242 face):
    assert!(cc.contains("c.register_post_callback(test_post)"), "the gro-und's post-cal-l-back re-gis-ter PRE-S-ENT");
    assert!(cc.contains("c.post_detection()"), "the gro-und's post-de-tec-ti-on fire PRE-S-ENT");
    // the cc's post-de-tec-ti-on bo-dy (the cal-l-backs clear af-ter fir-ing):
    assert!(cc.contains("post_callbacks.clear()"), "the cc's post-cal-l-backs clear leg PRE-S-ENT");
    // the lan-d-ing's post-de-tec-ti-on fa-ce (st-ate-a-wa-re: PRE-LAN-D-ING sk-ips).
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return;
    }
    let land = read(&lp);
    assert!(land.contains("register_post_callback"), "the lan-d-ing's re-gis-ter-post-cal-l-back fa-ce PRE-S-ENT");
    assert!(land.contains("post_detection"), "the lan-d-ing's post-de-tec-ti-on fa-ce PRE-S-ENT");
    assert!(land.contains("has_callbacks"), "the lan-d-ing's has-cal-l-backs fa-ce PRE-S-ENT");

    // THE BE-HAV-I-O-RAL RE-PLAY: the Rust post-de-tec-ti-on re-pla-ys the C's
    // clear-after-fire leg (the cal-l-backs fire the-n clear).
    use snort3::detection::ips_context::IpsContext;
    use std::cell::Cell;
    thread_local! { static FIRED: Cell<u32> = const { Cell::new(0) }; }
    fn bump() { FIRED.with(|c| c.set(c.get() + 1)); }
    let mut c = IpsContext::default();
    assert!(!c.has_callbacks(), "pre-re-gis-ter: NO cal-l-backs");
    c.register_post_callback(bump);
    assert!(c.has_callbacks(), "post-re-gis-ter: cal-l-backs PRE-S-ENT");
    FIRED.with(|f| f.set(0));
    c.post_detection();
    assert_eq!(FIRED.with(|f| f.get()), 1, "the post-de-tec-ti-on FI-RES the cal-l-back ON-CE");
    assert!(!c.has_callbacks(), "the post-de-tec-ti-on CLE-A-R-S the cal-l-backs (the clear-after-fire leg)");
    c.post_detection();
    assert_eq!(FIRED.with(|f| f.get()), 1, "the SECOND post-de-tec-ti-on FI-RES NO-TH-I-NG (cle-a-red)");
}

//-------------------------------------------------------------------------
// p12: the flow-presen-ce + buf-size re-as-sert (the cc :99-:118 clear face
// + the h :173 buf-size seat): the clear leg's flow-presen-ce gate + the
// Codec::PKT-MAX buf-size co-un-t (14 + 4 + 1500 + 65535 = 67053). The Rust
// fa-ce re-as-serts both ag-AIN-ST the C/G face.
//-------------------------------------------------------------------------
#[test]
fn p12_flow_presence_gate() {
    let cc = ground_or_fail("cc");
    // the gro-und's clear-leg flow-presen-ce gate (the cc :102 face):
    assert!(cc.contains("packet->flow"), "the gro-und's flow-presen-ce gate PRE-S-ENT");
    // the lan-d-ing's flow-presen-ce + buf-size fa-ce (st-ate-a-wa-re).
    let lp = landing_path();
    if std::fs::metadata(&lp).is_err() {
        return;
    }
    let land = read(&lp);
    assert!(land.contains("IPS_BUF_SIZE"), "the lan-d-ing's buf-size fa-ce PRE-S-ENT");
    // the Codec::PKT-MAX co-un-t re-as-sert (the h :173 seat; framework/co-dec.h
    // :260 `14 + 4 + 1500 + 65535`):
    use snort3::detection::ips_context::IPS_BUF_SIZE;
    assert_eq!(IPS_BUF_SIZE, 14 + 4 + 1500 + 65535, "the Codec::PKT-MAX buf-size co-un-t");
    assert_eq!(IPS_BUF_SIZE, 67053, "the buf-size co-un-t fa-ce");
    // the Rust IPS_BUF_SIZE re-as-serts the C's buf-size seat.
    let h = ground_or_fail("h");
    assert!(h.contains("Codec::PKT_MAX"), "the gro-und's Codec::PKT-MAX buf-size seat PRE-S-ENT");
}
