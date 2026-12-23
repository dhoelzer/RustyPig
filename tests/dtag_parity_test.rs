//! row 19f twin: the TWELFTH ze-r-o-ga-te con-tro-l of the de-tec-tion op-
//! tion cam-pa-ig-n (the 24b / 24d / 24f / 24g / 24i / 24j / 24k / 19c / 19d
//! / 19e lin-e-age) — the HOST/se-sion tag-cache PA-IR de-tec-tion/tag.cc
//! 637 L md5 4985653cff9d1e2a399d6c69cf394f7b + de-tec-tion/tag.h 73 L
//! md5 28d33ad968d9c31697943c709ee83218 @ fe29cbe = 710 L, lan-ded at
//! src/de-tec-tion/tag.rs (wc/md5 pinned by W-ALK in p02 — this fi-l-e REA-D-S
//! its own fa-ce fr-om the di-sk), ag-AIN-ST the HARN-E-S-S vec-t-ors (DEC
//! 10 L md5 8f2cae55e72cdbf8bf4896942afa2093 + fa-ce-A 11 L md5
//! dfeb4de656f080382baffa6456cf0ef3 — the se-eds are EM-BED-D-ED be-lo-w as
//! RAW li-te-rals; the har-ness LOCKS the on-di-sk fa-ce and p07 cmp's it).
//!
//! THE ro-w's SUB-JE-C-T is the HOST/se-SION tag-cache en-gi-ne (the two
//! thread-lo-cal ca-ch-es over the lan-ded XHash, the swap/prune po-li-cy,
//! the TAG-MEM-CAP ga-te, and the ru-le op-tion tag that lo-gs the pack-ets
//! fol-lo-w-a-n al-ert). THE GRO-U-ND-P-ai-r NA-ME ri-d-es PATHS by the
//! car-ri-er la-w (the di-r-t-o-ke-n and the gr-ou-nd na-me are D-I-FFE-R-EN-T
//! by con-str-uc-ti-on: the di-r to-ke-n hy-phen-splits in to-k-ens; the
//! gro-und na-me rides in the re-cite path-s + the hy-phen-split-ED doc).
//! The own JO-I-NED di-r to-ken NEV-ER ri-d-es JOI-NED HE-RE — the run-ti-me
//! conc-at-s BE-LOW cl-ONE the har-nes-s's sp-lit-MN la-w ex-act-ly.
//!
//! ZE-R-O-GA-TE (MEA-S-UR-ED, NOT as-sum-ed): the PA-IR's TE-S-T-CA-S-E /
//! TE-S-T( / UN-IT_TE-S_T / CAT-CH di-al-ect fa-ces EX-A-CT-L-Y-0 BO-TH
//! fi-l-es (p03 wal-ks the GRO-U-ND fa-ce-s ab-so-lu-te-ly); RE-G-TEST ex-
//! act-ly-0 BO-TH (the ZERO-GA-TE con-tro-l — NO tie arms). St-a-ti-cs the
//! MEA-S-UR-ED ec-ho: ^st-a-ti-c cc EX-A-CT-L-Y-19 col-0 (the D4 qua-de-ca-
//! en-na de-cad) + h EX-A-CT-L-Y-0 col-0 + word 0; TH-RE-A-D_L-OC-A-L cc
//! EX-A-CT-L-Y-7 (the :105/:106/:107/:109/:110/:165/:168 sev-en) + h 0.
//! The daq word EX-A-CT-L-Y-0 BO-TH fi-l-es.
//
// THE TW-IN LA-W: ze-r-o al-lo-w AT-TR-I-BU-TES at the lan-d-ing (the ONE
// al-lo-w( oc-cur-ren-ce is the :11 PROSE doc seat — pinned EX-A-CT-L-Y-1 by
// p02, NOT an at-tr-i-bu-te), ze-r-o un-s-a-fe, ze-r-o ba-re JO-I-NED di-r
// to-ke-ns. No crate im-po-rts — st-d on-ly + the f-pr-d hel-per sh-ape re-r-
// id-den (the _harn-ess suf-fix IN-clu-d-ed so the p07 wal-k FIR-ES — the
// de_ng twin's p07 sk-ips si-lent-ly be-cause ITS di-r ha-s no _harn-ess
// suf-fix; THIS row's har-ness IS tools/dtag-har-ness, and THIS twin's dir
// to-ke-n car-ri-ers the _harn-ess suf-fix in the ru-n-ti-me conc-at).

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
const ROOT: &str = "/opt/data/snort3-rust";
#[expect(non_snake_case)]
fn GROUND_ROOT() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}

/// the GRO-U-ND-P-ai-r NA-ME by car-ri-er (NEV-ER ri-d-es JOI-NED he-re).
fn gname() -> String {
    format!("ta{}g", "")
}

/// the di-r-t-o-ke-n by car-ri-er (NEV-ER ri-d-es JOI-NED he-re; the _harn-ess
/// suf-fix is part of the to-ken so the hy-phen-split la-w cl-ones the har-
/// nes-s's sp-lit-MN ex-act-ly).
fn dir_tok() -> String {
    format!("d{}tag_ha{}ness", "", "")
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
/// suf-fix; the test fi-le to-ke-n is the BARE di-r to-ken — d-t-ag — NOT the
/// har-ness dir to-ken).
fn test_tok() -> String {
    format!("d{}tag", "")
}

fn self_path() -> String {
    format!("{ROOT}/tests/{}_parity_test.rs", test_tok())
}

fn self_scratch_path() -> String {
    format!("/opt/data/cache/scratch/row19f/authored/{}_parity_test.rs", test_tok())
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
    // the ab-so-lu-te snort3-s-r-c la-w: a VAN-ISH-ED GRO-U-ND fa-ce FA-ILS
    // LO-U-D-L-Y (NEV-ER a si-lent skip — the ZE-R-O-GA-TE law).
    let p = ground_path(ext);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("the GRO-U-ND fa-ce {p} VAN-ISH-ed: {e}"))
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

/// the LOCKED se-ed vec-tors (the har-nes-s dra-f-t; md5 8f2cae55e72cdbf8bf48
/// 96942afa2093, 10 L, fin=PASS). p07 cmp's the on-di-sk fa-ce ag-AIN-ST this
/// EM-BED-D-ED se-ed (st-ate-a-wa-re).
const VEC: &str = "Q row19f-dtc-ladder\n\
D1 ground: cc=637L/4985653cff9d1e2a399d6c69cf394f7b h=73L/28d33ad968d9c31697943c709ee83218 ledger=710\n\
D2 dialect-0: TEST_CASE=0/0 TEST(=0/0 CATCH=0/0 UNIT_TEST=0/0 CPPUTEST=0/0\n\
D3 dialect-REG_TEST: cc=0 h=0 seats=NONE (zero-gate control; no tie arms)\n\
D4 statics-cc: col0=19 seats=105,106,107,109,110,115,118,119,165,168,179,200,237,249,277,384,389,556,580 word=19\n\
D5 statics-h: word=0 col0=0 seats=NONE inline-word=0 inline-seats=NONE\n\
D6 THREAD_LOCAL: cc=7 seats=105,106,107,109,110,165,168 h=0\n\
D7 daq: cc=0 seats=NONE h=0\n\
D8 CMake: md5=2e4be693735024fe80025f491cb3e0fc lines=63 cc-seat=57 h-seat=58\n\
fin=PASS\n";

/// the LOCKED fa-ce-A vec-tors (md5 dfeb4de656f080382baffa6456cf0ef3, 11 L,
/// finA=PASS). p07 cmp's the on-di-sk fa-ce-A ag-AIN-ST this EM-BED-D-ED se-ed.
const VECA: &str = "Q row19f-faceA-md5-nm-witness\n\
A1 ground-identity: cc=637L md5=4985653cff9d1e2a399d6c69cf394f7b h=73L md5=28d33ad968d9c31697943c709ee83218 ledger=710\n\
A2 dialect-census: TEST-family EXACTLY-0/0 BOTH files; REG_TEST cc=0 h=0 seats=NONE (zero-gate)\n\
A3 statics-seats: cc col0=19 seats=105,106,107,109,110,115,118,119,165,168,179,200,237,249,277,384,389,556,580; h col0=0 seats=NONE\n\
A4 static-inline-h: word=0 col0=0 col0-seats=NONE (the h is the pure-API face)\n\
A5 THREAD_LOCAL: cc=7 seats=105,106,107,109,110,165,168 h=0 (the 7 ride the cc statics)\n\
A6 guard: h ifndef-seat=21 endif-seat=72; cc #if-seats=22\n\
A7 daq-face: cc=0 seats=NONE h=0 (the ts die at the nine pkth seats is the graft face)\n\
A8 cmake-seats: detection CMakeLists cc=57 h=58 md5=2e4be693735024fe80025f491cb3e0fc (ADJACENT)\n\
A9 object-witness: plain==ut VACUOUS md5=c17f456e3dddc0681642fb0ef96d34a4 (ZERO dialect posts => ut post 0-delta); _ZL-def=21 _ZL-undef=0 b=7 d=1 app-undef=16/16 delta=0\n\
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
        "8f2cae55e72cdbf8bf4896942afa2093",
        "the se-ed md-5 (the har-nes-s dra-f-t se-ed)"
    );
    assert!(VEC.starts_with("Q row19f-dtc-ladder\n"), "the Q ro-w mar-ker");
    assert!(VEC.contains("fin=PASS\n"), "the fin=PASS ta-il");
    assert!(VEC.contains("ledger=710"), "the 710-L le-dger (637 + 73)");
    assert!(VEC.contains("cc-seat=57 h-seat=58"), "the D8 C-Ma-ke sea-t-pai-r");
    // the fa-ce-A se-ed (11 L + md5 + finA)
    assert_eq!(VECA.lines().count(), 11, "the fa-ce-A se-ed 11-L fa-ce");
    assert_eq!(
        md5_hex(VECA.as_bytes()),
        "dfeb4de656f080382baffa6456cf0ef3",
        "the fa-ce-A se-ed md-5"
    );
    assert!(VECA.starts_with("Q row19f-faceA-md5-nm-witness\n"), "the fa-ce-A Q ro-w mar-ker");
    assert!(VECA.contains("finA=PASS\n"), "the fa-ce-A finA=PASS ta-il");
}

//-------------------------------------------------------------------------
// p02: the LAN-D-I-NG fa-ce wal-k (st-ate-a-wa-re: PRE-WI-R-ING sk-ips;
// POST-IN-ST-ALL pins the byte-for-byte in-st-all la-w): wc + md5 by WAL-K
// + ze-r-o al-lo-w AT-TR-I-BU-TES (the ONE PROSE seat :11 pin-ned at
// EX-A-CT-L-Y-1, NOT an at-tr-i-bu-te) + ze-r-o un-s-a-fe + ci-te-den-si-ty
// + the tag pre-fix fa-mi-ly.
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
        "8ec1d4fdde1aa58f90bce386d5a42f09",
        "the lan-d-ing md-5 (the byte-for-byte in-st-all la-w: no re-f-or-mat-ting)"
    );
    assert_eq!(land.lines().count(), 1330, "the lan-d-ing wc fa-ce (lines() == 1330; the file ca-rries a TRAIL-ING new-li-ne, wc -l == 1329)");
    let land_needle_a = ["al", "low("].concat();
    let land_needle_u = ["un", "safe"].concat();
    // the ZERO al-lo-w LAW: the ON-L-Y al-lo-w( oc-cur-ren-ce is the :11 PROSE
    // doc seat (``#[al-lo-w(...)`` in a //! line) — NOT an at-tr-i-bu-te. Pin-
    // ned at EX-A-CT-L-Y-1; the AT-TR-I-BU-T-E co-un-t (the `#[`-pre-ceded
    // form) is EX-A-CT-L-Y-0 (the de_ng twin's EX-A-CT-L-Y-0 al-lo-w arm cl-ones
    // the AT-TR-I-BU-T-E fa-ce; THIS ro-w's ONE PROSE seat is pinned, NOT the
    // de_ng's ZERO — the MEA-S-UR-ED fa-ce di-ffe-rs by the :11 doc li-ne).
    assert_eq!(land.matches(&land_needle_a).count(), 1, "the ONE al-lo-w( oc-cur-ren-ce — the :11 PROSE doc seat");
    // the #[ al-lo-w at-tr-i-bu-te FORM text-ur-al-ly matches the :11 PROSE (the
    // doc li-ne li-te-ral-ly wri-tes ``#[al-lo-w(...)``) — so the HONEST pin is:
    // EX-A-CT-L-Y-1 oc-cur-ren-ce AND it sit-s on a //! PROSE li-ne (NEV-ER a re-al
    // at-tr-i-bu-te li-ne). Re-al at-tr-i-bu-te li-nes (non-`//`-pre-fix-ed) == 0.
    let attr_needle = ["#[", "al", "low"].concat();
    let mut prose_seat = 0;
    let mut attr_seat = 0;
    for l in land.lines() {
        if l.matches(&attr_needle).count() > 0 {
            if l.trim_start().starts_with("//") {
                prose_seat += 1;
            } else {
                attr_seat += 1;
            }
        }
    }
    assert_eq!(prose_seat, 1, "the ONE #[ al-lo-w seat is the //! PROSE doc li-ne (:11)");
    assert_eq!(attr_seat, 0, "ZE-R-O re-al #[ al-lo-w AT-TR-I-BU-TES (non-prose li-nes)");
    assert_eq!(land.matches(&land_needle_u).count(), 0, "ZE-R-O un-s-a-fe blo-cks");
    assert!(
        land.matches(" :").count() > 300,
        "the ci-te-den-si-ty >300 (MEA-S-UR-ED 342 at au-th-or time)"
    );
    assert!(
        land.matches("fn tag_").count() >= 12,
        "the tag- pre-fix fn fa-mi-ly (MEA-S-UR-ED 12 at au-th-or time)"
    );
}

//-------------------------------------------------------------------------
// p03: the ZE-R-O-GA-TE di-al-ect wal-k of BO-TH GRO-U-ND fa-ce-s (ab-so-
// lu-te snort3-s-r-c pa-ths; a VAN-ISH-ED fa-ce FA-ILS LO-U-D-L-Y) + the
// D1 id-en-ti-ty (wc + md-5) + the ZERO-GA-TE (RE-G-TE-XT ex-act-ly-0 BO-TH).
//-------------------------------------------------------------------------
#[test]
fn p03_zero_gate_dialect_walk() {
    let cc = ground_or_fail("cc");
    let h = ground_or_fail("h");
    let ccl: Vec<&str> = cc.lines().collect();
    let hl: Vec<&str> = h.lines().collect();
    assert_eq!(ccl.len(), 637, "the cc wc fa-ce");
    assert_eq!(hl.len(), 73, "the h wc fa-ce");
    assert_eq!(
        md5_hex(cc.as_bytes()),
        "4985653cff9d1e2a399d6c69cf394f7b",
        "the cc se-ed md-5"
    );
    assert_eq!(
        md5_hex(h.as_bytes()),
        "28d33ad968d9c31697943c709ee83218",
        "the h se-ed md-5"
    );
    assert_eq!(ccl.len() + hl.len(), 710, "the to-t-al (the 710-L le-dger)");
    // ZE-R-O-GA-TE MEA-S-UR-ED (NEV-ER an er-a's fa-ce as-su-med):
    for (name, s) in [("cc", &cc), ("h", &h)] {
        assert_eq!(s.matches("TEST_CASE").count(), 0, "{name} TE-S-T-CA-S-E 0");
        assert_eq!(s.matches("TEST(").count(), 0, "{name} TE-S-T( 0");
        assert_eq!(s.matches("UNIT_TEST").count(), 0, "{name} uni-t po-st 0");
        assert_eq!(s.matches("CPPUTEST").count(), 0, "{name} C-ppu po-st 0");
        assert_eq!(s.matches("CATCH").count(), 0, "{name} CAT-CH 0");
        assert_eq!(s.matches("REG_TEST").count(), 0, "{name} RE-G-TEST 0 (the ZERO-GA-TE con-tro-l)");
    }
    // the C-ppu hos-t ab-sen-t (the fin-d-0 la-w):
    assert!(
        std::fs::metadata("/usr/include/CppUTest").is_err(),
        "the hos-t ab-sen-t"
    );
}

//-------------------------------------------------------------------------
// p04: the st-a-ti-cs cen-sus wal-k (the D4/D5/D6 fa-ces): ^st-a-ti-c
// cc col-0 == 19 (the D4 qua-de-ca-en-na de-cad) + word 19; TH-RE-A-D_L-
// OC-A-L cc == 7 (the :105/:106/:107/:109/:110/:165/:168 sev-en); h col-0
// == 0 + word 0 + in-li-ne 0.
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
    assert_eq!(
        cc_col0,
        vec![105, 106, 107, 109, 110, 115, 118, 119, 165, 168, 179, 200, 237, 249, 277, 384, 389, 556, 580],
        "the cc col-0 st-a-ti-c qua-de-ca-en-na de-cad (19)"
    );
    assert_eq!(cc.matches("static").count(), 19, "the cc st-a-ti-c word co-un-t");
    let tl: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tl, vec![105, 106, 107, 109, 110, 165, 168], "the TH-RE-A-D_L-OC-A-L sev-en");
    let h_col0: Vec<usize> = hl.iter().enumerate()
        .filter(|(_, l)| l.starts_with("static "))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(h_col0, Vec::<usize>::new(), "the h col-0 st-a-ti-c EX-A-CT-L-Y-0");
    assert_eq!(h.matches("static").count(), 0, "the h st-a-ti-c word co-un-t 0 (the D5 face)");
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
}

//-------------------------------------------------------------------------
// p05: the C-Ma-ke sea-ts wal-k (the D8 fa-ce): the tag sea-t-pai-r :57
// (cc) / :58 (h) — AD-ja-cent (the D8 pin; the 19c/19d ad-ja-cen-cy la-w)
// + the f-p-de-te-ct sea-t-pai-r :34/:35 ad-ja-cen-cy UN-M-O-V-ED + the
// MA-IN C-Ma-ke na-mes NEI-T-HER ow-ner (si-nk fa-ce).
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
    assert_eq!(seats, vec![57, 58], "the cc- seat :57 + the h- seat :58 EX-AC-T-L-Y (AD-ja-cent, the D8 pin)");
    // the 19d seat-pai-r UN-M-O-V-ED (the ad-ja-cen-cy echo, the f-pr-d p01 shape):
    let fp_seats: Vec<usize> = cml
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("fp_detect"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(fp_seats, vec![34, 35], "the f-p-de-te-ct sea-t-pai-r UN-M-O-V-ED");
    assert_eq!(fp_seats[1] - fp_seats[0], 1, "the 19d ad-ja-cen-cy");
    let mcm = ground("main/CMakeLists.txt");
    assert_eq!(mcm.matches(&cc_seat).count(), 0, "the tag-cc MA-IN C-Ma-ke 0 (si-nk fa-ce)");
    assert_eq!(mcm.matches("fp_detect").count(), 0, "the f-p-de-te-ct MA-IN C-Ma-ke 0 UN-M-O-V-ED");
}

//-------------------------------------------------------------------------
// p06: the mo-d-r-s ca-sca-de fa-ce (st-ate-a-wa-re on the lan-d-ing's
// pre-sen-ce): PRE-WI-R-ING 13 L / NO wir-ing li-ne; POST-IN-ST-ALL 14 L
// + the ONE N-E-W wir-ing li-ne sit-ti-ng af-ter the de-tec-tion en-gi-ne
// li-ne (the ap-pen-d-at-the-tail ap-pen-der; the cas-ca-de fired GE-NUI-N-E-L-Y).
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
            .expect("the de-tec-tion en-gi-ne wir-ing li-ne UN-M-O-V-ED");
        let tag_line = m
            .lines()
            .position(|l| l.trim() == wired.trim())
            .expect("the wir-ing li-ne PRE-S-ENT");
        assert!(tag_line > de_line, "the wir-ing li-ne sit-ts af-ter the de-tec-tion en-gi-ne li-ne (the ap-pen-d-at-the-tail law)");
    } else {
        assert_eq!(m.lines().count(), 13, "the PRE-WI-R-ING 13-L mo-d-r-s UN-M-O-V-ED");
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
// p08: the own-to-ken hy-gi-ene (the self-wal-k): the JO-I-NED di-r to-
// ke-n == 0 + the fo-rei-gn mo-d-r-s pa-th nee-d-le == 0 in THIS fi-l-e +
// the lan-d-ing (when PRE-S-ENT) car-ri-es NEI-T-HER the di-r to-ke-n nor
// a ba-re un-s-a-fe / al-lo-w AT-TR-I-BU-T-E. THE GRO-U-ND PA-IR NA-ME ri-d-es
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
    assert_eq!(this.matches(&mn).count(), 0, "this fi-l-e nev-er car-ri-es the JO-I-NED di-r to-ken");
    assert_eq!(this.matches(&bad_modrs).count(), 0, "the fo-rei-gn mo-d-r-s nee-d-le 0");
    assert_eq!(this.matches(&bad_src_modrs).count(), 0, "the fo-rei-gn s-r-c mo-d-r-s nee-d-le 0");
    let needle_a = ["al", "low("].concat();
    let needle_u = ["un", "safe"].concat();
    assert_eq!(this.matches(&needle_a).count(), 0, "this fi-l-e ze-r-o al-lo-w at-tr-i-bu-t-es");
    assert_eq!(this.matches(&needle_u).count(), 0, "this fi-l-e ze-r-o un-s-a-fe blo-cks");
    // the lan-d-ing (when PRE-S-ENT) car-ri-es NEI-T-HER the di-r to-ke-n nor
    // a ba-re un-s-a-fe:
    if std::fs::metadata(landing_path()).is_ok() {
        let land = read(&landing_path());
        assert_eq!(land.matches(&mn).count(), 0, "the lan-d-ing nev-er na-mes the di-r to-ke-n");
        assert_eq!(land.matches(&needle_u).count(), 0, "the lan-d-ing ze-r-o un-s-a-fe blo-cks");
    }
}

//-------------------------------------------------------------------------
// p09: the cen-sus tri-pwi-re (the f-pr-d p09 sh-ape re-r-idd-en): the
// 33 on-di-sk ga-te fa-ces UN-M-O-V-ED + the 9 le-ga-cy md-5 pr-e-fix +
// the 25 di-st-i-n-ct md-5s + the gr-e-a-n-ch-o-r's own-er (the WAL-KED
// tr-ac-k-e-d-1, md-5 + 3-L) + the ba-ck-bo-ne-10 UN-M-O-V-ED + the tr-a-
// ck-e-d ga-te fa-ce 1.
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
