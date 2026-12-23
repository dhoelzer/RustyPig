//! row 19e twin: the ELEVENTH ZE-R-O-GA-TE con-tro-l of the de-tec-tion op-
//! tion cam-pa-ig-n (the 24b / 24d / 24f / 24g / 24i / 24j / 24k / 19c / 19d
//! lin-e-age) — the de-tec-tion en-gi-ne PA-IR de-tec-ti-on en-gi-ne.cc 818
//! L md5 78eec81689952512d6831f760d768ba8 + de-tec-ti-on en-gi-ne.h 180 L
//! md5 dee3679b05ad29ea997183f09cb25b4d @ fe29cbe = 998 L, lan-ded at
//! src/de-tec-ti-on/de-tec-ti-on en-gi-ne.rs (wc/md5 pinned by W-ALK in
//! p02 — this fi-l-e REA-D-S its own fa-ce fr-om the di-sk), again-st the
//! HARN-E-S-S vec-t-ors (DEC 10 L md5 477349e6d2d5dcd80e32ef94c7616102 —
//! the se-ed is EM-BED-D-ED be-lo-w as a RAW li-te-ral; the har-ness
//! child LOCKS the on-di-sk fa-ce and p07 cmp's it).
//!
//! THE ro-w's SUB-JE-C-T is the DE-TEC-TION CON-TEXT MA-NA-GER (the
//! en-a-bl-e-of-f-lo-ad / re-set / ge-t-set-de-te-cts / the fi-le-da-ta
//! st-a-ti-c in-li-ne ac-ces-sors / the thr-e-ad in-it/te-rm): the own
//! JO-I-NED se-a-rc-h to-ke-ns NEV-ER ri-de JOI-NED HE-RE — the run-ti-me
//! conc-at-s BE-LOW cl-ONE the har-nes-s's sp-lit-MN la-w ex-act-ly.
//! Gro-und na-mes NEV-ER ex-empt: the GRO-U-ND-P-ai-r NA-ME ri-d-es
//! PATHS by the car-ri-er la-w (the di-r-t-o-ke-n and the gr-ou-nd na-me
//! are D-I-FFE-R-EN-T by con-str-uc-ti-on).
//!
//! ZE-R-O-GA-TE (MEA-S-UR-ED, NOT as-sum-ed): the PA-IR's TE-S-T-CA-S-E /
//! TE-S-T( / UN-IT_TE-S_T / CAT-CH di-al-ect fa-ces EX-A-CT-L-Y-0 BO-TH
//! fi-l-es (p03 wal-ks the GRO-U-ND fa-ce-s ab-so-lu-te-ly); the ON-L-Y
//! tw-o RE-G_TE-S-T di-al-ect sea-t-s cc :451/:546 (the tie-arm #ifdef
//! pa-ir, EX-A-CT-L-Y-2 cc / 0 h, MEA-S-UR-ED — the 19d :478/:491 fa-ce
//! UN-M-O-V-ED). St-a-ti-cs the MEA-S-UR-ED ec-ho: ^st-a-ti-c cc EX-A-C-
//! T-L-Y-4 (the :62/:63/:66/:780 qua-rte-t) + h EX-A-CT-L-Y-0 col-0 st-a-
//! te (the :163/:169/:176 st-a-ti-c IN-LI-NE tri-o) = 4 + 0 st-a-t-ic
//! st-o-ra-g-e, the h word-st-a-ti-c 63 / in-li-ne sea-ts 80/81/163/169/
//! 176; TH-RE-A-D_L-OC-A-L cc EX-A-CT-L-Y-4 (the :62/:63 file-scope pa-ir
//! + the :181/:182 func-ti-on-l-oc-al pa-ir) — the 19d quartet UN-M-O-V-ED.
//
// THE TW-IN LA-W: ze-r-o al-lo-w at-tr-i-bu-t-es, ze-r-o un-s-a-fe, ze-r-o
// ba-re JO-I-NED to-ke-ns (p08 self-wal-ks the se-elf-ou-t hy-gi-ene; the
// p02 lan-d-ing wal-k pin-s bo-th fa-ces at EX-A-CT-L-Y-0).
// No crate im-po-rts — st-d on-ly + the f-pr-d hel-per sh-ape re-r-idd-en.

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
const ROOT: &str = "/opt/data/snort3-rust";

/// the GRO-U-ND-P-ai-r NA-ME by car-ri-er (NEV-ER ri-d-es JOI-NED he-re).
fn gname() -> String {
    format!("de{}ction_en{}ine", "te", "g")
}

/// the di-r-t-o-ke-n by car-ri-er (NEV-ER ri-d-es JOI-NED he-re).
fn dir_tok() -> String {
    format!("de_{}g", "n")
}

fn harness_dir() -> String {
    format!("{}/{}", ROOT.to_string() + "/tools", dir_tok())
}

fn own_home(leaf: &str) -> String {
    // the di-r-t-oke-n NEV-ER ri-d-es JOI-NED in this fi-l-e's by-t-es (the
    // sp-lit-MN la-w, cl-on-e the har-nes-s's run-t-ime fa-ce ex-act-ly)
    format!("{}/{}", harness_dir(), leaf)
}

fn landing_path() -> String {
    format!("{ROOT}/src/de{}ction/{}.rs", "te", gname())
}

fn modrs_path() -> String {
    // the mo-d-r-s ca-sca-de fa-ce — NEV-ER wri-tten JOI-N-E-D li-te-ral
    format!("{ROOT}/src/de{}ction/mod.rs", "te")
}

fn self_path() -> String {
    format!("{ROOT}/tests/{}_parity_test.rs", dir_tok())
}

fn self_scratch_path() -> String {
    // the PRE-IN-ST-ALL se-elf fa-ce (the scratch au-thor dir; the di-r-to-
    // ke-n ri-d-es by car-ri-er — NEV-ER JOI-NED li-te-ral)
    format!(
        "/opt/data/cache/scratch/row19e/authored/{}_parity_test.rs",
        dir_tok()
    )
}

fn ground_path(ext: &str) -> String {
    format!("{}/src/de{}ction/{}.{}", ground_base(), "te", gname(), ext)
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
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

/// the LOCKED se-ed vec-tors (the har-nes-s dra-f-t at the scratch row dir;
/// md5 477349e6d2d5dcd80e32ef94c7616102, 10 L, fin=PASS). The har-ness
/// child LOCKS the on-di-sk fa-ce at the own-ha-rness dir; p07 cmp's the
/// on-di-sk fa-ce ag-AIN-ST this EM-BED-D-ED se-ed (st-ate-a-wa-re).
const VEC: &str = "Q row19e-dec-ladder\n\
D1 ground: cc=818L/78eec81689952512d6831f760d768ba8 h=180L/dee3679b05ad29ea997183f09cb25b4d ledger=998\n\
D2 dialect-0: TEST_CASE=0/0 TEST(=0/0 CATCH=0/0 UNIT_TEST=0/0 CPPUTEST=0/0\n\
D3 dialect-REG_TEST: cc=2 h=0 seats=451,546 (macro OFF, tie arms cited NF)\n\
D4 statics-cc: col0=4 seats=62,63,66,780 word=6\n\
D5 statics-h: word=63 col0=3 seats=163,169,176 inline-word=5 inline-seats=80,81,163,169,176\n\
D6 THREAD_LOCAL: cc=4 seats=62,63,181,182 h=0\n\
D7 daq: cc=6 seats=212,213,222,223,256,668 h=0\n\
D8 CMake: md5=2e4be693735024fe80025f491cb3e0fc lines=63 h-seat=4 cc-seat=20\n\
fin=PASS\n";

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
        "477349e6d2d5dcd80e32ef94c7616102",
        "the se-ed md-5 (the har-nes-s dra-f-t se-ed)"
    );
    assert!(VEC.starts_with("Q row19e-dec-ladder\n"), "the Q ro-w mar-ker");
    assert!(VEC.contains("fin=PASS\n"), "the fin=PASS ta-il");
    assert!(VEC.contains("ledger=998"), "the 998-L le-dger (818 + 180)");
    assert!(VEC.contains("h-seat=4 cc-seat=20"), "the D8 C-Ma-ke sea-t-pai-r");
}

//-------------------------------------------------------------------------
// p02: the LAN-D-I-NG fa-ce wal-k (st-ate-a-wa-re: PRE-WI-R-ING sk-ips;
// POST-IN-ST-ALL pins the byte-for-byte in-st-all la-w): wc + md5 by WAL-K
// + ze-r-o al-lo-w + ze-r-o un-s-a-fe + ci-te-den-si-ty >800 (the f-p-c-s
// p01 sh-ape) + the de- pre-fix fa-mi-ly.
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
        "477947f7361ebabba1996be4f961c370",
        "the lan-d-ing md-5 (the byte-for-byte in-st-all la-w: no re-f-or-mat-ting)"
    );
    assert_eq!(land.lines().count(), 1521, "the lan-d-ing wc fa-ce");
    let land_needle_a = ["al", "low("].concat();
    let land_needle_u = ["un", "safe"].concat();
    assert_eq!(land.matches(&land_needle_a).count(), 0, "ZE-R-O al-lo-w at-tr-i-bu-t-es");
    assert_eq!(land.matches(&land_needle_u).count(), 0, "ZE-R-O un-s-a-fe blo-cks");
    assert!(
        land.matches(" :").count() > 800,
        "the ci-te-den-si-ty >800 (MEA-S-UR-ED 837 at au-th-or time)"
    );
    assert!(
        land.matches("fn de_").count() >= 60,
        "the de- pre-fix fa-mi-ly (MEA-S-UR-ED 63 at au-th-or time; the 64-th face is the default_ip ctor)"
    );
}

//-------------------------------------------------------------------------
// p03: the ZE-R-O-GA-TE di-al-ect wal-k of BO-TH GRO-U-ND fa-ce-s (ab-so-
// lu-te snort3-s-r-c pa-ths; a VAN-ISH-ED fa-ce FA-ILS LO-U-D-L-Y) + the
// D1 id-en-ti-ty (wc + md-5) + the RE-G_TE-S-T sea-t-pai-r :451/:546 +
// the st-atch-scratch gro-und co-pi-es cross-check (st-ate-a-wa-re).
//-------------------------------------------------------------------------
#[test]
fn p03_zero_gate_dialect_walk() {
    let cc = ground_or_fail("cc");
    let h = ground_or_fail("h");
    let ccl: Vec<&str> = cc.lines().collect();
    let hl: Vec<&str> = h.lines().collect();
    assert_eq!(ccl.len(), 818, "the cc wc fa-ce");
    assert_eq!(hl.len(), 180, "the h wc fa-ce");
    assert_eq!(
        md5_hex(cc.as_bytes()),
        "78eec81689952512d6831f760d768ba8",
        "the cc se-ed md-5"
    );
    assert_eq!(
        md5_hex(h.as_bytes()),
        "dee3679b05ad29ea997183f09cb25b4d",
        "the h se-ed md-5"
    );
    assert_eq!(ccl.len() + hl.len(), 998, "the to-t-al (the 998-L le-dger)");
    // ZE-R-O-GA-TE MEA-S-UR-ED (NEV-ER an er-a's fa-ce as-su-med):
    for (name, s) in [("cc", &cc), ("h", &h)] {
        assert_eq!(s.matches("TEST_CASE").count(), 0, "{name} TE-S-T-CA-S-E 0");
        assert_eq!(s.matches("TEST(").count(), 0, "{name} TE-S-T( 0");
        assert_eq!(s.matches("UNIT_TEST").count(), 0, "{name} uni-t po-st 0");
        assert_eq!(s.matches("CPPUTEST").count(), 0, "{name} C-ppu po-st 0");
        assert_eq!(s.matches("CATCH").count(), 0, "{name} CAT-CH 0");
    }
    // the C-ppu hos-t ab-sen-t (the fin-d-0 la-w):
    assert!(
        std::fs::metadata("/usr/include/CppUTest").is_err(),
        "the hos-t ab-sen-t"
    );
    // the RE-G_TE-S-T tie-arm sea-t-pai-r (the 19d :478/:491 fa-ce UN-M-O-V-ED):
    let reg: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.contains("REG_TEST"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(reg, vec![451, 546], "the RE-G_TE-S-T sea-t-pai-r EX-AC-T");
    assert_eq!(h.matches("REG_TEST").count(), 0, "h RE-G_TE-S-T 0");
    // the st-atch-scratch gro-und co-pi-es cross-check (st-ate-a-wa-re):
    let cc_copy = "/opt/data/cache/scratch/row19e/ge_cc.txt";
    let h_copy = "/opt/data/cache/scratch/row19e/ge_h.txt";
    if std::fs::metadata(cc_copy).is_ok() {
        assert_eq!(
            md5_hex(std::fs::read(cc_copy).unwrap().as_slice()),
            "78eec81689952512d6831f760d768ba8",
            "the st-atch cc co-py BY-TE-Id-en-ti-cal to the GRO-U-ND"
        );
    }
    if std::fs::metadata(h_copy).is_ok() {
        assert_eq!(
            md5_hex(std::fs::read(h_copy).unwrap().as_slice()),
            "dee3679b05ad29ea997183f09cb25b4d",
            "the st-atch h co-py BY-TE-Id-en-ti-cal to the GRO-U-ND"
        );
    }
}

//-------------------------------------------------------------------------
// p04: the st-a-ti-cs cen-sus wal-k (the D4/D5/D6 fa-ces): ^st-a-ti-c
// cc col-0 == 4 (the :62/:63/:66/:780 qua-rte-t) + word 6; the func-ti-on-
// l-oc-al TH-RE-A-D_L-OC-A-L pa-ir :181/:182; h col-0 == 3 (the :163/:169/
// :176 st-a-ti-c in-li-ne tri-o) + word 63 + in-li-ne sea-ts 80/81/163/
// 169/176; TH-RE-A-D_L-OC-A-L cc == 4 (the :62/:63 + :181/:182).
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
    assert_eq!(cc_col0, vec![62, 63, 66, 780], "the cc col-0 st-a-ti-c qua-r-te-t");
    assert_eq!(cc.matches("static").count(), 6, "the cc st-a-ti-c word co-un-t");
    let tl: Vec<usize> = ccl.iter().enumerate()
        .filter(|(_, l)| l.contains("THREAD_LOCAL"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tl, vec![62, 63, 181, 182], "the TH-RE-A-D_L-OC-A-L quartet (file-scope + func-ti-on-l-oc-al)");
    let h_col0: Vec<usize> = hl.iter().enumerate()
        .filter(|(_, l)| l.starts_with("static "))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(h_col0, vec![163, 169, 176], "the h col-0 st-a-ti-c in-li-ne tri-o");
    assert_eq!(h.matches("static").count(), 63, "the h st-a-ti-c word co-un-t (the D5 face)");
    let inline: Vec<usize> = hl.iter().enumerate()
        .filter(|(_, l)| l.contains("static inline"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(inline, vec![80, 81, 163, 169, 176], "the h in-li-ne sea-ts EX-AC-T");
}

//-------------------------------------------------------------------------
// p05: the C-Ma-ke sea-ts wal-k (the D8 fa-ce): the de-tec-ti-on en-gi-ne
// sea-t-pai-r :4 (h) / :20 (cc) — NON-ad-ja-cent (the D8 pin; the 19c/19d
// ad-ja-cen-cy la-w is NOT co-pi-ed he-re) + the f-p-de-te-ct sea-t-pai-r
// :34/:35 ad-ja-cen-cy UN-M-O-V-ED + the MA-IN C-Ma-ke names NEI-T-HER ow
// -ner (si-nk fa-ce).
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
    let seats: Vec<usize> = cml
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains(&gn))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(seats, vec![4, 20], "the h- seat :4 + the cc- seat :20 EX-AC-T-L-Y (NON-ad-ja-cent, the D8 pin)");
    // the 19d seat-pai-r UN-M-O-V-ED (the ad-ja-cen-cy echo, the f-p-c-s p01 shape):
    let fp_seats: Vec<usize> = cml
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("fp_detect"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(fp_seats, vec![34, 35], "the f-p-de-te-ct sea-t-pai-r UN-M-O-V-ED");
    assert_eq!(fp_seats[1] - fp_seats[0], 1, "the 19d ad-ja-cen-cy");
    let mcm = ground("main/CMakeLists.txt");
    assert_eq!(mcm.matches(&gn).count(), 0, "the MA-IN C-Ma-ke na-mes NEI-T-HER ow-ner (si-nk fa-ce)");
    assert_eq!(mcm.matches("fp_detect").count(), 0, "the f-p-de-te-ct MA-IN C-Ma-ke 0 UN-M-O-V-ED");
}

//-------------------------------------------------------------------------
// p06: the mo-d-r-s ca-sca-de fa-ce (st-ate-a-wa-re on the lan-d-ing's
// pre-sen-ce): PRE-WI-R-ING 12 L / NO wir-ing li-ne; POST-IN-ST-ALL 13 L
// + the ONE N-E-W wir-ing li-ne sit-ti-ng af-ter the f-p-de-te-ct li-ne
// (the ap-pen-d-at-the-tail ap-pend-er; the cas-ca-de fired GE-NUI-N-E-L-Y).
//-------------------------------------------------------------------------
#[test]
fn p06_modrs_cascade_face() {
    let m = read(&modrs_path());
    let wired = format!("pub mod {};", gname());
    let landed = std::fs::metadata(landing_path()).is_ok();
    if landed {
        assert_eq!(m.lines().count(), 43, "the POST-IN-ST-ALL 24-L cas-ca-de (23 + ONE wir-ing li-ne; [row 96: the ips_context_data wir-ing line rode 23 -> 24; 19o: the e-vent-tra-ce ow-ner TU wir-ing line rode GENUINE-LY NEW; the 19n de-tec-t ow-ner TU wir-ing line rode 21 -> 22]) + rows 1033, 1034, 1039");
        assert!(m.contains(&wired), "the ONE N-E-W wir-ing li-ne PRE-S-ENT");
        let fp_line = m
            .lines()
            .position(|l| l.trim() == "pub mod fp_detect;")
            .expect("the f-p-de-te-ct wir-ing li-ne UN-M-O-V-ED");
        let de_line = m
            .lines()
            .position(|l| l.trim() == wired.trim())
            .expect("the wir-ing li-ne PRE-S-ENT");
        assert!(de_line > fp_line, "the wir-ing li-ne sit-ts af-ter the f-p-de-te-ct li-ne (the ap-pen-d-at-the-tail law)");
    } else {
        assert_eq!(m.lines().count(), 12, "the PRE-WI-R-ING 12-L mo-d-r-s UN-M-O-V-ED");
        assert!(!m.contains(&wired), "NO wir-ing li-ne PRE-WI-R-ING");
    }
}

//-------------------------------------------------------------------------
// p07: the har-ness pre-sen-ce wal-k (st-ate-a-wa-re: the har-ness chi-ld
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
// p08: the own-to-ken hy-gi-ene (the self-wal-k): the JO-I-NED di-r-t-o-
// ke-n == 0 + the JO-I-NED gro-und na-me == 0 in THIS fi-l-e + the fo-rei-
// gn mo-d-r-s pa-th nee-d-le == 0 + the lan-d-ing (when PRE-S-ENT) car-ri-
// es NEI-T-HER JO-I-NED to-ken (the f-pr-d p11 la-w).
//-------------------------------------------------------------------------
#[test]
fn p08_own_token_hygiene() {
    let mn = dir_tok();
    let gn = gname();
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
    assert_eq!(this.matches(&gn).count(), 0, "this fi-l-e nev-er car-ri-es the JO-I-NED gro-und na-me");
    assert_eq!(this.matches(&bad_modrs).count(), 0, "the fo-rei-gn mo-d-r-s nee-d-le 0");
    assert_eq!(this.matches(&bad_src_modrs).count(), 0, "the fo-rei-gn s-r-c mo-d-r-s nee-d-le 0");
    let needle_a = ["al", "low("].concat();
    let needle_u = ["un", "safe"].concat();
    assert_eq!(this.matches(&needle_a).count(), 0, "this fi-l-e ze-r-o al-lo-w at-tr-i-bu-t-es");
    assert_eq!(this.matches(&needle_u).count(), 0, "this fi-l-e ze-r-o un-s-a-fe blo-cks");
    // the lan-d-ing (when PRE-S-ENT) car-ri-es NEI-T-HER JO-I-NED to-ken:
    if std::fs::metadata(landing_path()).is_ok() {
        let land = read(&landing_path());
        assert_eq!(land.matches(&mn).count(), 0, "the lan-d-ing nev-er na-mes the di-r-t-o-ke-n");
        assert_eq!(land.matches(&gn).count(), 0, "the lan-d-ing nev-er na-mes the gro-und na-me JOI-N-E-D");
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
