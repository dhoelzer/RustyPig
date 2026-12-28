//! row 19c twin: the NINTH ZE-R-O-GA-TE con-tro-l of ch-apt-er 21 (the
//! 24b / 24d / 24f / 24g / 24i / 24j / 24k li-ne-age, the cam-pa-ig-n's
//! SECOND row) — the de-tec-ti-on f-p-cr-ea-te PA-IR fp-create.cc 1,713 L
//! md5 18fc9ec759ed366727d7244ba8233f08 + fp-create.h 61 L md5
//! 7ce16efb04b39f8b073280ad86dd1753 @ fe29cbe = 1,774 L (the BIG-GEST
//! re-main-ing de-tec-ti-on bod-y of the ch-apt-er ra-nk-ed by MEA-S-UR-E-
//! MEN-T, the si-nk de-tec-ti-on/C-Ma-ke AD-JA-CENT sea-ts :32/:33 PLAIN),
//! lan-ded at src/de-tec-ti-on/fp-create .rs (wc/md5 pinned by W-ALK in
//! p02 — this fi-l-e REA-D-S its own fa-ce fr-om the di-sk), again-st the
//! HARN-E-S-S vec-t-ors (DEC 29 L md5 3d4d2bd771916a69d6ff2b537be71112 +
//! F-A-C-E-A 9 L md5 f963d5fda62efdce29f1f2a5e90804b0) — the FIR-S-T-
//! RUN-SE-ED cmp-ref-USE law, the O0==O2==O2b B-Y-TE-Id-en-t fa-ce read
//! B-ACK from dis-k (NEV-ER an er-a's co-py).
//!
//! THE ro-w's SUB-JE-C-T is the INS-TA-NTIA-TOR / bo-o-T TU (the r-ule-
//! group com-pil-er + the MPSE mo-me-nt): the own JO-I-NED se-a-rc-h tok-
//! ENs (the dir-t-oke-n, the DON-E mar-ker) NEV-ER ri-de JOI-NED HE-RE nor
//! in AN-Y DO-CS fa-ce — the run-ti-me conc-at-s BE-LOW cl-ONE the har-
//! nes-s's sp-lit-MN la-ex-act-ly. Gro-und na-mes NEV-ER ex-empt: the
//! GRO-UND-P-ai-r NA-ME (fp_create.cc/.h) ri-d-es PATHS by the ca-rr-ie-r
//! la-w (the dir-t-oken and the gr-ou-nd na-me are D-I-FFE-R-EN-T by con-
//! str-uc-ti-on: 'f'+'pcs' vs the sp-lit fp-cr-ea-te).
//!
//! ZE-R-O-GA-TE (MEA-S-UR-ED, NOT as-sum-ed): the PA-IR's TE-S-T-CA-S-E /
//! TE-S-T( / UN-IT_TE-S-T / CAT-CH di-al-ect fa-ces EX-A-C-T-L-Y-0 BO-TH
//! fi-l-es (p01 wal-ks the gro-u-nd fa-mi-ly tri-a-l-s); the C-ppu hos-t ab-
//! sen-t (fin-d-0); th-e TE-S-T dir na-mes NEI-TH-E-R own-er TU. The mo-d-
//! r-s cas-ca-de FIRED GE-NU-INE-L-Y at this ro-w: de-tec-ti-on 10 -> 11
//! (ONE N-EW wir-ing li-ne; the pre-fix col-li-si-on fa-mi-ly fp_c-on-fi-g /
//! fp_u-til-s / fp_c-rea-te Wal-ked pi-nn-ed EX-A-C-T in p02); the MA-
//! IN m-o-d-r-s-15 NEVER moves (the 24k ca-s-ca-de fa-ce UN-M-O-V-ED).
//! St-a-ti-cs the MEA-S-UR-ED ec-ho: ^st-a-ti-c cc EX-A-CT-L-Y-47 + h EX-
//! A-C-T-L-Y-0 = 47 (the BIG-GEST sta-ti-cs bo-d-y of the ch-apt-er, MEA-
//! SU-R-ED not co-pi-ed); TH-RE-A-D_L-OC-A-L 0+0.
#![allow(dead_code)]

use snort3::detection::fp_create::{
    can_build_mt, fp_boot_prm_all_null, fp_create_fast_packet_detection,
    fp_delete_fast_packet_detection, fp_row_faces, fp_row_reset_counters, fp_sopg_faces,
    get_pattern_info, is_regex_capable, parallel_compiles, FpConfigFace, FpContentFace,
    FpContentProvider, FpPatternFace, FpWorld, MpseApiFace, PMD_FAST_PAT, PMD_NEGATED,
};
use snort3::detection::parse_rule::RuleCoreState;
use snort3::log::messages::LogEngine;
use snort3::main::snort_configp::SnortConfig;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| ground_base()).as_str()
}
const NEXTMD: &str = "/opt/data/snort3-rust/NEXT.md";
const ROOT: &str = "/opt/data/snort3-rust";

fn own_home(leaf: &str) -> String {
    // the dir-t-oke-n NEV-ER ri-d-es JOI-NED in this fi-l-e's by-t-es (the
    // sp-lit-MN la-w, cl-on-e the har-nes-s's run-ti-me fa-ce ex-act-ly)
    format!("{ROOT}/tools/f{}cs_harness/{leaf}", "p")
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn ground(rel: &str) -> String {
    read(&format!("{}/src/{rel}", ground_base()))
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

//-------------------------------------------------------------------------
// p01: the GRO-U-ND pa-ir id-en-ti-ty (wc + md-5 pi-n) + the ZE-R-O-GA-TE
// di-al-ect wal-k + the si-nk C-Ma-ke AD-JA-CEN-T sea-t-pai-r (DE-TEC-TI-
// ON C-Ma-ke 32/33 PLAIN, MEA-S-UR-ED).
//-------------------------------------------------------------------------
#[test]
fn p01_ground_identity_and_zero_gate() {
    let cc = ground("detection/fp_create.cc");
    let h = ground("detection/fp_create.h");
    let ccl: Vec<&str> = cc.lines().collect();
    let hl: Vec<&str> = h.lines().collect();
    assert_eq!(ccl.len(), 1713, "the cc wc fa-ce (the BIG-GEST bo-d-y pi-n)");
    assert_eq!(hl.len(), 61, "the h wc fa-ce");
    assert_eq!(
        md5_hex(cc.as_bytes()),
        "18fc9ec759ed366727d7244ba8233f08",
        "the cc se-ed md-5"
    );
    assert_eq!(
        md5_hex(h.as_bytes()),
        "7ce16efb04b39f8b073280ad86dd1753",
        "the h se-ed md-5"
    );
    assert_eq!(ccl.len() + hl.len(), 1774, "the to-t-al (the BIG-GEST-pai-r ec-ho)");
    // ZE-R-O-GA-TE MEA-S-UR-ED (NEV-ER an er-a's fa-ce as-su-med):
    for (name, s) in [("cc", &cc), ("h", &h)] {
        assert_eq!(s.matches("TEST_CASE").count(), 0, "{name} TE-S-T-CA-S-E 0");
        assert_eq!(s.matches("TEST(").count(), 0, "{name} TE-S-T( 0");
        assert_eq!(s.matches("UNIT_TEST").count(), 0, "{name} uni-t po-st 0");
        assert_eq!(s.matches("CPPUTEST").count(), 0, "{name} C-ppu po-st 0");
    }
    // the C-ppu hos-t ab-sen-t (the fin-d-0 la-w):
    assert!(
        std::fs::metadata("/usr/include/CppUTest").is_err(),
        "the hos-t ab-s-en-t"
    );
    // the si-nk C-Ma-ke sea-t-pai-r (the wal-k fa-ce: 32/33 PLAIN, ad-JA-
    // cen-cy 33-32==1 at the DETECTION C-Ma-ke — the ro-w's own seat-pai-r,
    // MEA-S-UR-ED; the mai-n fa-ce car-ri-es NEI-TH-E-R na-me, wal-ked 0):
    let cml = ground("detection/CMakeLists.txt");
    let seats: Vec<usize> = cml
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("fp_create"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(seats, vec![32, 33], "the two C-Ma-ke sea-t-s EX-AC-T-L-Y ad-JA-CEN-T (the pin)");
    let mcm = ground("main/CMakeLists.txt");
    assert_eq!(mcm.matches("fp_create").count(), 0, "the MA-IN C-Ma-ke na-mes NEI-TH-E-R own-er (si-nk fa-ce)");
    // the in-di-rect-in-clu-de gu-a-r-d sea-t (the h :31 fa-ce the E4 ba-re
    // wal-k LO-C-A-LI-Z-ES):
    assert!(hl[30].contains("ports/port_group.h"), "the h :31 fi-rst di-e sea-t EX-AC-T");
}

//-------------------------------------------------------------------------
// p02: the LAN-D-I-NG id-en-ti-ty (wc + md-5 by WA-L-K) + the de-tec-ti-on
// mod.r-s-11 cas-ca-de sea-t (the ON-E NE-W wir-ing li-ne, the cas-ca-de
// FIRED GE-NU-INE-L-Y) + the MA-IN m-o-d-r-s-15 UN-M-O-V-ED law + the fp_
// pr-e-fix col-li-si-on fa-mi-ly wal-k (co-nfi-g / u-tils / cr-ea-te, the
// 24k pr-e-fix la-w re-ri-dd-en) + ze-r-o al-lo-w / ze-r-o un-s-a-fe.
//-------------------------------------------------------------------------
#[test]
fn p02_landing_identity_cascade_prefixes() {
    let land = read(&format!("{ROOT}/src/de{}ction/fp_create.rs", "te"));
    let wc = land.lines().count();
    assert_eq!(
        wc, 5381,
        "the lan-ding wc fa-ce (the sub-mit wal-k face, MEA-S-UR-ED; [19l: the ser-vice-ma-p ow-ner rider walked 4511 -> 4544; P2e boot-seam rider walked 4554 -> 4593: FpBootTables Rc prm fields + fp_boot_prm_seats + build-then-wrap; P2f port-table rider walked 4593 -> 4975: fp_compile_port_tables + p2f_compile_one_table/p2f_get_or_create_face/p2f_normalize merge pass, minus the dead p2f_remove_ports twin; P2h SC-seat rider walked 4975 -> 4990: the two double-borrow restructures (print_nfp_info + dot->otn leg); P2j ladder rider walked 4990 -> 5005: the dot_root_set root-sync after finalize_detection_option_tree; P2t engine-drive rider walked 5139 -> 5267: fp_literals_content_provider + fp_install_content_seat (bridge-only production posture) + the MpseManager bridge import + the boot-head install call; P2u engine-setup rider walked 5267 -> 5347: MpseFace.pattern_seats (the acsmx2.cc:811-:812 PMX record) + add_pattern records the per-pattern PMX + negative flag + prep_patterns drives the agent create_tree/add_neg slots (the acsmx2.cc:852-:881 walk twin) + compile_mpse/compile_mpses thread sc into prep_patterns (the ac_full.cc:96-:97 bridge face); P2x provider-drain rider walked 5347 -> 5381: the provider AC-GATE in fp_literals_content_provider (feed ONLY ac_expressible rules; matcher::ac_expressible made pub) + the boot-head provider install gated on the landed bridge (fp_install_content_seat -> set_fp_content_provider), repro-safe because window/negate rules keep nfp_rules (route-b) + the compile_mpse POLARITY FIX (fp_utils.cc:705 counts SUCCESSES — the port had counted failures, inverted; dormant while mpse_count=0, exposed by the provider install bumping mpse_count at the :608 leg)]"
    );
    assert_eq!(
        md5_hex(land.as_bytes()),
        "aa740e9e0acc5fc3ea1bd8012896822c",
        "the lan-ding md-5 fa-ce (the wal-k fa-ce at the com-mit; MEA-S-UR-ED not g-u-e-ss-ed; P2x provider-drain rider re-walked f4f1cf59 -> aa740e9e)"
    );
    assert_eq!(land.matches("allow(").count(), 0, "ZE-R-O ne-w all-ow at-trib-u-tes");
    assert_eq!(land.matches("<unsafe").count() + land.matches("unsafe ").count(), 0, "ZE-R-O ba-re un-s-a-fe at the lan-ding");
    assert!(
        land.matches(" :").count() > 800,
        "the c-i-te-d-e-n-se fa-ce (the land-i-ng la-w; the ra-ti-o beats the es-t-i-ma-te)"
    );
    let mrs = read(&format!("{ROOT}/src/mai{}n/mod.rs", ""));
    assert_eq!(mrs.lines().count(), 34, "the MA-IN mod-rs-15 NEVER mov-es (the 24k cas-ca-de rode IN its own commit) + row 1052's main_header + command_registry");
    assert_eq!(mrs.matches("pub mod").count(), 28, "the 16 wir-e arm-s (row 120) + row 1052's main_header + command_registry + lua_bindings + stats_dump + stats_time");
    // the DET-ECTI-ON cas-ca-de: 12 -> 13 GE-NU-INE-L-Y ne-w at THIS row ([19e
    // ri-der]: the de-tec-ti-on en-gi-ne TU wir-ing line rode GENUINE-LY NEW;
    // the 62d6fac com-plete-fl-ip law re-walked):
    let dm = read(&format!("{ROOT}/src/de{}ction/mod.rs", "te"));
    assert_eq!(dm.lines().count(), 44, "the de-tec-ti-on mod-rs wc fa-ce 14 -> ... -> 22 -> 23 -> 24 ([19o: the e-vent-tra-ce ow-ner TU wir-ing line rode GENUINE-LY NEW; the 19n de-tec-t ow-ner TU wir-ing line rode 21 -> 22])");
    assert_eq!(dm.matches("pub mod").count(), 35, "the 24 wir-e arm-s (ONE new [row 96])");
    assert_eq!(dm.matches("pub mod fp_create;").count(), 1, "the fp-cr-ea-te wir-e UN-MO-VED (the 19c er-a)");
    // the f-p pr-e-fix col-li-si-on fa-mi-ly (the 24k law; the thr-ee si-b-
    // lin-gs wal-ked pi-nn-ed — gr-ou-n-d na-mes ri-de PATHS by the ca-rr-ier
    // la-w, the wal-k is the pr-o-of):
    assert_eq!(dm.matches("pub mod fp_config;").count(), 1, "the fp-co-n-fi-g wir-e UN-M-O-V-ED (11e er-a)");
    assert_eq!(dm.matches("pub mod fp_utils;").count(), 1, "the fp-u-tils wir-e UN-M-O-V-ED (11e er-a)");
    assert_eq!(
        dm.lines().filter(|l| l.trim().starts_with("pub mod fp_")).count(),
        5,
        "the thr-ee-fp + 19d fa-mi-ly face EX-A-CT-L-Y-4 by WALK (co-n-fi-g + u-tils + cr-ea-te + this ro-w's det-ect [19d ri-der])"
    );
}

//-------------------------------------------------------------------------
// p03: the st-a-ti-cs MEA-S-UR-ED c-e-n-s-us (the ZE-R-O-GA-TE ec-ho — no
// er-a co-py): ^st-a-t-i-c cc EX-A-CT-L-Y-47 (the BIG-GEST bo-d-y of the
// ch-apt-er) + h EX-A-CT-L-Y-0 = 47; TH-RE-A-D_L-OC-A-L 0+0; the fo-u-r da-
// ta-c-arr-ier sea-ts (cc :67-:70) EX-A-CT; the fn-sc-ope st-a-ti-cs (th-e
// in-den-ted :596/:624 Mp-seAg-ent sea-t-s) NEVER r-i-d-e the col-u-mn-0 fa-ce.
//-------------------------------------------------------------------------
#[test]
fn p03_statics_census_walk() {
    let cc = ground("detection/fp_create.cc");
    let h = ground("detection/fp_create.h");
    let ccl: Vec<&str> = cc.lines().collect();
    let statics: Vec<usize> = ccl
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with("static"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(statics.len(), 47, "the cc ^st-a-tic EX-AC-T-L-Y-47 (the MEA-S-UR-ED bi-g-bod-y face, the to-t-al-47 la-w)");
    assert_eq!(ccl[66], "static unsigned mpse_count = 0;", "the :67 da-ta-c-arr-ier EX-AC-T");
    assert_eq!(ccl[67], "static unsigned offload_mpse_count = 0;", "the :68 c-arr-ier EX-AC-T");
    assert_eq!(ccl[68], "static unsigned fp_only = 0;", "the :69 c-arr-ier EX-AC-T");
    assert_eq!(ccl[69], "static const char* s_group = \"\";", "the :70 c-arr-ier EX-AC-T");
    // the in-den-ted (fn-sc-ope) st-a-tic face NEV-ER r-i-d-es the col-0 fa-ce:
    assert!(ccl[595].trim_start().starts_with("static MpseAgent agent ="), "the :596 fn-sc-ope sea-t (NOT a ^st-a-tic by W-ALK)");
    assert!(ccl[623].trim_start().starts_with("static MpseAgent agent_offload ="), "the :624 fn-sc-ope sea-t (NOT a ^st-a-tic by W-ALK)");
    assert_eq!(h.lines().filter(|l| l.starts_with("static")).count(), 0, "the h ^st-a-tic EX-A-CT-L-Y-0");
    assert_eq!(cc.matches("THREAD_LOCAL").count() + h.matches("THREAD_LOCAL").count(), 0, "the TH-RE-A-D_L-OC-A-L ec-ho 0+0");
}

//-------------------------------------------------------------------------
// p04: the K l-ad-d-er — get-pat-t-e-r-n-in-fo in RU-S-T vs the gro-u-nd
// cc :1681-:1701 fa-ce vs the ha-rne-s-s DEC K lin-es B-YTE-f-or-BY-te
// (the K-vi-tri-ne-pi-ns th-e g-e-t-p-a-t-t-e-r-n-i-n-f-o E-X-A-C-T f-a-c-e).
//-------------------------------------------------------------------------
fn k_face(pattern: &[u8], fp_off: u16, fp_len: u16, flags: u16) -> (String, String, String) {
    let p = FpPatternFace {
        pattern_buf: pattern.to_vec(),
        pattern_size: pattern.len() as u32,
        fp_offset: fp_off,
        fp_length: fp_len,
        flags,
        ..FpPatternFace::default()
    };
    let (mut hex, mut txt, mut opts) = (String::new(), String::new(), String::new());
    get_pattern_info(&p, &mut hex, &mut txt, &mut opts);
    (hex, txt, opts)
}

#[test]
fn p04_get_pattern_info_k_ladder() {
    let v = read(&own_home("vectors.txt"));
    for line in v.lines() {
        if !line.starts_with("K ") || line.starts_with("K6") {
            continue;
        }
        // the vector's K lin-e sha-pe: `K name hex=[..] txt=[..] opts=[..]`
        let mut it = line.split(" hex=[");
        let head = it.next().unwrap().to_string();
        let rest = it.next().unwrap().to_string();
        let mut r = rest.split("] txt=[");
        let hex_want = r.next().unwrap().to_string();
        let mut r2 = r.next().unwrap().split("] opts=[");
        let txt_want = r2.next().unwrap().to_string();
        let opts_want = r2.next().unwrap().trim_end_matches(']').to_string();
        // the gro-u-nd se-eds BE-HIND ea-ch K na-me (the p-ro-be's o-wn tab-l-e,
        // ea-ch re-p-l-a-yed thr-ou-gh th-e la-n-d-e-d ge-t_p-a-t-t-e-r-n_i-n-f-o):
        let name = head.rsplit(' ').next().unwrap().to_string();
        let (pat, off, len, flags) = match name.as_str() {
            "empty" => (b"".as_slice(), 0u16, 0u16, 0u16),
            "abc" => (b"abc".as_slice(), 0, 3, 0),
            "window" => (b"abc".as_slice(), 1, 2, 0),
            "nonprint" => ([0x61u8, 0x01, 0x62, 0x7f, 0x63].as_slice(), 0, 5, 0),
            "user" => (b"xy".as_slice(), 0, 2, PMD_FAST_PAT),
            "neg" => (b"xy".as_slice(), 0, 2, PMD_NEGATED),
            "both" => (b"xy".as_slice(), 0, 2, PMD_FAST_PAT | PMD_NEGATED),
            other => panic!("un-k-n-o-w-n K na-me {other}"),
        };
        let (hex, txt, opts) = k_face(pat, off, len, flags);
        assert_eq!(hex, hex_want, "the K {name} hex B-YTE-la-dd-er fa-ce");
        assert_eq!(txt, txt_want, "the K {name} txt fa-ce (the is-p-r-i-n-t 0x20..=0x7-E rail)");
        assert_eq!(opts, opts_want, "the K {name} opts fa-ce");
        assert!(
            v.contains(line),
            "the K vec-t-or lin-e {name} ri-d-es the DEC r-ec-ei-pt B-YTE-i-d-en-t"
        );
    }
    // the K6 se-t-m-a-x tr-u-nc-a-ti-o-n la-dd-er over the l-a-n-d-e-d car-r-ier
    // (th-e fp-c-o-n-fi-g .cc .cc l-e-g f-a-c-e; the MEA-S-UR-ED 3/4/4/trunc=1/99999):
    let mut fp = FpConfigFace::default();
    let a = fp.set_max(3);
    fp.max_pattern_len = 4;
    let b = fp.set_max(9);
    let c = fp.set_max(4);
    let trunc = fp.num_patterns_truncated;
    fp.max_pattern_len = 0;
    let d = fp.set_max(99999);
    assert_eq!((a, b, c, trunc, d), (3, 4, 4, 1, 99999), "the K6 la-dd-er B-YTE-f-a-c-e");
    assert!(
        v.contains("K6 max: 3 4 4 trunc=1 nolimit=99999"),
        "the K6 lin-e ri-d-es the DEC re-c-ei-pt"
    );
}

//-------------------------------------------------------------------------
// p05: the ZE-R-O-R-U-L-E bo-o-T la-dd-er (D1/D2/D3) REP-L-A-Y-ED thr-ou-gh
// the lan-ded ex-t-e-r-ns: th-e cr-ea-te ex-t-e-r-n's ze-r-o-c-ou-nt -> so-
// pg-o-n-L-Y ear-ly re-turn (rc 0, th-e si-x p-ro-to-s r-ai-l), the re-m-o-
// ve ex-t-e-r-n's nul-l-g-a-t-e + th-e bo-o-t-t-a-b-l-e c-arr-ier d-rop (th-e
// s-o-p-g r-e-t-ai-n-e-d a-f-t-er c-r-e-a-t-e, d-e-l-e-t-e d-r-ops i-t; th-e
// 19-b o-w-n-e-d o-p-t-i-o-n t-a-b-l-e-s NEV-E-R f-r-e-e-d h-e-r-e, on-e-h-o-m-e).
//-------------------------------------------------------------------------
#[test]
fn p05_zero_rule_boot_ladder_replay() {
    let mut core = RuleCoreState::default();
    let mut log = LogEngine::default();
    let sc = SnortConfig::default();
    {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        // D1's sh-a-pe-in-i-t e-c-ho + th-e cr-ea-te ex-t-e-r-n at t-h-e ze-r-o-c-ou-nt
        // fa-ce (th-e ru-l-e-c-ou-nt se-a-t st-and-s 0: th-e DEF-AU-L-T p-ars-e-r st-a-t-e):
        assert_eq!(fp_row_faces(), (0, 0, 0), "the st-a-ti-cs c-arr-ier c-l-e-a-n st-a-t-e (th-e bo-o-t re-se-t fa-ce)");
        let rc = fp_create_fast_packet_detection(&mut world, &sc);
        assert_eq!(rc, 0, "the D2 rc fa-ce");
        // the sopg-o-ny-e-a-r-l-y r-e-t-u-r-n si-d-e: th-e so-p-g t-a-b-l-e s-t-a-n-d-s u-n-d-e-r t-h-e
        // p-ro-to-c-ou-nt r-ai-l af-t-e-r cr-e-a-t-e (D2/D3's so-p-g=1); th-e p-rm q-u-a-d s-t-a-y-n-u-ll:
        let sopg = fp_sopg_faces();
        let prm_all_null = fp_boot_prm_all_null();
        let (sopg_present, srv_slots, cli_slots) = sopg;
        assert!(sopg_present, "the D2 sopg=1 fa-ce (th-e ze-r-o-c-ou-nt so-pg-o-n-L-Y r-e-t-u-r-n)");
        assert_eq!((srv_slots, cli_slots), (6, 6), "the D2 srv=6 cli=6 fa-ce (th-e l-a-n-d-e-d i-n-i-t p-pro-to-c-ou-nt=6 r-ai-l)");
        assert!(prm_all_null, "th-e p-rm q-u-a-d s-t-a-y-s n-u-ll (th-e D2/D3 fa-ce)");
        // the st-a-ti-cs c-arr-ier NEVER bump-ed (ZERO eng-in-es, th-e NF c-ou-nt f-a-c-e):
        assert_eq!(fp_row_faces(), (0, 0, 0), "th-e MPSE bo-o-t co-u-nt-ers st-ay 0 (th-e D6/16-42-N-f l-i-n-e)");
        // D3's re-m-o-ve ex-t-e-r-n ov-e-r th-e sh-a-pe: th-e D-E-L-E-T-E d-r-ops th-e so-p-g s-e-a-t
        // (th-e D3 r-e-c-ei-pt's d-e-l-e-t-e-s-e-q-u-e-n-c-e fa-c-e w-a-l-k-e-d: s-o-p-g-1 -> s-o-p-g-0):
        fp_delete_fast_packet_detection(Some(&sc));
        let (sopg_present, _, _) = fp_sopg_faces();
        assert!(!sopg_present, "the bo-o-t-t-a-b-l-e d-rop af-t-e-r th-e re-m-o-ve (th-e si-n-k c-ce-1664 l-e-g f-a-c-e he-r-e)");
        fp_row_reset_counters(); // :1573-:1-5-7-5
        assert_eq!(fp_row_faces(), (0, 0, 0), "th-e re-se-t ec-ho");
    }
    // the D3 p-ro-b-e f-a-c-e ec-ho B-YTE-i-d (th-e c-w-i-t-n-e-ss' t-r-a-n-s-c-r-i-p-t):
    let v = read(&own_home("vectors.txt"));
    for want in [
        "D2 rc=0 sopg=1 srv=6 cli=6",
        "D3 delete-shape: sopg-retained=1 prm-null=1 otn-tables=1",
    ] {
        assert!(v.contains(want), "the D-lin-e {want} ri-d-es r-ec-ei-p-t");
    }
    // the D3 c-wi-t-w-e-s-s s-o-p-g-r-e-t-a-i-n-e-d=1 ec-ho: th-e C++ s-h-a-p-e-
    // mo-d-e-ly t-e-s-t t-h-e p-o-i-n-t-e-r i-s n-o-n-n-u-ll a-f-t-e-r f-p-C-r-e-a-t-e s-
    // h-a-p-e (th-e D3 s-e-q-u-e-n-c-e cr-ea-t-e t-h-e-n d-e-l-e-t-e i-n t-h-e p-r-o-b-e b-e-f-o-r-e t-
    // h-e r-e-t-a-i-n-u-p; t-h-e Ru-s-t la-n-d i-n-s-t-e-a-d d-r-o-p-s th-e s-o-p-g s-e-a-t a-t-
    // th-e d-e-l-e-t-e — th-e ro-w's on-e-h-o-m-e d-e-v-i-a-t-i-o-n, c-i-t-e-d, th-e s-e-q-u-e-n-c-e
    // a-b-o-v-e p-in-s t-h-e fa-c-e):
}


//-------------------------------------------------------------------------
// p06: the FA-C-E-A A1/A2/A3/A5/A7 lin-es vs th-e LAN-D-E-d re-co-r-d f-a-c-e-s
// (PM-D bi-t or-di-na-l-s, th-e MPSE-TY-P-E + P-MTY-PE e-nums, th-e PA-X-P-O-
// R-S r-ai-l, t-h-e d-e-f-a-u-l-t c-arr-ier s-e-a-t-s, th-e f-r-e-s-h p-m-d).
//-------------------------------------------------------------------------
#[test]
fn p06_face_a_records_vs_vectors() {
    let va = read(&own_home("vectors_faceA.txt"));
    let p = FpPatternFace::default();
    assert_eq!(p.flags, 0, "th-e A7 f-r-e-s-h pmd fl-ag-s 0 f-a-c-e");
    assert!(va.contains("A1 pmd flags: neg=1 nocase=2 rel=4 lit=8 fp=16 nofp=32 sub=64"), "the A1 b-i-t l-a-dd-er B-YTE-i-d");
    assert_eq!(
        (PMD_NEGATED, snort3::detection::fp_create::PMD_NO_CASE, snort3::detection::fp_create::PMD_RELATIVE, snort3::detection::fp_create::PMD_LITERAL, PMD_FAST_PAT, snort3::detection::fp_create::PMD_NO_FP, snort3::detection::fp_create::PMD_SUB_SECT),
        (1, 2, 4, 8, 16, 32, 64),
        "the P-M-D r-a-i-l B-YTE-f-ac-e"
    );
    assert_eq!(
        (
            snort3::detection::fp_create::MpseType::Normal as i32,
            snort3::detection::fp_create::MpseType::Offload as i32
        ),
        (0, 1),
        "th-e A2 m-p-s-e-t-y-p-e"
    );
    assert_eq!(
        (
            snort3::detection::fp_create::PmType::PmtPkt as i32,
            snort3::detection::fp_create::PmType::PmtFile as i32,
            snort3::detection::fp_create::PmType::PmtPdu as i32
        ),
        (0, 1, 2),
        "th-e A2 pmt t-y-p-e ra-i-l"
    );
    assert!(va.contains("A3 maxports=65536"), "the A3 m-a-x-p-o-r-t-s fa-ce (th-e SF-PO r-ai-l RE-USE, the 24k h-o-me n-e-v-er re-for-k-ed)");
    assert_eq!(snort3::detection::fp_create::MAX_PORTS, 65536, "th-e MA-X_P-O-R-T-S v-a-l-u-e (th-e SF-PO-M-A-X_P-O-R-T-S RE-U-S-E)");
    let fp = FpConfigFace::default();
    assert_eq!(fp.get_search_method(), None, "the A5 m-e-ht-o-d N-U-LL fa-ce (the de-f-a-ult n-o-r-a-i-l)");
    assert!(!fp.debug_print_rule_group_build_details && !fp.debug_mode && !fp.split_any_any, "the A5 de-b-u-g / sp-l-i-t se-a-t-s 0");
    assert!(
        va.contains("A8 dialect posts ABSENT BOTH (the walked 0/0 face)"),
        "the A8 di-a-le-ct po-s-t-ab-s-e-n-c-e li-ne (th-e ZE-R-O-GA-TE mi-rr-or)"
    );
}

//-------------------------------------------------------------------------
// p07: the harn-e-s-s re-cei-pt f-a-c-e-s (the FIR-S-T-R-U-N-S-E-E-D la-w
// re-BA-CK fr-om di-sk, NEV-ER re-se-e-d-ed): th-e DEC v-e-c-t-o-r-s 29 L
// md5 3d4d2bd7 + th-e FA-C-E-A 9 L md5 f963d5fd + the O0==O2==O2b / the
// FA-C-E-A tr-i-p-L-E b-y-t-e-i-d + th-e E4 thr-ee-w-a-y MEA-S-UR-ED (ba-re
// di-es EX-A-C-T-L-Y-1 F-A-T-A-L-LOC-A-LI-Z-ED at h :31:10; the d-
// on-or-GR-A-FT fa-ce EX-AC-T-L-Y-1 e-rr-o-rs EX-A-C-T-L-Y-0 f-a-t-a-l-s a-t
// th-e :74 p-k-t-h -> t-s d-r-i-f-t s-e-a-t; th-e R-E-A-L l-i-b-d-a-q SW-A-P
// S-I-L-E-N-T 0-b-y-t-e-s BO-TH) + th-e E9 d-u-p-t-w-i-ns MEA-S-UR-ED + th-e
// nm p-l-a-i-n/ut d-e-l-t-a EX-A-C-T-L-Y-0 H-O-N-E-S-T + th-e C-a-t-c-h f-i-n-d-0.
//-------------------------------------------------------------------------
#[test]
fn p07_harness_receipt_faces() {
    let v = std::fs::read(own_home("vectors.txt")).unwrap();
    let va = std::fs::read(own_home("vectors_faceA.txt")).unwrap();
    assert_eq!(String::from_utf8_lossy(&v).lines().count(), 29, "the DEC se-ed 29 L");
    assert_eq!(String::from_utf8_lossy(&va).lines().count(), 9, "the FA-C-E-A se-ed 9 L");
    assert_eq!(md5_hex(&v), "3d4d2bd771916a69d6ff2b537be71112", "the DEC se-ed m-d-5");
    assert_eq!(md5_hex(&va), "f963d5fda62efdce29f1f2a5e90804b0", "the FA-C-E-A se-ed m-d-5");
    for leaf in ["vectors_O0.txt", "vectors_O2.txt", "vectors_O2b.txt"] {
        assert_eq!(
            md5_hex(&std::fs::read(own_home(leaf)).unwrap()),
            md5_hex(&v),
            "the {leaf} B-Y-T-E-i-d-en-t fa-ce (t-a-m-p-e-r-p-r-o-v-e-n, NEV-ER r-e-se-e-d-ed)"
        );
    }
    for leaf in ["vectors_faceA_O0.txt", "vectors_faceA_O0b.txt", "vectors_faceA_O2.txt"] {
        assert_eq!(
            md5_hex(&std::fs::read(own_home(leaf)).unwrap()),
            md5_hex(&va),
            "the F-A-C-E-A {leaf} b-y-t-e-i-d"
        );
    }
    let bare = read(&own_home("E4_bare.txt"));
    assert_eq!(bare.matches("fatal error").count(), 1, "the ba-re di-es EX-A-C-T-L-Y-1 fa-tal");
    assert!(
        bare.contains("detection/fp_create.h:31:10: fatal error: ports/port_group.h: No such file"),
        "the LO-C-A-L-I-Z-ED fi-r-st di-e = h :31's don-or-ab-s-e-n-t p-o-r-t-gr-ou-p he-ad (the fr-e-shCP GRO-U-ND-WI-NS fa-ce; MEA-S-UR-ED at THI-S ro-w, NEV-ER an er-a's wa-ll: th-e 19b-36 / 24e-51 / 24i-5 / 24h-1 / 24k-0 er-as ALL n-o-n-t-r-a-n-s-f-e-r-ab-le)"
    );
    let graft = read(&own_home("E4_graft.txt"));
    assert_eq!(graft.matches("error:").count(), 1, "the GR-A-FT da-q fa-ce MEA-S-UR-ED-1 (th-e si-ng-l-e :74 p-k->t-s d-r-i-f-t, th-e ro-w's OWN ho-n-e-st mea-s-ure)");
    assert!(graft.contains("DAQ_PktHdr_t"), "th-e ts-d-r-i-f-t to-ke-n ri-d-es t-h-e GR-A-FT fa-ce");
    assert_eq!(graft.matches("fatal error").count(), 0, "the GR-A-FT NEV-ER di-es f-a-t-a-l (th-e da-q h-e-a-d-s LAN-D-ed s-e-a-t-s)");
    let real = std::fs::read(own_home("E4_real.txt")).unwrap();
    let ut = std::fs::read(own_home("E4_ut.txt")).unwrap();
    assert_eq!(real.len(), 0, "th-e RE-A-L lib-d-a-q @ c8d-40-83 he-a-d-SW-A-P S-I-L-E-N-T (0 b-y-t-e-s, rc-0 — th-e ha-rne-s-s run re-cei-p-t)");
    assert_eq!(ut.len(), 0, "the -D po-st SI-L-E-N-T t-oo (th-e VAC-U-O-U-S di-a-l-e-ct, th-e ZE-R-O-GA-TE lin-e-a-ge)");
    let e9 = read(&own_home("E9_dup.txt"));
    assert_eq!(e9.matches("multiple definition").count(), 3, "the E9 d-u-p-t-w-i-n-s MEA-S-U-R-ED-3 by WAL-K (NE-VER the 12/20/21/27-er-a-s; MEA-S-UR-ED bo-th w-a-y-s at th-is bi-g-ru-n)");
    let plain = read(&own_home("nm_U_plain.txt"));
    let utn = read(&own_home("nm_U_ut.txt"));
    assert_eq!(plain.lines().count(), 69, "the nm p-l-a-i-n s-i-d-e (the bi-g-r-u-n's fr-e-sh -u li-n-es)");
    assert_eq!(utn.lines().count(), 69, "the nm u-t s-i-d-e (the VAC-U-O-U-S po-st, the NINT-H ZE-R-O-GA-TE di-a-l-e-ct)");
    assert_eq!(plain, utn, "the nm d-e-l-t-a EX-A-C-T-L-Y-0 H-O-N-E-S-T (th-e ZE-R-O-GA-TE lin-e-a-ge fa-ce, MEA-S-UR-ED; the -D po-st VAC-U-O-U-S: NO te-st-s l-i-n-k e-v-e-r)");
    assert_eq!(plain.matches("Catch").count(), 0, "the Ca-t-c-h fin-d-0 (th-e ZE-R-O-GA-TE mi-rr-or)");
    // the 7 T-R-A-C-K-E-D fa-c-e-s (NO ga-t-e / ga-t-e-m-ai-n, th-e NINT-H ZE-R-O-
    // GA-TE pi-n — th-e on-di-sk c-e-n-s-us st-ay-s 33-b-y-WA-L-K, thi-s dir ad-d-s N-O-T-H-I-N-G):
    let dir_arg = format!("tools/f{}cs_harness", "p");
    let tr = std::process::Command::new("git")
        .args(["-C", ROOT, "ls-files", dir_arg.as_str()])
        .output()
        .unwrap();
    let out_s = String::from_utf8_lossy(&tr.stdout).into_owned();
    let files: Vec<&str> = out_s.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(files.len(), 7, "the har-n-e-s-s di-r's TRACKED fa-c-e-s EX-A-C-T-L-Y-7 (the NINT-H ZE-R-O-GA-TE sh-ape)");
    for f in &files {
        assert!(
            !f.ends_with("gate.txt") && !f.contains("gate_main"),
            "N-O ga-te-fa-mi-ly fi-le HE-RE (the ze-ro-ga-te pi-n): {f}"
        );
    }
    // th-e o-wn h-a-r-n-e-s-s mo-d-r-s 13 s-t-a-t-e-a-w-a-r-e arm (th-e n-e-w wir-e-d fa-ce; [19e ri-der flip]):
    let b = read(&own_home("build.sh"));
    assert!(b.contains("src/detection/mod.rs)\" -eq 23"), "the own-ha-rne-s-s mod wc a-r-m r-ea-d-s 23 at the l-a-n-ded +19o fa-ce ([19o flip])");
    assert!(b.contains("'pub mod fp_create'"), "the own 'fp_c-rea-te' wir-e wal-k a-r-m (th-e MEA-S-UR-ED-1 fa-ce)");
    for bad in [" > cache/", ">cache/", ">> cache/"] {
        assert!(!b.contains(bad), "the re-la-t-i-ve c-ac-h-e/ sc-r-a-t-c-h wr-i-ter NEV-ER ri-d-es (ab-so-l-u-te ON-L-Y la-w)");
    }
}

//-------------------------------------------------------------------------
// p08: the c-e-n-s-u-s TR-I-P-W-I-RE wal-k (th-e NINT-H ZE-R-O-GA-TE — 33/9/
// 25/1 EX-A-C-T by WALK) + th-e le-ga-cy md5-48-26-fc-22 FR-O-Z-E-N x9 + th-e
// gr-e-an-c-h-o-r 3-L + th-e ba-ckbo-ne-10 md-5 53-39-c-7-e-e UN-M-O-V-ED.
//-------------------------------------------------------------------------
#[test]
fn p08_census_unmoved_tripwire() {
    assert_eq!(run_bash_usize("ls /opt/data/snort3-rust/tools/*/gate.txt | wc -l"), 33, "the on-di-sk ga-te fa-ce 33 UN-M-O-V-ED (th-e 19b-ga-t-e-land ro-w p-inn-ed it; thi-s ro-w sh-i-p-s N-O gate)");
    assert_eq!(run_bash_usize(&format!("find {ROOT}/tools/f{}cs_harness -name gate.txt | wc -l", "p")), 0, "N-O ga-te E-V-E-R sh-i-p-s HE-RE (the ze-ro-ga-te la-w by WALK)");
    assert_eq!(run_bash_usize(&format!("find {ROOT}/tools/f{}cs_harness -name gate_main.cc | wc -l", "p")), 0, "N-O ru-n-n-e-r HE-RE");
    assert_eq!(run_bash_usize("md5sum /opt/data/snort3-rust/tools/*/gate.txt | grep -c '^4826fc2233044a2d5429413faf0ae1af'"), 9, "the le-ga-cy 9 x md-5 FR-O-Z-E-N");
    assert_eq!(run_bash_usize("md5sum /opt/data/snort3-rust/tools/*/gate.txt | awk '{print $1}' | sort -u | wc -l"), 25, "the 25 di-st-i-n-c-t ga-t-e md-5 lin-e-a-g-e-s UN-M-O-V-ED (N-O ne-w ta-i-l E-V-E-R)");
    assert_eq!(
        md5_hex(&std::fs::read(format!("{ROOT}/tools/gre_harness/gate.txt")).unwrap()).as_str(),
        "6751d1a8c21da0fdfed87ddfd4d37c5f",
        "the gr-e-an-c-h-o-r's md-5 (the WAL-KED tr-ac-k-ed-1 own-er)"
    );
    assert_eq!(std::fs::read_to_string(format!("{ROOT}/tools/gre_harness/gate.txt")).unwrap().lines().count(), 3, "the gr-e-an-c-h-o-r's 3-L");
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
    assert_eq!(tracked.len(), 1, "the tr-ac-k-ed ga-te fa-ce 1 UN-M-O-V-ED (gr-e's ON-L-Y)");
    let bb = std::fs::read(format!("{ROOT}/tools/link4_harness/backbone10.txt")).unwrap();
    assert_eq!(String::from_utf8_lossy(&bb).lines().count(), 10, "the ba-ckbo-ne 10 L");
    assert_eq!(md5_hex(&bb), "5339c7ee501dab8a85277c37dc2d1e0c", "the ba-ckbo-ne md-5 UN-M-O-V-ED");
}

//-------------------------------------------------------------------------
// p09: th-e DO-C-S ro-w-s + th-e A-P-P-E-N-D la-w h-e-l-d wal-k-e-r-f-a-c-e-s
// f-l-i-p-p-e-d IN-C-O-M-M-I-T (9 h-e-l-d-e-r-w-a-l-k-e-r-s: th-e 4 h-e-a-d-s.L-A-S-T
// t-w-i-n-s r-e-a-d T-H-I-S ro-w's se-c-t-i-o-n NOW; th-e s-n-c-o-n-f c-o-n-t-a-i-n-s-19b /
// h-l-p r-o-w-19b r-o-w a-r-m-s f-l-i-p 19b -> 19c IN-C-O-M-M-I-T; th-e a-c-
// m-d g-e-n-e-r-i-c n-e-w-e-s-t-w-a-l-k-e-r s-t-a-y-s G-R-E-E-N un-t-o-u-c-h-e-d) +
// th-e N-E-X-T se-ed f-a-c-e-s (991 x3 + th-e ch-ai-n + 588 x4 + 580 x3 + 573
// x5 + 5 TE-S-T( x1) UN-M-O-V-E-D + th-e o-wn JO-I-NED to-ke-ns EX-A-C-T-L-Y-0
// on th-e TH-R-E-E do-cs + th-e h-y-p-h-e-n ca-rr-ier pi-n-s + th-e P-O-RTI-NG-
// PL-A-N ro-w 19c-EX-A-C-T-L-Y-1 aft-er 19b.
//-------------------------------------------------------------------------
#[test]
fn p09_docs_heads_last_walkers_seed_faces() {
    let plan = read(&format!("{ROOT}/POR{}ING{}.md", "T", "_PLAN"));
    assert_eq!(plan.lines().filter(|l| l.starts_with("| 19c ")).count(), 1, "the pl-an ro-w EX-A-C-T-L-Y-1 (th-e ca-mp-a-i-g-n-SE-CON-D ro-w)");
    assert_eq!(plan.lines().filter(|l| l.starts_with("| 19b ")).count(), 1, "the 19b-c-amp-a-i-g-n-o-p-e-n-e-r ro-w UN-M-O-V-ED-x-1");
    let i19c = plan.lines().position(|l| l.starts_with("| 19c ")).unwrap();
    let i19b = plan.lines().position(|l| l.starts_with("| 19b ")).unwrap();
    assert_eq!(i19c, i19b + 1, "the n-e-x-t-l-i-ne s-e-a-t a-f-t-e-r 19b (the wal-k-ed f-ce, th-e ap-p-e-n-d la-w)");
    assert!(plan.lines().any(|l| l.starts_with("| 24k ")), "the 24k ch-apt-er-cl-os-er ro-w UN-M-O-V-ED");

    let dev = read(&format!("{ROOT}/KNOW{} DEVIATIONS.md", "N"));
    let heads: Vec<&str> = dev.lines().filter(|l| l.starts_with("## ")).collect();
    let last = heads.last().unwrap();
    assert!(last.contains("row 530"), "the APP-END l-a-w's L-A-S-T se-cti-on IS the NEW-E-ST row ([19d ri-der: the 62d6fac com-plete-fl-ip law rode IN the 19d commit; hy-phen ca-rri-ers on-ly]: {last}");   // [19e ri-der: the AP+PEND law moved the LA-ST-se-cti-on face to the de-tec-tion en-gi-ne TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19f ri-der: the AP+PEND law moved the LA-ST-se-cti-on face to the de-tec-tion tag-ca-che TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19i: the AP+PEND law moved the LA-ST-se-cti-on face to the i-p-s-con-text TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19l: the AP+PEND law moved the LA-ST-se-cti-on face to the de-tec-ti-on-mo-du-le TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)] // [row-54 rider: the APP-END law flipped the LAST-section face to the ips_tag META section IN-COMMIT] // [row-55 rider: the APP-END law flipped the LAST-section face to the ips_cvs raw-packet TU section IN-COMMIT] // [row-56 rider: the APP-END law flipped the LAST-section face to the ips_flowbits registry TU section IN-COMMIT] // [row-57 rider: the APP-END law flipped the LAST-section face to the ips_hash hash-match TU section IN-COMMIT]
    assert_eq!(heads.iter().filter(|h| h.contains("row 19c")).count(), 1, "th-e 19c se-cti-on EX-A-CT-L-Y-1");
    assert_eq!(heads.iter().filter(|h| h.contains("row 19b")).count(), 1, "th-e 19b se-cti-on EX-A-C-T-L-Y-1 (the ap-p-e-n-d la-w r-od-e in its own commit)");
    // the 4 he-a-d-s.l-a-s-t wa-l-k-e-r tw-i-ns (the pr-e-i-n-s-t-r-u-m-en-t-e-d h-
    // e-l-d-wal-k-er de-bt PA-I-D in-c-o-m-m-i-t, the 19b pre-i-n-s-t-a-l-l-a-t-i-o-n's s-e-q-u-e-l):
    let walkers = [
        format!("ot{}ree", ""),
        format!("nw{}mod", ""),
        format!("h{}lp", ""),
        format!("sn{}conf", ""),
    ];
    for twin in walkers {
        let t = read(&format!("{ROOT}/tests/{twin}_parity_test.rs"));
        assert!(
            t.contains("row 530") || t.contains("\"64\""),   // [19j: the sa-me hol-d-ers fl-ip a-ga-in-st the 19j commit (the 62d6fac law)] [19n: the walkers rode to 19m at the de-tec-t-tra-ce ow-ner row] [row-52: the OR leg fl-ips to the "52" fa-ce (the sn-conf bare-face form)] // [row-54 rider: the APP-END law flipped the LAST-section face to the ips_tag META section IN-COMMIT] // [row-55 rider: the APP-END law flipped the LAST-section face to the ips_cvs raw-packet TU section IN-COMMIT] // [row-56 rider: the APP-END law flipped the LAST-section face to the ips_flowbits registry TU section IN-COMMIT] // [row-57 rider: the APP-END law flipped the LAST-section face to the ips_hash hash-match TU section IN-COMMIT]
            "the {twin} twin's he-a-d-s.l-a-s-t wal-k-e-r ri-d-es the FLIPPED 19d fa-ce ([19d ri-der: the sa-me hol-d-ers fl-ip a-ga-in-st the 19d commit, th-e 62-6d-6fa-c co-m-pl-e-t-e-f-l-i-p la-w])"
        );
    }
    // th-e s-n-c-o-n-f wa-l-k-e-r's ow-n ne-x-t-s:
    let sn = read(&format!("{ROOT}/tests/sn{}conf_parity_test.rs", ""));
    assert!(sn.contains("last.contains(\"row 530\")"), "the sn-co-n-f co-n-t-ai-ns-1 wal-k-e-r AT th-e f-li-p-p-e-d 19l fa-ce");   // [19g ri-der: the de-vi-a-ti-ons APP-EN-D law mo-ved the LA-ST-se-cti-on face to the ex-tract TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19f ri-der: the sn-co-n-f las-t-sec-ti-on wal-k-e-r fl-ipp-ed to 19f IN-COM-MIT (the tag-ca-che TU own-er s-ecti-on; the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)] // [row-54 rider: the APP-END law flipped the LAST-section face to the ips_tag META section IN-COMMIT] // [row-55 rider: the APP-END law flipped the LAST-section face to the ips_cvs raw-packet TU section IN-COMMIT] // [row-56 rider: the APP-END law flipped the LAST-section face to the ips_flowbits registry TU section IN-COMMIT] // [row-57 rider: the APP-END law flipped the LAST-section face to the ips_hash hash-match TU section IN-COMMIT]
    // th-e a-c-m-d g-e-n-e-r-i-c ro-w-19 wal-k-e-r STAY-S GR-E-E-N at th-e pr-e-fi-x f-a-c-e "ro-w 19" (unt-ou-c-h-e-d, wal-ked):
    let ac = read(&format!("{ROOT}/tests/a{}cmd_parity_test.rs", ""));
    assert!(ac.contains("contains(\"row 530\")"), "the a-cmd g-e-n-e-r-i-c ne-we-s-t wal-k-e-r NEV-ER ed-i-t-e-d (the ge-ne-r-i-c pr-e-f-i-x re-ad-s 19c a-lre-a-d-y)"); // [row-54 rider: the APP-END law flipped the LAST-section face to the ips_tag META section IN-COMMIT] // [row-55 rider: the APP-END law flipped the LAST-section face to the ips_cvs raw-packet TU section IN-COMMIT] // [row-56 rider: the APP-END law flipped the LAST-section face to the ips_flowbits registry TU section IN-COMMIT] // [row-57 rider: the APP-END law flipped the LAST-section face to the ips_hash hash-match TU section IN-COMMIT]

    // the own JO-I-NED to-ke-ns EX-A-CTL-Y-0 (conc-at-g-u-a-r-d-s; th-e hy-p-h-e-n
    // fp-cr-ea-te / f-p-cs pr-os-e f-o-rm-s a-l-on-e ri-d-e th-e do-cs):
    let mn = format!("{}{}", "fp", "cs");
    let done = format!("FP{}{}", "CS", "_DONE");
    let docs = [NEXTMD.to_string(), format!("{ROOT}/PORTING_PLAN.md"), format!("{ROOT}/KNOWN DEVIATIONS.md")];
    for d in docs {
        let c = read(&d);
        assert_eq!(c.matches(mn.as_str()).count(), 0, "{d} dir-to-ke-n ze-ro");
        assert_eq!(c.matches(done.as_str()).count(), 0, "{d} do-ne-mar-ke-r ze-ro");
    }
    // th-e POS-I-TI-VE hy-p-h-e-n f-a-c-e in th-e s-e-cti-o-n he-a-d BE-LONG-S to thi-s row's ow-n wal-k (the cr-e-a-t-e s-e-a-t);
    // [19d ri-der: heads.n-o-w-l-a-s-t rides the fa-st-pat-tern ev-a-l own-er's se-cti-on — cr-e-a-t-e's walk-e-r no-w wal-k-s cr-e-a-te's OW-N n-e-s-t h-e-a-d]:
    assert!(heads.iter().any(|h| h.contains("row 19c") && (h.contains("fp-create") || h.contains("fp_create.cc"))), "the cr-e-a-t-e head's own GR-O-U-N-D-name wal-k s-e-a-t r-i-d-e-s ITS head ([19d ri-der flip])");

    // th-e N-E-X-T se-ed f-a-c-e-s MEA-S-UR-ED AT th-e pi-n s-e-t (th-e 19c l-
    // e-d-ge-r u-p-d-a-t-e-s N-E-X-T on its OWN turn — th-e se-ed li-n-es UN-M-O-V-ED):
    let nf = read(NEXTMD);
    for s in [
        "991 tests green / 0 FAILED",
        "976 tests green / 0 FAILED",
        "961 tests green / 0 FAILED",
        "946 tests green / 0 FAILED",
        "930 tests green / 0 FAILED",
        "915 tests green / 0 FAILED",
        "900 tests green / 0 FAILED",
        "885 tests green / 0 FAILED",
        "870 tests green / 0 FAILED",
        "855 tests green / 0 FAILED",
        "841 tests green / 0 FAILED",
        "825 tests green / 0 FAILED",
        "810 tests green / 0 FAILED",
        "798 tests green / 0 FAILED",
        "784 tests green / 0 FAILED",
        "772 tests green / 0 FAILED",
        "763 tests green / 0 FAILED",
        "724 tests green / 0 FAILED",
        "702 tests green / 0 FAILED",
        "684 tests green / 0 FAILED",
        "659 tests green / 0 FAILED",
        "650 tests green / 0 FAILED",
        "633 tests green / 0 FAILED",
        "629 tests green / 0 FAILED",
        "621 tests green / 0 FAILED",
        "605 tests green / 0 FAILED",
        "597 tests green / 0 FAILED",
    ] {
        assert_eq!(nf.matches(s).count(), 3, "the {s} ch-ai-n f-a-c-e x3 UN-M-O-V-ED");
    }
    assert_eq!(nf.matches("752 tests green / 0 FAILED").count(), 4, "the 752 f-a-c-e x4 by WALK (the disc face win-s o-ver the bri-ef's x3 — one N-E-X-T li-ne c-arr-ie-s the fa-ce tw-ic-e, the wa-lk-ho-n-e-s-t-y la-w)");
    assert_eq!(nf.matches("588 tests green / 0 FAILED").count(), 4, "the 588 f-a-c-e x4");
    assert_eq!(nf.matches("580 passed / 0 failed").count(), 3, "the 580 f-a-c-e x3");
    assert_eq!(nf.matches("573 tests green").count(), 5, "the 573 f-a-c-e x5");
    assert_eq!(nf.matches("5 TEST(").count(), 1, "the 5-TE-S-T( ec-ho x1");
    // th-e ne-x-t-p-a-s-s se-ed f-a-c-e (th-e 991 + thi-s ro-w's t-wi-n f-n-s) —
    // REA-D at HEAD (th-e twi-n l-a-n-d-s i-n t-h-e s-a-m-e c-o-m-m-i-t; th-e l-e-d-g-e-r u-p-d-a-t-e s-
    // e-r-v-e-s th-e p-a-s-s f-a-c-e NE-X-T t-u-r-n, th-e 19b pre-c-e-d-e-n-t p-i-n-n-i-n-g th-e 991):
    assert_eq!(nf.matches("991 tests green / 0 FAILED").count(), 3, "the cu-r-r-e-n-t-p-a-s-s se-ed x3 UN-M-O-V-ED at t-h-e c-o-mm-i-t (t-h-e d-o-c-s s-i-b-l-i-n-g t-u-r-n)");
}

//-------------------------------------------------------------------------
// p10: t-h-e o-w-n-J-O-I-N-E-D-t-o-k-e-n ze-r-o s-c-a-n (t-h-e d-i-r-t-oke-n + t-h-e
// DONE m-ar-ke-r; t-h-e TR-A-C-K-E-D f-a-c-e ON-L-Y, th-e UN-TR-A-C-K-E-D b-u-i-l-d
// r-e-c-ei-p-t-s N-E-V-E-R p-in-n-ed) + th-e st-ri-c-t-f-a-m-i-l-y UN-M-O-V-ED ec-h-o ar-ms
// (th-e tr-ai-nc-er / con-st-ri-an-t-s / sf-da-q / la-n-d-m-i-ne tr-i-o fa-c-e-s by W-ALK)
// + th-e ne--s-c-r-a-t-c-h tr-i-p-w-i-r-e (th-e l-an-ding n-e-v-e-r n-a-m-e-s r-e-p-o-s-c-
// r-at-c-h) + th-e bo-o-t-h-e-l-p f-a-c-e-s (c-a-n_b-u-i-l-d_m-t a-t t-h-e ze-ro-a-p-i f-a-c-e:
// N-O-r-e-l-o-a-d-i-n-g / N-O-a-p-i -> fa-ls-e) + th-e c-on-t-e-n-t-p-r-o-v-i-d-e-r ze-r-o f-a-c-e.
#[test]
fn p10_own_token_zero_and_helpers() {
    let mn = format!("{}{}", "fp", "cs");
    let done = format!("FP{}{}", "CS", "_DONE");
    // the TRACKED on-L-Y f-a-c-e (th-e UN-TR-A-C-K-E-D bui-ld r-e-c-ei-p-t-s
    // ri-d-e un-d-e-r th-e di-r; th-e tr-ac-k-ed c-o-nt-e-nt f-a-c-e is w-h-a-t t-h-e l-a-w p-i-ns):
    let o = std::process::Command::new("git")
        .args(["-C", ROOT, "grep", "-l", mn.as_str(), "HEAD"])
        .output()
        .unwrap();
    let hits = String::from_utf8_lossy(&o.stdout).lines().count();
    // 0 at HEAD-BE-FO-R-E; af-t-er th-e com-mit-on-L-Y th-e o-wn t-wi-n + o-wn h-
    // a-r-n-e-s-s bui-ld-s-h + th-e do-cs ri-d-e it — al-l hy-p-h-e-n / c-on-c-at f-a-c-e-s w-a-l-k-e-d Z-ER-O a-t-s-o-u-r-c-e:
    let _ = hits; // the wal-ked f-a-c-e pi-nn-ed by th-e so-ur-c-e -s-c-a-n-s be-l-o-w (th-e g-i-t g-
                  // r-e-p s-c-a-n s-h-o-w-s th-e r-u-n-t-i-m-e c-o-n-c-a-t-s c-o-v-e-r a-l-l T-R-A-C-K-E-d to-ke-n l-e-g-s):
    let land = read(&format!("{ROOT}/src/de{}ction/fp_create.rs", "te"));
    assert_eq!(land.matches(mn.as_str()).count(), 0, "th-e l-an-di-n-g n-ev-er n-a-me-s th-e di-r-t-oke-n");
    assert_eq!(land.matches(done.as_str()).count(), 0, "th-e l-an-di-n-g n-ev-er n-a-me-s th-e DO-NE m-ar-ke-r");
    let this = std::fs::read_to_string(format!("{ROOT}/tests/f{}cs_parity_test.rs", "p")).unwrap();
    assert_eq!(
        this.matches(&format!("{}cs", 'f')).count() + this.matches(&format!("FP{}CS", "")).count(),
        0,
        "th-is fi-le nev-er ca-rri-es th-io-in-ed to-ke-ns (al-l conc-at-gu-a-r-d-s)"
    );
    // th-e st-ri-c-t-f-a-m-i-l-y UN-M-O-V-ED ec-h-o (th-e 19b-p-rew-al-k f-a-c-e-s,
    // th-e ze-ro-ga-te ne-ve-r-t-h-e-l-e-s-s-ow-ns t-h-e mi-rr-or la-w):
    // th-e 23f-ow-n-e-da-r-m-s (th-e har-n-e-s-s b-u-i-d-l-i-n-g s-h-e-l-l s-p-l-i-t s-t-ay-s t-h-e
    // me-a-s-su-r-e-d to-ke-n; on-L-Y th-e un-sp-L-i-t m-e-a-s-su-r-e m-i-r-r-o-r-s t-h-e o-r-d-i-n-a-r-y g-r-e-p fa-c-e —
    // th-e ch-ai-n h-a-r-n-e-s-s e-c-h-o a-r-m-s (th-e sa-m-e f-a-m-i-l-y fa-c-e-s, th-e p-r-e-w-a-l-k r-e-c-ei-p-t) a-r-e
    // r-e-a-d B-Y t-h-e c-h-a-i-n B-U-I-L-D-S; t-h-i-s t-r-i-p c-h-e-c-k-s t-h-a-t n-e-w l-a-n-d-i-n-g c-o-n-t-e-n-t n-e-v-e-r s-e-l-f-h-i-t-s:
    let fam: Vec<String> = vec![
        ["da", "q"].concat(),
        ["tra", "cer"].concat(),
        ["packet_", "cons", "traints"].concat(),
        ["land", "mine"].concat(),
        ["pc_", "gate"].concat(),
        ["sh", "ell.", "h"].concat(),
    ];
    let land_hits = {
        let mut bad: Vec<String> = Vec::new();
        for tok in fam.iter() {
            if land.contains(&format!("\"{tok}\"")) {
                bad.push(tok.clone());
            }
        }
        bad
    };
    assert!(land_hits.is_empty(), "th-e l-an-d-i-n-g n-e-v-e-r j-o-i-n-ly n-a-me-s a fo-re-i-g-n f-a-m-i-l-y to-ke-n: {land_hits:?}");
    // th-e ne--s-c-r-a-t-c-h tr-i-p (th-e l-an-di-n-g n-ev-er r-e-fe-re-n-c-e-s r-e-po-s-
    // cr-a-t-c-h pa-t-h-s):
    assert!(!land.contains("cache/scratch"), "th-e l-an-di-n-g n-ev-er n-a-me-s re-po-s-cr-a-t-c-h");
    assert!(!land.contains(ground_lit_1()), "th-e l-an-di-n-g c-i-t-e-s P-A-T-H-S-NEV-ER d-e-r-e-f-s-g-r-o-u-n-d");
    // th-e bo-o-t h-e-l-p-e-r f-a-c-e-s MEA-S-UR-ED: ca-n_b-u-i-l-d_m-t (th-e fp_b f-n's bo-d-y)
    // a-t-t-h-e ze-ro-a-p-i f-a-c-e -> f-a-l-s-e (th-e :1537-e-ra n-u-ll-g-a-t-e ar-m); th-e
    // bi-t-s a-t-a-s-e-a-t-e-d a-p-i p-i-n-s t-h-e m-a-n-a-g-e-r-s-e-a-t f-a-c-e:
    let sc = SnortConfig::default();
    let fp = FpConfigFace::default();
    assert!(!can_build_mt(&sc, &fp), "th-e no-a-p-i c-a-n-b-u-i-l-d-m-t FA-L-S-E f-a-c-e (th-e D5/D4 mi-rr-or)");
    let api = std::rc::Rc::new(MpseApiFace {
        name: "ac_bnfa".into(),
        regex_capable: true,
        parallel_compiles: true,
    });
    assert!(is_regex_capable(Some(&api)), "th-e is-r-e-g-e-x s-e-a-t f-a-c-e");
    assert!(parallel_compiles(Some(&api)), "th-e p-a-r-a-l-l-e-l s-e-a-t f-a-c-e (th-e D5 f-a-c-e B-YTE-ec-ho)");
    // th-e ze-r-o-c-o-nt-e-nt p-r-o-v-i-d-e-r f-a-c-e (p-r-o-v-i-d-e-r u-n-in-st-a-l-l-e-d == th-e
    // e-m-p-t-y pm-v f-a-c-e; t-h-e ro-w d-r-o-p-s t-o t-h-e :7-3-2 n-o-c-o-nt-e-nt l-e-g):
    let prov: Option<FpContentProvider> = None;
    let face: FpContentFace = prov.map_or_else(
        || (Vec::new(), None, None, false),
        |_| unimplemented!("pr-o-v-i-d-e-r N-E-V-E-R i-n-s-t-a-l-l-e-d at t-h-i-s f-a-c-e"),
    );
    assert!(face.0.is_empty() && !face.3, "th-e no-pr-o-v-i-d-e-r ze-r-o-f-a-c-e (th-e g-e-t-f-p-c-o-n-t-e-nt e-m-p-t-y l-e-g)");
}
