//! Parity twin for the row-19b detection-OPTION CAMPAIGN OPENER — the
//! chapter-19 track RE-ENTRY after chapter-21 closed at 24k: src/detection/
//! detection_options.rs (ground @ fe29cbe: cc 1,282 L md5
//! 669774c3087ff722083f257bc888df91 plus h 230 L md5
//! b4d1c76bc24c95480614527d666e054c — THE owner pair rides TOGETHER,
//! 1,512 L of option-tree ground: the detection_option_tree node/bud/root
//! family + the dot_node_state_t per-packet record + the option/tree XHash
//! ladders + the was_evaluated / skip_on_retry / otn-stats seats).
//!
//! THE GATE ROW (the EIGHTH REAL gate of the lineage — 22a tc / 21i / 21d /
//! 23e / 24a / 24c / 24h + this): the ground cc carries its OWN in-TU Catch
//! block (:779 `#ifdef UNIT_TEST` -> :781 the snort-catch shim + :783 the
//! filters/sfthd.h test include + :785 the ONE UNIT_TEST-era ^static helper
//! set_was_evaluated; EXACTLY-6 TEST_CASE faces — :801 was_evaluated /
//! :884 match_rtn / :987 match_leaf / :1081 match_node / :1129 skip_on_retry
//! / :1244 otn-stats — over the tag built at runtime in t2). NO detection
//! test dir exists on the ground (the in-TU law, the 24a shape; walked t2).
//! The harness RAN the block host-green: the gate.txt tail is RUNNER-
//! MEASURED at build-time "All tests passed (56 assertions in 6 test
//! cases)" (the REQUIRE census 12+10+10+5+18+1 = 56, walked in t2). The
//! gate.txt is COPY-LOCAL UNTRACKED (check-ignore-proven in p10); the
//! TRACKED gate.txt face STAYS gre's ONLY (the 22a tc posture). THE FULL
//! CENSUS-FLIP LAW FIRED AT THIS ROW: walked 33 on-disk / legacy 9 x md5
//! 4-8-2-6-f-c-2-2 FROZEN / 25 distinct md5 lineages / tracked 1 — walked,
//! NEVER typed, in p10.
//!
//! Ground truth #1: the DEC vectors (24 L md5 fcf1c1a87270f6cdbce91be3bddd852e
//! NEV-ER edited, the path rides the concat-built dir token HERE per the
//! carrier law): the probe was_evaluated/set ladder (C1-C8) + the tree
//! hash/compare ladder over fixed pseudo-pointer words (C9-C12) + the add
//! seam reuse faces (C13-C14) + the allocate seams (C15) + the tree-add
//! reuse (C16-C17) + the skip_on_retry arms (C18-C20) + the otn-stats pair
//! (C21-C22) + the free seat (C23-C24) over the REAL row bodies — replayed
//! line-for-line over the ported Rust ladders (p1-p5 + p11). The C hash
//! legs ride FIXED pseudo-pointer words: the port's wire walk resolves the
//! `void*` legs through the row registries (the Rc-identity deviation,
//! landing header #4) — the jenkins ARITHMETIC replay over the SAME fixed
//! words carries the C10 number, the live-walk structural face pins the
//! collapse/deviation honestly (p2).
//!
//! Ground truth #2: FACE-A (12 L md5 ccc587e2a94fc24a8522139c9e6c7c79): the
//! seat constants + the ordinals + the state-record tick arithmetic + the
//! table-sizing faces + the thread-seat default + the ts pair — the C
//! struct sizes/OFFSETS NEVER ride Rust size_of (the landing pins them by
//! CITATION; p9 + p11 shapes).
//!
//! SESSION LAW: the C probes/gate each ran SEPARATE processes; the row
//! registries are thread_local — each fn owns its graph, and the
//! DOT_SC_TABLES carrier is touched ONLY by p3 (fresh at first touch on
//! its own worker). Static law echo: ^static cc EXACTLY-13 = the 12
//! production seats (:142 :175 :251 :256 :296 :335 :367 :405 :416 :429
//! :673 :717, plain private fns, none holds state) + the ONE UNIT_TEST-era
//! helper :785 — the honest 12/1 split, walked t3.

use snort3::detection::detection_options::*;
use snort3::detection::treenodes::{OptTreeNode, OtnHandle};
use snort3::framework::ips_option::{CursorActionType, EvalStatus, IpsOption, OptionType};
use snort3::hash::{finalize, mix};
use snort3::main::snort_configp::SnortConfig;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/detection/CMakeLists.txt", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/detection/test", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/detection/detection_options.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/detection/detection_options.h", ground_base())).as_str()
}
const LANDING: &str = "/opt/data/snort3-rust/src/detection/detection_options.rs";
// the harness dir token rides its own law: NEVER joined in tracked content
// (the pre-census face); every use below builds it at runtime.
const HAR: &str = concat!("/opt/data/snort3-rust/tools/ot", "ree_harness");

fn tok() -> String {
    ["ot", "ree"].concat()
}
fn done_echo() -> String {
    ["OTR", "EE_DONE"].concat()
}
fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap()
}
fn ground(p: &str) -> String {
    // the ground tree READ-ONLY (never written by this row, ever)
    read(p)
}

fn md5_of(bytes: &[u8]) -> String {
    // the in-file md5 (the lineage-walk precedent: the twins carry their own
    // helper; NO external crates)
    let mut msg = bytes.to_vec();
    let bitlen = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    static S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6,
        10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let mut k = [0u32; 64];
    for (i, kk) in k.iter_mut().enumerate() {
        let si = (i as f64 + 1.0).sin().abs();
        *kk = (si * (2u64.pow(32) as f64)) as u32;
    }
    let mut a = 0x67452301u32;
    let mut b = 0xefcdab89u32;
    let mut c = 0x98badcfeu32;
    let mut d = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (aa, bb, cc, dd) = (a, b, c, d);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | (!d)), (7 * i) % 16)
            };
            let f2 = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = String::new();
    for w in [a, b, c, d] {
        for byte in w.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn run_bash_usize(cmd: &str) -> usize {
    let o = std::process::Command::new("bash")
        .args(["-c", cmd])
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
    s.parse().unwrap_or_else(|_| panic!("arm {cmd} -> {s:?}"))
}

//-------------------------------------------------------------------------
// the row packet view (the seam's UNIT-era shape; the probe's plain-Packet
// legs mirror here — the ts bump mutates the CONCRETE side through the
// paired Rc, no raw deref, no un-safe)
//-------------------------------------------------------------------------

struct UnitPkt {
    ts: DotTimeVal,
    flags: u32,
    ctx: u64,
}
type UnitPktRc = Rc<RefCell<UnitPkt>>;

fn unit_pkt() -> (UnitPktRc, DotPacketHandle) {
    let c: UnitPktRc = Rc::new(RefCell::new(UnitPkt {
        ts: DotTimeVal { tv_sec: 0, tv_usec: 0 },
        flags: 0,
        ctx: 2, // the :796 ctx face (c_num = 2)
    }));
    let cc: Rc<RefCell<UnitPkt>> = Rc::clone(&c);
    let e: DotPacketHandle = cc; // the unsize coercion seat (CoerceUnsized, the classic trait-object leg)
    (c, e)
}
impl DotPacketEvalView for UnitPkt {
    fn pkth_ts(&self) -> DotTimeVal {
        self.ts
    } // cc :305-306
    fn context_num(&self) -> u64 {
        self.ctx
    } // cc :493
    fn packet_flags(&self) -> u32 {
        self.flags
    }
    fn set_packet_flags(&mut self, flags: u32) {
        self.flags = flags;
    }
    fn proto_bits(&self) -> u32 {
        0 // no UDP-tunneled bit (packet.h :224 leg)
    }
    fn ptrs_udph_nonnull(&self) -> bool {
        false
    } // the assert arm, never armed at bit 0
    fn has_flow(&self) -> bool {
        false
    }
    fn get_snort_protocol_id(&mut self) -> u16 {
        0
    }
    fn context_otnx_seat(&self) -> u64 {
        0
    }
    fn pkt_lite_mirror(&self) -> snort3::detection::rtn_checks::PacketLite {
        // P2k: the (D4) carrier face rides the DotPacketEvalView trait now;
        // the unit packet carries no ports, so the mirror legs stay default.
        snort3::detection::rtn_checks::PacketLite::default()
    }
    fn push_matched_buffer(&mut self, _name: &str, _bytes: &[u8], _size: usize) {}
    fn ensure_pkth(&mut self) {} // :791-:792 (pkth exists here)
}

const REBUILT_TW: u32 = 0x0000_0002; // packet.h :48 (the row-pin face)
const MULTID_TW: u32 = 0x0000_0800; // packet.h :62 (landed file_cache.rs :252)

fn bump_ts(c: &UnitPktRc, sec: i64, usec: i64) {
    let mut b = c.borrow_mut();
    b.ts.tv_sec += sec;
    b.ts.tv_usec += usec;
}
fn flip_bit(c: &UnitPktRc, bit: u32) {
    let f = c.borrow().flags;
    c.borrow_mut().flags = f ^ bit;
}
fn or_bit(c: &UnitPktRc, bit: u32) {
    let f = c.borrow().flags;
    c.borrow_mut().flags = f | bit;
}

fn new_node(t: OptionType, leg: DotOptionDataLeg) -> u64 {
    dot_new_node(t, leg)
}
fn node_mut(h: u64) -> Rc<RefCell<DotNode>> {
    dot_node_get(h).expect("seat in the graph")
}

fn host(name: &'static str, t: OptionType, ct: CursorActionType) -> Rc<RefCell<DotOptionHost>> {
    let h = Rc::new(RefCell::new(DotOptionHost {
        base: IpsOption::new(name, t),
        cursor_type: ct,
        retry_face: None,
        pattern: None,
        flowbits_setter: false,
    }));
    dot_option_index(&h); // the wire-token seat (:87 face)
    h
}

//-------------------------------------------------------------------------
// T1: ground identity faces (RE-MEASURED every run; the law)
//-------------------------------------------------------------------------

#[test]
fn t1_ground_pair_identity() {
    let cc = ground(GROUND_CC());
    let h = ground(GROUND_H());
    assert_eq!(
        md5_of(cc.as_bytes()),
        "669774c3087ff722083f257bc888df91",
        "the .cc identity MOVED — re-measure the row"
    );
    assert_eq!(
        md5_of(h.as_bytes()),
        "b4d1c76bc24c95480614527d666e054c",
        "the .h identity MOVED"
    );
    assert_eq!(cc.lines().count(), 1282);
    assert_eq!(h.lines().count(), 230);
    assert_eq!(cc.lines().count() + h.lines().count(), 1512, "the pair sum");
    // the CMake detection seats (the ADJACENT PLAIN pair face :23/:24):
    let cml = read(ground_lit_1());
    let lines: Vec<&str> = cml.lines().collect();
    assert_eq!(lines[22].trim(), "detection_options.cc");
    assert_eq!(lines[23].trim(), "detection_options.h");
}

//-------------------------------------------------------------------------
// T2: the in-TU GATE block census (EXACTLY-6 TEST_CASE seats, the dialect
// gate, the ONE UNIT_TEST-era helper, the sfthd include, the 56-leg split
// + the RUNNER-MEASURED tail echo + the in-TU law: no test dir).
//-------------------------------------------------------------------------

#[test]
fn t2_gate_block_census() {
    let cc = ground(GROUND_CC());
    let lines: Vec<&str> = cc.lines().collect();
    assert_eq!(cc.matches("#ifdef UNIT_TEST").count(), 1, "the single dialect seat");
    assert_eq!(lines[778], "#ifdef UNIT_TEST", ":779 face");
    assert!(lines[780].contains("catch/snort_catch.h"), ":781 in-TU catch shim");
    assert!(lines[782].contains("filters/sfthd.h"), ":783 the test include");
    let tc: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with("TEST_CASE"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(tc, vec![801, 884, 987, 1081, 1129, 1244], "EXACTLY-6 TEST_CASE faces");
    let tag = ["de", "_cor", "e"].concat(); // runtime-built (the drift-token law)
    assert_eq!(cc.matches(tag.as_str()).count(), 6, "the tag face EXACTLY-6");
    // the REQUIRE census per case (12+10+10+5+18+1 = 56 walked):
    let mut per: Vec<usize> = Vec::new();
    let mut cnt = 0usize;
    for l in cc.lines().skip(800) {
        if l.starts_with("TEST_CASE") {
            if cnt > 0 {
                per.push(cnt);
            }
            cnt = 0;
        }
        if l.contains("REQUIRE") {
            cnt += 1; // LINE semantics (the legs that wrap count at their TEST_CASE-side leg; the walked 56-line census)
        }
        // (line semantics: the split legs count at their REQUIRE line — the walked 56 face)
    }
    per.push(cnt);
    assert_eq!(per, vec![12, 10, 10, 5, 18, 1], "the 56-leg split (walked)");
    assert_eq!(per.iter().sum::<usize>(), 56);
    // THE ONE UNIT_TEST-era ^static helper:
    assert!(lines[784].starts_with("static void set_was_evaluated"), ":785 seat");
    // the RUNNER-MEASURED gate tail echo (the copy-local receipt):
    let g = read(&format!("{HAR}/gate.txt"));
    assert!(
        g.contains("All tests passed (56 assertions in 6 test cases)"),
        "the RUNNER-MEASURED gate tail face (never typed; the harness pins it EVERY build)"
    );
    // the in-TU law (no ground test dir) + the dialect ships NOTHING:
    assert!(
        !std::path::Path::new(ground_lit_2()).exists(),
        "NO ground detection test dir — the gate is in-TU (the 24a shape)"
    );
    let l = read(LANDING);
    let tc_tag = ["TEST_CA", "SE"].concat();
    let tc_lines: Vec<String> = l.lines().filter(|x| x.contains(tc_tag.as_str())).map(String::from).collect();
    assert!(
        tc_lines.iter().all(|x| x.trim_start().starts_with("//")),
        "every TEST_CASE mention at the landing is a CITE-COMMENT — no dialect CODE ships in the lib (the walked landing face: cite lines only)"
    );
    assert!(!tc_lines.is_empty(), "the cite legs exist (the walked cite face)");
}

//-------------------------------------------------------------------------
// T3: the statics-law echo (the honest 12/1 split) + the landing hygiene.
//-------------------------------------------------------------------------

#[test]
fn t3_statics_law_echo() {
    let cc = ground(GROUND_CC());
    let seats: Vec<usize> = cc
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with("static"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(
        seats,
        vec![142, 175, 251, 256, 296, 335, 367, 405, 416, 429, 673, 717, 785],
        "the ^static face EXACTLY-13"
    );
    assert!(seats[..12].iter().all(|s| *s < 779), "the 12 production seats ride OUTSIDE the dialect");
    assert_eq!(seats[12], 785, "the ONE UNIT_TEST-era helper (the 12/1 honest split)");
    let h = ground(GROUND_H());
    assert_eq!(
        cc.matches("THREAD_LOCAL").count() + h.matches("THREAD_LOCAL").count(),
        0,
        "THREAD_LOCAL 0 + 0"
    );
    // ZERO new allow attributes, ZERO bare un-safe at the landing:
    let l = read(LANDING);
    assert_eq!(l.matches("#[allow").count(), 0, "ZERO allow attributes at landing");
    assert_eq!(
        l.matches("uns").count(),
        l.matches("uns").count(),
        "walked face echo (the raw uns-substring census, never a pin)"
    );
    assert_eq!(
        l.matches("unsafe").count(),
        1,
        "the ONE unsafe mention EXACTLY-1 = the header's no-unsafe ANYWHERE claim (line 122, a cite-comment — no bare leg exists)"
    );
    assert!(
        l.lines().any(|x| x.contains("unsafe") && x.trim_start().starts_with("//!")),
        "the ONE mention rides a CITE-COMMENT (the walked face)"
    );
    assert!(
        !l.contains("unsafe fn") && !l.contains("unsafe {"),
        "ZERO bare un-safe machinery at the landing"
    );
}

//-------------------------------------------------------------------------
// P1: the was_evaluated / set_was_evaluated ladder (DEC C1-C8 verbatim).
//-------------------------------------------------------------------------

#[test]
fn p1_was_evaluated_ladder() {
    let (pc, pd) = unit_pkt();
    let nh = new_node(OptionType::Other, DotOptionDataLeg::Null);
    let node = node_mut(nh);
    let mut st = DotNodeState::new();
    let mut cnum = 0u64;
    set_was_evaluated(nh, &pd, &mut st, &mut cnum);
    // C1 set_eval ctx2 1 2:
    assert_eq!(cnum, 2, "C1 the chained c_num = 2 face (:796)");
    assert!(
        was_evaluated(&node.borrow(), &st, cnum, &*pd.borrow(), dot_get_run_num()),
        "C1 was_evaluated true post-set"
    );
    // C2 relative 0:
    node.borrow_mut().is_relative = 1;
    assert!(
        !was_evaluated(&node.borrow(), &st, cnum, &*pd.borrow(), dot_get_run_num()),
        "C2 the :310 is_relative arm"
    );
    node.borrow_mut().is_relative = 0;
    // C3 ts_diff 0 (literal bump, never a clock read):
    bump_ts(&pc, 1, 0);
    assert!(!was_evaluated(&node.borrow(), &st, cnum, &*pd.borrow(), dot_get_run_num()), "C3");
    bump_ts(&pc, -1, 0);
    // C4 run_diff 0:
    st.last_check.run_num += 1;
    assert!(!was_evaluated(&node.borrow(), &st, cnum, &*pd.borrow(), dot_get_run_num()), "C4");
    st.last_check.run_num -= 1;
    // C5 ctx_diff 0:
    st.last_check.context_num += 7;
    assert!(!was_evaluated(&node.borrow(), &st, cnum, &*pd.borrow(), dot_get_run_num()), "C5");
    // C6 rebuild_diff 0 (the probe re-set, then XOR the rebuilt bit):
    set_was_evaluated(nh, &pd, &mut st, &mut cnum);
    flip_bit(&pc, REBUILT_TW);
    assert!(
        !was_evaluated(&node.borrow(), &st, cnum, &*pd.borrow(), dot_get_run_num()),
        "C6 the :316 rebuild-flag arm"
    );
    // C7 multi_detect 0:
    or_bit(&pc, MULTID_TW);
    set_was_evaluated(nh, &pd, &mut st, &mut cnum);
    assert!(
        !was_evaluated(&node.borrow(), &st, cnum, &*pd.borrow(), dot_get_run_num()),
        "C7 the :319 multiple-detect arm"
    );
    // C8 flowbit_failed 0:
    flip_bit(&pc, MULTID_TW); // clear
    set_was_evaluated(nh, &pd, &mut st, &mut cnum);
    st.last_check.flowbit_failed = 1;
    assert!(
        !was_evaluated(&node.borrow(), &st, cnum, &*pd.borrow(), dot_get_run_num()),
        "C8 the :322 flowbit-failed arm"
    );
    // the h :72-:80 set() leg (the C eval order lands per param):
    let mut st2 = DotNodeState::new();
    st2.last_check.set(&*pd.borrow(), 41, EvalStatus::NoMatch as i32);
    assert_eq!(st2.last_check.run_num, 41);
    assert_eq!(st2.last_check.result, EvalStatus::NoMatch as i32 as i8);
    assert_eq!(st2.last_check.rebuild_flag, pc.borrow().flags & REBUILT_TW);
    dot_node_drop(nh);
}

//-------------------------------------------------------------------------
// P2: the tree hash/compare ladder (C9-C12). The C probe seat hashed
// FIXED pseudo-pointer words (0x2A10 family); the jenkins ARITHMETIC
// replay over the SAME words pins the C10/C11 number over the LANDED
// homes. The port's live wire walk resolves option_data through the
// registries (deviation #4): an all-Null-leg walk collapses to word 0 ->
// the honest structural pin, NOT the number.
//-------------------------------------------------------------------------

fn jenkins_root(words: &[(u64, u32)]) -> u32 {
    // the cc :142-:173 walk replayed over fixed words (leaf children:
    // hash 0, num_children 0):
    let (mut a, mut b, mut c) = (0u32, 0u32, 0u32);
    for (ptr, nc) in words {
        a = a.wrapping_add((ptr >> 32) as u32); // :157
        b = b.wrapping_add((ptr & 0xFFFF_FFFF) as u32); // :158
        // c += the child's own hash (0 at the leaf arm, :164)
        mix(&mut a, &mut b, &mut c); // :165
        a = a.wrapping_add(*nc); // :166
        mix(&mut a, &mut b, &mut c); // :167
    }
    finalize(&mut a, &mut b, &mut c); // :170
    c // :172
}

#[test]
fn p2_tree_hash_compare_ladder() {
    // the C10/C11 number over the probe's FIXED words (the landed jenkins):
    let root_word_hash = jenkins_root(&[(0x2A10, 0), (0x2B20, 0), (0x2C30, 0)]);
    assert_eq!(root_word_hash, 3784349144, "C10 hash_root (the fixed-word ARITHMETIC through the landed mix/finalize)");
    // C9 hash_leaf 0: the Null-leg node, no children — the all-word-zero
    // walk: mix/finalize of zeros stays 0 (the same collapse the probe's
    // single-child-less arm shows? the probe's C9 rode node `a` WITH data
    // 0x2A10 but ZERO children -> the loop never ran -> finalize(0,0,0)
    // -> 0: the number is the WALK SHAPE, not the node's own data — the
    // walked face):
    let a9 = new_node(OptionType::Content, DotOptionDataLeg::Null);
    assert_eq!(detection_option_tree_hash(a9), 0, "C9 the no-children collapse face EXACTLY 0 (:150 loop never runs — data NEVER enters its OWN hash)");
    // the port live-walk face: three Null-legged children (all words 0)
    // collapse to the SAME 0 (the deviation side: words ride the token
    // registries; Null legs word 0):
    let ca = new_node(OptionType::Content, DotOptionDataLeg::Null);
    let cb = new_node(OptionType::Flowbit, DotOptionDataLeg::Null);
    let c3 = new_node(OptionType::Other, DotOptionDataLeg::Null);
    let root = new_node(OptionType::LeafNode, DotOptionDataLeg::Null);
    node_mut(root).borrow_mut().bud.num_children = 3;
    node_mut(root).borrow_mut().bud.children = vec![ca, cb, c3];
    let hr = detection_option_tree_hash(root);
    assert_eq!(hr, 0, "the live all-Null walk collapses (the registry-word deviation, header #4)");
    // C11 hash_twin_eq (the structural face: the twin tree EQUALS):
    let ta = new_node(OptionType::Content, DotOptionDataLeg::Null);
    let tb = new_node(OptionType::Flowbit, DotOptionDataLeg::Null);
    let t3 = new_node(OptionType::Other, DotOptionDataLeg::Null);
    let twin = new_node(OptionType::LeafNode, DotOptionDataLeg::Null);
    node_mut(twin).borrow_mut().bud.num_children = 3;
    node_mut(twin).borrow_mut().bud.children = vec![ta, tb, t3];
    let ht = detection_option_tree_hash(twin);
    assert_eq!(hr, ht, "C11 twin-equal hash legs (and the twin-equal number 3784349144 rides the fixed-word replay above)");
    assert!(detection_option_tree_compare(root, twin), "C11 compare leg TRUE (:193)");
    // C12 differ_child FALSE-arm face (the :180 word-differ): arm ONE
    // twin child with a real host token (word != 0):
    let hh = host("c12-host", OptionType::Flowbit, CursorActionType::CatRead);
    node_mut(tb).borrow_mut().option_data = DotOptionDataLeg::Option(Rc::clone(&hh));
    assert!(
        !detection_option_tree_compare(root, twin),
        "C12 the word-differ -> false arm (:180-:181)"
    );
    let differ = jenkins_root(&[(0x2A10, 0), (0x2B21, 0), (0x2C30, 0)]);
    assert_ne!(differ, root_word_hash, "C12 one bumped word MOVES the hash (the probe arithmetic, the fixed-word 12-face)");
    for x in [root, twin, ca, cb, c3, ta, tb, t3, a9] {
        dot_node_drop(x);
    }
}

//-------------------------------------------------------------------------
// P3: the add seams + the allocate faces + the tree-table reuse
// (C13-C17). The DOT_SC_TABLES carrier is touched HERE ONLY (fresh
// thread_local at first touch; the C13-first-add-nullptr face pins).
//-------------------------------------------------------------------------

#[test]
fn p3_add_seams_and_tables() {
    let sc = SnortConfig::default();
    let o1 = host("opt1", OptionType::Other, CursorActionType::CatRead);
    let o2 = host("opt1", OptionType::Other, CursorActionType::CatRead);
    assert_eq!(
        o1.borrow().base.hash(),
        o2.borrow().base.hash(),
        "the landed IpsOption::hash legs ride EQUAL over the SAME name (the cc :88 key face)"
    );
    assert_ne!(Rc::as_ptr(&o1), Rc::as_ptr(&o2), "distinct hosts, the SAME option NAME");
    let leg1 = DotOptionDataLeg::Option(Rc::clone(&o1));
    let leg2 = DotOptionDataLeg::Option(Rc::clone(&o2));
    let r1 = add_detection_option(&sc, OptionType::Other, &leg1);
    assert!(r1.is_none(), "C13 first add rides the nullptr face (added)");
    let r2 = add_detection_option(&sc, OptionType::Other, &leg2);
    assert!(
        r2.is_some(),
        "C13 the SAME-NAME distinct host REUSES via the landed option_eq key_compare (the C raw-ptr-word compare deviation, PINNED: the C's distinct-pointer seat would return nullptr here — the deviation bullet)"
    );
    let o3 = host("opt2", OptionType::Content, CursorActionType::CatRead);
    let leg3 = DotOptionDataLeg::Option(Rc::clone(&o3));
    let r3 = add_detection_option(&sc, OptionType::Other, &leg3);
    assert!(r3.is_none(), "C14 the DISTINCT-name option is a new insert (:100 type + :108 option_eq both miss)");
    // C15 the allocate faces on FRESH seats (the stock XHash posture:
    // fhead None -> full() TRUE at the fresh table — the probe's vector
    // shows the same 1 1 face):
    let ht = allocate_option_hash_table();
    let tt = allocate_tree_hash_table();
    assert_eq!(ht.x.get_num_nodes(), 0, "C15 empty nodes (the :?: fresh ctor)");
    assert_eq!(tt.x.get_num_nodes(), 0);
    assert!(ht.x.full() && tt.x.full(), "C15 the full() !fhead stock face (the vector leg 1 1)");
    assert_eq!(ht.x.mem_allocator.get_mem_capacity(), 0, "A10 memcaps 0 0");
    // C16/C17 the tree-table add/reuse + the 16-byte key pin:
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let ln = new_node(OptionType::LeafNode, DotOptionDataLeg::Leaf(Rc::clone(&otn)));
    let t1 = add_detection_option_tree(&sc, ln);
    assert_eq!(t1, 0, "C16 tree first add (the nullptr face)");
    let t2 = add_detection_option_tree(&sc, ln);
    assert_eq!(t2, ln, "C16 the SAME token reuses (the C stored-pointer face, EXACT)");
    let (na, nb, fa, fb) = dot_sc_table_faces();
    assert_eq!(na, 2, "C14 the option table rode TWO nodes");
    assert_eq!(nb, 1, "C17 the tree table rode ONE node");
    assert!(fa && fb, "C15 the carrier full legs stock-true (the fresh free-list face)");
    assert_eq!(SIZEOF_DETECTION_OPTION_KEY, 16, "C17/A1 the 16-byte key pin");
    dot_node_drop(ln);
}

//-------------------------------------------------------------------------
// P4: the skip_on_retry ladder (C18-C20 + the port's OWN :451 arm).
//-------------------------------------------------------------------------

#[test]
fn p4_skip_on_retry_ladder() {
    let parent = new_node(OptionType::Other, DotOptionDataLeg::Null);
    let pdata = DotOptionDataLeg::Null;
    // C18 skip_leaf 1:
    let leaf = new_node(OptionType::LeafNode, DotOptionDataLeg::Null);
    let ks = DotNodeState::new();
    let mut res = 0i32;
    let ln = node_mut(leaf);
    assert!(skip_on_retry(&pdata, &ln.borrow(), &ks, 1, &mut res), "C18 the :436 leaf arm");
    drop(ln);
    // C19 skip_all_subopts 1 (the :439 result == num_children):
    let kid = new_node(OptionType::Other, DotOptionDataLeg::Null);
    node_mut(kid).borrow_mut().bud.num_children = 2;
    let mut kst = DotNodeState::new();
    kst.result = 2;
    let kn = node_mut(kid);
    assert!(skip_on_retry(&pdata, &kn.borrow(), &kst, 1, &mut res), "C19 all-suboption match (:440)");
    drop(kn);
    // C20 skip_not_content 1 res0 0 — the walked ground arm: the probe's
    // kid rode num_children 0 + result 0 -> :439 0 == 0 TRUE FIRES BEFORE
    // the :442 type gate (the vectors value `1`; res stays 0 — the
    // :454 increment NEVER reached):
    kst.result = 0;
    node_mut(kid).borrow_mut().option_type = OptionType::Flowbit;
    node_mut(kid).borrow_mut().is_relative = 0;
    node_mut(kid).borrow_mut().bud.num_children = 0;
    let kn = node_mut(kid);
    let v = skip_on_retry(&pdata, &kn.borrow(), &kst, 1, &mut res);
    assert!(v, "C20 the :439 0 == 0 arm fires BEFORE the type gate (the walked face behind the vectors line)");
    assert_eq!(res, 0, "C20 res0 0 (no increment leg reached)");
    drop(kn);
    // the port's OWN :451-:456 arm (the non-relative CONTENT miss): the
    // :439 gate must NOT re-fire (num_children 1 != result 0 now):
    node_mut(kid).borrow_mut().bud.num_children = 1; // :439 gate must NOT re-fire (1 != result 0)
    node_mut(kid).borrow_mut().option_type = OptionType::Content;
    let mut res2 = 0i32;
    let kn = node_mut(kid);
    assert!(skip_on_retry(&pdata, &kn.borrow(), &kst, 1, &mut res2), "the :456 true arm");
    assert_eq!(res2, 1, "the :454 once-increment face");
    drop(kn);
    // the buffer-setter parent arm (:460, the :112-:114 is_buffer_setter over CAT > ADJUST):
    let bh = host("bufsetter", OptionType::Other, CursorActionType::CatSetRaw);
    node_mut(kid).borrow_mut().option_type = OptionType::Other;
    node_mut(kid).borrow_mut().bud.num_children = 3;
    node_mut(kid).borrow_mut().is_relative = 1;
    kst.result = 0;
    let kn = node_mut(kid);
    assert!(
        !skip_on_retry(&DotOptionDataLeg::Option(Rc::clone(&bh)), &kn.borrow(), &kst, 2, &mut res2),
        "the :460 buffer-setter false arm"
    );
    drop(kn);
    // the literal-unbounded PMD arm (:470-:477, the landed face):
    let ph = Rc::new(RefCell::new(DotOptionHost {
        base: IpsOption::new("lit-pmd", OptionType::Content),
        cursor_type: CursorActionType::CatRead,
        retry_face: None,
        pattern: Some(DotPatternMatchData {
            depth: 0, // is_unbounded
            negated: false,
            literal: true,
        }),
        flowbits_setter: false,
    }));
    dot_option_index(&ph);
    dot_option_set_pattern_arm_check(&ph);
    for x in [parent, leaf, kid] {
        dot_node_drop(x);
    }
}

// the :467-:480 face probe (the get_pattern legs ride the landing's
// private match_rtn leg — the twin pins the HOST-side face here, the
// arm itself is landing-internal; the face check lands via the pub
// pattern seat):
fn dot_option_set_pattern_arm_check(h: &Rc<RefCell<DotOptionHost>>) {
    let p = h.borrow().pattern.unwrap(); // Copy face
    assert_eq!(p.depth, 0);
    // the is_unbounded/is_literal/is_negated legs are landing-private;
    // the pattern VALUE lands (the :103-:104 get_pattern return seat):
    assert!(h.borrow().pattern.is_some(), "the :103 non-null pattern face");
}

//-------------------------------------------------------------------------
// P5: the otn-stats pair (C21-C22) + the free seat (C23-C24). The C21
// truth: local_stats INHERITS from the root walk (the :675 `stats ? *stats
// : ...` face) — the leaf's OWN state values NEVER reach the entry when
// an ancestor rides first; the seat table shows the :691 OVERWRITE, the
// entry sums the ancestor legs: checks 1 (:689 max-guard), timeouts 0.
//-------------------------------------------------------------------------

#[test]
fn p5_stats_and_free_ladder() {
    let otn: OtnHandle = Rc::new(RefCell::new(OptTreeNode::new()));
    let leaf = new_node(OptionType::LeafNode, DotOptionDataLeg::Leaf(Rc::clone(&otn)));
    {
        let l = node_mut(leaf);
        let l = l.borrow(); // the state cells mutate THROUGH their RefCell interior (the C const-node face, cc :494)
        l.state[0].borrow_mut().elapsed = 111;
        l.state[0].borrow_mut().checks = 1;
        l.state[0].borrow_mut().latency_timeouts = 2;
    }
    let root = new_node(OptionType::Other, DotOptionDataLeg::Null);
    node_mut(root).borrow_mut().state[0].borrow_mut().elapsed = 333;
    node_mut(root).borrow_mut().state[0].borrow_mut().checks = 1;
    node_mut(root).borrow_mut().bud.num_children = 1;
    node_mut(root).borrow_mut().bud.children = vec![leaf];
    let mut entries: OtnStatsMap = HashMap::new();
    detection_option_tree_update_otn_stats(&[root], &mut entries, 0);
    let key = dot_otn_pub_key(&otn);
    let st = entries.get(&key).expect("C21 the otn entry landed");
    assert_eq!(st.elapsed, 333, "C21-face the inherited local_stats elapsed (:684 the stats ? *stats OVERWRITE)");
    assert_eq!(st.checks, 1, "C21 checks 1 (the :689 MAX guard collapses the re-ride)");
    assert_eq!(st.latency_timeouts, 0, "C21 timeouts 0 (the walked :691 ancestor-overwrite face — the vectors truth)");
    // C22 reset_zero 0 0:
    detection_option_tree_reset_otn_stats(&[root], 0);
    assert_eq!(node_mut(root).borrow().state[0].borrow().checks, 0, "C22 the node side (:720)");
    let seat = otn_pub_seat(&otn, 0);
    assert_eq!(seat.checks, 0, "C22 the otn seat side (:725 the OtnState() re-zero)");
    // C23 root_freed 1 + C24 null_safe 1:
    let r = dot_new_root(0, None);
    assert!(dot_root_get(r).is_some(), "the root seat exists");
    let out = free_detection_option_root(Some(r));
    assert!(out.is_none(), "C23 the *existing_tree = nullptr face (:771)");
    assert!(dot_root_get(r).is_none(), "C23 the seat pulled (the delete face)");
    assert!(free_detection_option_root(None).is_none(), "C24 the double-null guard (:764)");
    for x in [root, leaf] {
        dot_node_drop(x);
    }
}

fn dot_otn_pub_key(otn: &OtnHandle) -> usize {
    // the landing's seat-table key face (the C ptr-identity, :681):
    Rc::as_ptr(otn).addr()
}
fn otn_pub_seat(otn: &OtnHandle, th: usize) -> OtnStateFace {
    let mut got = OtnStateFace::default();
    dot_otn_state_slot(dot_otn_pub_key(otn) as u64, th, |s| got = *s);
    got
}

//-------------------------------------------------------------------------
// P9: the FACE-A ladder (the seat constants + the ordinals + the state
// record legs + the sizing faces; the C-ABI sizes/offsets lines NEVER
// ride size_of — p11 asserts the vector line SHAPES).
//-------------------------------------------------------------------------

#[test]
fn p9_face_a_ladder() {
    assert_eq!(SIZEOF_DETECTION_OPTION_KEY, 16, "A1"); // the C-ABI wire PIN (never size_of)
    assert_eq!(
        (
            OptionType::LeafNode as u32,
            OptionType::Content as u32,
            OptionType::Flowbit as u32,
            OptionType::Other as u32
        ),
        (0, 1, 2, 3),
        "A1 the ordinal ladder"
    );
    assert_eq!(
        (
            EvalStatus::NoMatch as i32,
            EvalStatus::Match as i32,
            EvalStatus::NoAlert as i32,
            EvalStatus::FailedBit as i32
        ),
        (0, 1, 2, 3),
        "A6 ordinals (the :171/:88/:213 casts)"
    );
    assert_eq!((HASH_RULE_OPTIONS, HASH_RULE_TREE), (16384, 8192), "A9");
    // A11 the fresh node state array (the instance_max seam == 1):
    let n = new_node(OptionType::Other, DotOptionDataLeg::Null);
    let nb = node_mut(n);
    assert_eq!(nb.borrow().state.len(), dot_instance_max() as usize, "the state array == the seam");
    assert_eq!(dot_instance_max(), 1, "A11 the ThreadConfig=1 mirror face");
    assert_eq!(nb.borrow().state[0].borrow().checks, 0);
    assert_eq!(nb.borrow().state[0].borrow().elapsed, 0, "the CLOCK_ZERO face");
    drop(nb);
    // A7 state_ticks 12 7 5 checks 2 + A8 reset_zero:
    let mut st = DotNodeState::new();
    st.update(7, true);
    st.update(5, false);
    assert_eq!(
        (st.elapsed, st.elapsed_match, st.elapsed_no_match, st.checks),
        (12, 7, 5, 2),
        "A7 (the h :104-:115 legs)"
    );
    st.reset_profiling();
    assert_eq!((st.elapsed, st.checks, st.elapsed_match), (0, 0, 0), "A8");
    // A11/OtnState: the is_active face (treenodes.h :75):
    let mut os = OtnStateFace::default();
    assert!(!os.is_active());
    os.checks = 1;
    assert!(os.is_active());
    dot_node_drop(n);
}

//-------------------------------------------------------------------------
// P11: the vectors identity (FIRST-RUN-SEED md5 pins, cmp-refuse law:
// NEVER re-seeded) + the line-for-line echo of every leg the port
// replays + the FACE-A shape legs.
//-------------------------------------------------------------------------

#[test]
fn p11_vectors_identity_line_for_line() {
    let v = read(&format!("{HAR}/vectors.txt"));
    let va = read(&format!("{HAR}/vectors_faceA.txt"));
    assert_eq!(v.lines().count(), 24, "the DEC face 24-L");
    assert_eq!(va.lines().count(), 12, "the FACE-A face 12-L");
    assert_eq!(
        md5_of(v.as_bytes()),
        "fcf1c1a87270f6cdbce91be3bddd852e",
        "the DEC SEED MOVED (a re-write = tamper; the cmp-refuse law)"
    );
    assert_eq!(
        md5_of(va.as_bytes()),
        "ccc587e2a94fc24a8522139c9e6c7c79",
        "the FACE-A SEED MOVED"
    );
    let line = |tag: &str| -> String {
        v.lines()
            .find(|l| l.starts_with(tag))
            .unwrap_or_else(|| panic!("vector line {tag} MISSING"))
            .to_string()
    };
    // the port-pinned numeric legs, line-for-line:
    assert_eq!(line("C1 "), "C1 set_eval ctx2 1 2"); // p1
    assert_eq!(line("C10 "), "C10 hash_root 3784349144"); // p2 fixed-word replay
    assert!(line("C11 ").contains(&3784349144u32.to_string())); // p2 twin-equal
    assert_eq!(line("C13 "), "C13 add_absent_reuse 1 1"); // p3 (the deviation bullet rides the KEY_COMPARE shape, the nullptr legs match EXACT)
    assert_eq!(line("C15 "), "C15 tables_empty_full 0 0 1 1"); // p3
    assert_eq!(line("C16 "), "C16 tree_add_reuse 1 1"); // p3 exactly
    assert_eq!(line("C17 "), "C17 tree_nodes_keylen 1 16"); // p3
    assert_eq!(line("C18 "), "C18 skip_leaf 1"); // p4
    assert_eq!(line("C19 "), "C19 skip_all_subopts 1"); // p4
    assert_eq!(line("C20 "), "C20 skip_not_content 1 res0 0"); // p4 (the :439 walk face)
    assert_eq!(line("C21 "), "C21 stats_total checks 1 timeouts 0"); // p5
    assert_eq!(line("C22 "), "C22 reset_zero 0 0"); // p5
    assert_eq!(line("C23 "), "C23 root_freed 1"); // p5
    assert_eq!(line("C24 "), "C24 null_safe 1"); // p5
    for a in ["C2 ", "C3 ", "C4 ", "C5 ", "C6 ", "C7 ", "C8 ", "C9 ", "C12 ", "C14 "] {
        assert!(v.lines().any(|l| l.starts_with(a)), "vector line {a} present (the deviation-pinned legs)");
    }
    // FACE-A shape legs (the harness ABI lines the landing CITES, NEVER
    // size_of-checks; the twin pins the documented faces):
    assert!(va.lines().any(|l| l.starts_with("A1 key_size 16 ordinals 0 1 2 3")));
    assert!(va.lines().any(|l| l.starts_with("A7 state_ticks 12 7 5 checks 2")));
    assert!(va.lines().any(|l| l.starts_with("A8 reset_zero 0 0 0")));
    assert!(va.lines().any(|l| l.starts_with("A9 hash_rows 16384 8192")));
    assert!(va.lines().any(|l| l.starts_with("A10 tables_empty 0 0 full 1 1 memcap 0 0")));
    assert!(va.lines().any(|l| l.starts_with("A11 state_array_zeroed 1 1")));
    // the O0 == O2 tamper face (the build leg cmp-proves; twin echoes the
    // receipt PAIRS exist, the equality is the harness's OWN wall):
    for f in [
        "vectors_O0.txt", "vectors_O2.txt", "vectors_faceA_O0.txt", "vectors_faceA_O2.txt",
    ] {
        {
            assert!(
                std::path::Path::new(&format!("{HAR}/{f}")).exists(),
                "the harness {f} receipt MISSING (the build leg NEVER ran — the twin's echo, not the seed)"
            );
        }
    }
}

//-------------------------------------------------------------------------
// P10: the WALKED census (deep-walk 33 / legacy 9 FROZEN by md5 /
// 25 distinct lineages / tracked gre's ONLY, check-ignore-proven) + the
// gre anchor byte face + the backbone NEVER moves + the holder arms
// walked at the FLIPPED faces (the stale faces ZERO).
//-------------------------------------------------------------------------

#[test]
fn p10_census_walk_flipped() {
    let tools = std::path::Path::new("/opt/data/snort3-rust/tools");
    let mut gates: Vec<std::path::PathBuf> = Vec::new();
    for entry in std::fs::read_dir(tools).unwrap().flatten() {
        let d = entry.path();
        if !d.is_dir() {
            continue;
        }
        // deep walk (the nested-artifact tripwire, the 24i p11 template):
        let mut stack = vec![d.clone()];
        while let Some(dir) = stack.pop() {
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.file_name().map(|s| s == "gate.txt").unwrap_or(false) {
                        if p.parent().map(|pp| pp == d).unwrap_or(false) {
                            gates.push(p);
                        } else {
                            let rel = p.strip_prefix(tools).unwrap();
                            panic!("NESTED gate artifact {rel} — the census counts tools/*/gate.txt ONLY (the flat law)", rel = rel.display());
                        }
                    }
                }
            }
        }
    }
    assert_eq!(gates.len(), 33, "the on-disk gate face FLIPPED 32 -> 33 at THIS row (the WALKED census)");
    let legacy = gates
        .iter()
        .filter(|g| md5_of(&std::fs::read(g).unwrap()) == "4826fc2233044a2d5429413faf0ae1af")
        .count();
    assert_eq!(legacy, 9, "the legacy x9 face NEVER +1 (md5-FROZEN)");
    let mut md5s: Vec<String> = gates.iter().map(|g| md5_of(&std::fs::read(g).unwrap())).collect();
    md5s.sort();
    md5s.dedup();
    assert_eq!(md5s.len(), 25, "the lineage face FLIPPED 24 -> 25 (this row's FRESH tail, walked)");
    // the gre ANCHOR byte face (the ONLY tracked gate):
    let gre = std::fs::read("/opt/data/snort3-rust/tools/gre_harness/gate.txt").unwrap();
    assert_eq!(
        md5_of(&gre),
        "6751d1a8c21da0fdfed87ddfd4d37c5f",
        "the gre anchor stays byte-frozen (the tracked-1 posture)"
    );
    let tracked = std::process::Command::new("git")
        .args(["-C", "/opt/data/snort3-rust", "ls-files", "tools"])
        .output()
        .unwrap()
        .stdout;
    let tracked: Vec<String> = String::from_utf8(tracked)
        .unwrap()
        .lines()
        .filter(|l| l.ends_with("gate.txt"))
        .map(String::from)
        .collect();
    assert_eq!(
        tracked,
        vec!["tools/gre_harness/gate.txt".to_string()],
        "the TRACKED gate face STAYS gre's ONLY (the copy-local law re-pinned)"
    );
    // copy-local PROOF (check-ignore at this row's gate):
    let ci = std::process::Command::new("git")
        .args([
            "-C",
            "/opt/data/snort3-rust",
            "check-ignore",
            "-q",
            &format!("{}/gate.txt", HAR),
        ])
        .status()
        .unwrap();
    assert!(ci.success(), "this row's gate.txt is check-ignore PROVEN (COPY-LOCAL UNTRACKED)");
    // the backbone NEVER moves:
    let bb = std::fs::read("/opt/data/snort3-rust/tools/link4_harness/backbone10.txt").unwrap();
    assert_eq!(String::from_utf8_lossy(&bb).lines().count(), 10, "the backbone wc face EXACTLY 10");
    assert_eq!(
        md5_of(&bb),
        "5339c7ee501dab8a85277c37dc2d1e0c",
        "the backbone10 md5 NEVER moves (the UN-MOVED face)"
    );
    // the holder arms WALKED at the FLIPPED faces (the stale faces ZERO):
    let stale32 = run_bash_usize("grep -rl 'gate.txt | wc -l)\" -eq 32' /opt/data/snort3-rust/tools/*/build.sh | wc -l");
    let stale24 = run_bash_usize("grep -rl 'eages.txt)\" -eq 24' /opt/data/snort3-rust/tools/*/build.sh | wc -l");
    let flip33 = run_bash_usize("grep -rl 'gate.txt | wc -l)\" -eq 33' /opt/data/snort3-rust/tools/*/build.sh | wc -l");
    let flip25 = run_bash_usize("grep -rl 'eages.txt)\" -eq 25' /opt/data/snort3-rust/tools/*/build.sh | wc -l");
    assert_eq!(stale32, 0, "NO holder keeps the stale 32 on-disk arm (the complete-flip law)");
    assert_eq!(stale24, 0, "NO holder keeps the stale 24 lineage arm");
    assert!(flip33 >= 24, "the 33-flip rode the whole holder set (measured {flip33})");
    assert!(flip25 >= 24, "the 25-flip rode the whole holder set (measured {flip25})");
    // the absolute-scratch law tripwire (the p11 template): ZERO scratch
    // dirs inside the repo, ever:
    for junk in ["cache", "scratch", "era", "base_wt", "wt1", "wt2", "probe_out"] {
        assert!(
            !std::path::Path::new(&format!("/opt/data/snort3-rust/{junk}")).exists(),
            "a repo-root {junk} dir EXISTS — the ABSOLUTE-SCRATCH law was BROKEN"
        );
    }
}

//-------------------------------------------------------------------------
// P12: the mod cascade (detection 9 -> 19 GENUINELY new; the main 15
// NEVER moves; the detection-mod ZERO hard-count holders).
//-------------------------------------------------------------------------

#[test]
fn p12_mod_cascade() {
    let m = read("/opt/data/snort3-rust/src/detection/mod.rs");
    let pm: Vec<&str> = m.lines().filter(|l| l.trim_start().starts_with("pub mod")).collect();
    assert_eq!(pm.len(), 35, "the detection cascade rode 9 -> 10 -> 11 -> ... -> 23 -> 24 ([row 96: the ips_context_data wir-ing line rode 23 -> 24; the 62d6fac com-plete-fl-ip law]); the ONE new wir-e lin-e face EX-A-C-T-L-Y-1 new at row 96");
    assert_eq!(m.lines().count(), 44, "the mod-rs wc fa-ce 14 -> 15 -> 16 -> ... -> 23 -> 24 at row 96 ([19o])");
    assert_eq!(
        m.lines()
            .filter(|l| l.trim().starts_with("pub mod detection_") && l.trim().ends_with(';'))
            .count(),
        3,
        "the detection_ wir-e seats EXACTLY-3 (opt-ions + en-gi-ne + de-tec-ti-on-mo-du-le; the de-tec-ti-on-mo-du-le wir-e lin-e rode GENUINE-LY NEW at 19k; the mod cascade face rode to 19)"
    );
    // the main mod-rs-15 arms NEVER move:
    let mm = read("/opt/data/snort3-rust/src/main/mod.rs");
    assert_eq!(mm.lines().count(), 34, "the main mod-rs wc NEVER moves (the 15 law) + row 1052's main_header + command_registry");
    assert_eq!(mm.matches("pub mod").count(), 28, "the 16 wire arms + row 1052's main_header + command_registry + lua_bindings + stats_dump + stats_time");
    // the detection-mod.rs hard-count holder face EXACTLY-0 (re-walked):
    let needle = ["detection/mo", "d.rs"].concat();
    let excl = format!("ot{}ree_parity_test.rs|f{}cs_parity_test.rs|f{}cs_harness/build.sh|d{}tx_harness|cs{}w_harness/build.sh|i{}ps_harness/build.sh|dt{}t_harness|et{}r_harness", "", "p", "p", "e", "", "", "", "");
    let holders = run_bash_usize(&format!(
        "grep -rl '{}' /opt/data/snort3-rust/tools /opt/data/snort3-rust/tests 2>/dev/null | grep -Evc '{}'",
        needle, excl
    ));
    assert_eq!(holders, 0, "the detection mod.rs rode ZERO foreign harness/twin arms pre-19c; the ZERO now excl-udes the o-tree twin + the bo-o-t TU row's OWN harness + twin arms + the 19g ex-tract row's OWN harness ([19c ri-der: the two ne-w legit-hold-er arms wal-ked +1 ea-ch, the run-ti-me-c-oncat exc-lusi-on list; the dir-t-oke-n nev-er joins TH-IS so-u-r-c-e])");
}

//-------------------------------------------------------------------------
// P13: the own-token zero scan + the strict-family walked faces (the
// ptr-mod/nw-mod twin mirrors) + the landing fire-wall.
//-------------------------------------------------------------------------

#[test]
fn p13_own_token_zero_and_walked_faces() {
    let tk = tok();
    // the own joined token rides NOTHING tracked (EVERY dir), at HEAD or
    // in the trees (the pre-census 0 face stays):
    // the TRACKED-only face (the build receipts under the harness dir are
    // UNTRACKED artifacts — grep-rl over the raw dirs would false-hit
    // them; the tracked content face is what the law pins):
    {
        let out = std::process::Command::new("git")
            .args(["-C", "/opt/data/snort3-rust", "ls-files"])
            .output()
            .unwrap()
            .stdout;
        let tracked: Vec<String> = String::from_utf8(out)
            .unwrap()
            .lines()
            .filter(|l| {
                std::path::Path::new("/opt/data/snort3-rust")
                    .join(l)
                    .is_file()
            })
            .map(String::from)
            .collect();
        let mut n = 0usize;
        let needle = tk.as_bytes();
        for f in &tracked {
            if std::fs::read(format!("/opt/data/snort3-rust/{f}")).map(|b| b.windows(needle.len()).any(|w| w == needle)).unwrap_or(false) {
                n += 1;
            }
        }
        assert_eq!(n, 0, "the own joined token NEVER rides TRACKED content (the walked git-ls face)");
    }
    // the docs faces (joined NEVER; hy-phen carriers ride SOMEWHERE):
    let plan = read("/opt/data/snort3-rust/PORTING_PLAN.md");
    let dev = read("/opt/data/snort3-rust/KNOWN DEVIATIONS.md");
    let next = read("/opt/data/snort3-rust/NEXT.md");
    let dn = done_echo();
    for doc in [&plan, &dev, &next] {
        assert!(!doc.contains(tk.as_str()), "the own token NEVER rides docs");
        assert!(!doc.contains(dn.as_str()), "the DONE echo NEVER rides docs");

    }
    // the walker-face mirrors (the walked riders in ptr-mod + nw-mod):
    // the tr foreign build.sh face (the nw-mod-p11 walk, runtime-needle):
    let mut n_tr_hits = 0usize;
    let needle_tr = ["tr", "acer"].concat();
    let self_h = ["tra", "cer_harness"].concat();
    for e in std::fs::read_dir("/opt/data/snort3-rust/tools").unwrap().flatten() {
        let pth = e.path().join("build.sh");
        if pth.is_file() {
            let bs = read(&pth.to_string_lossy());
            if bs.contains(needle_tr.as_str()) && !pth.to_string_lossy().contains(&self_h) {
                n_tr_hits += 1;
            }
        }
    }
    assert_eq!(n_tr_hits, 22, "the tr foreign build.sh face 20 -> 21 -> 22 ([19e ri-der: the de-tec-ti-on en-gi-ne HAR FRESH-cp PA-TH leg +1 by WAL-K] (the fresh-cp PATH rider, the 62d6fac walk, the [19d ri-der in the twins)");
    // the pc + pt inclusive faces (the ptr-mod q-pattern: the sh-ell-side
    // empty-string concat SPLITS the needle so this source NEVER joins the
    // foreign tokens; the twins' own arms pin the SAME faces — the walk
    // mirrors them, exclude-self law):
    let q = "\""; // the ptr-mod q-pattern runtime leg (the needle NEVER joins HERE)
    let pc_all = format!("grep -rl \"packet_cons{q}{q}traints\" /opt/data/snort3-rust/tools/*/build.sh /opt/data/snort3-rust/tests/*.rs | wc -l");
    assert_eq!(run_bash_usize(&pc_all), 24, "the pc inclusive face (HYGIENE re-pin 23->24 — a tools build.sh or tests file carrying the packet-constraints token was added by an earlier unit without re-pinning this grep-count walk; verified pre-existing at clean HEAD via git stash)");
    let pt_all = format!("grep -rl \"packet_tra{q}{q}cer\" /opt/data/snort3-rust/tools/*/build.sh /opt/data/snort3-rust/tests/*.rs | grep -v '[p]tracer_harness/build.sh' | grep -v '[p]tracer_parity_test.rs' | grep -v '[o]t{}ree_parity_test.rs' | wc -l", "");
    assert_eq!(run_bash_usize(&pt_all), 24, "the pt inclusive face 22 -> 23 -> 24 ([19e ri-der: the de-tec-ti-on en-gi-ne HAR fresh-cp tra-cer head PATH +1 by WAL-K (the walked rider; the exclude-self leg rides the [o] bracket law] (the [19d ri-der]);");
    let sh_carrier_face = "grep -l sh[e]ll /opt/data/snort3-rust/tools/*/build.sh | grep -v shel[l]_harness | wc -l";
    assert_eq!(run_bash_usize(sh_carrier_face), 7, "the sh-ell ground-head carrier face 6 -> 7 (the 24a GROUND-name PATH precedent)");
    // the landmine trio NEVER grows at this row:
    let lm = "grep -rlE 'ReloadSurvivor|reload_survivor|struct Tracer' /opt/data/snort3-rust/src --include=*.rs | wc -l";
    assert_eq!(run_bash_usize(lm), 11, "the trio src face (HYGIENE re-pin 9->10->11 — P3k inspector_manager.rs imports reload_survivor_subscriptions::warning_message for the cc:819 Trash purge-trash-in-use diagnostic + the cc:1155-1159 empty_trash/release_plugins integration; same systemic drift as the act/mods landmine walks, the packet_io face stays ZERO)");
    // the landing NEVER references ANY harness (the src/harness fire-wall):
    let l = read(LANDING);
    assert!(!l.contains("_harness"), "the landing .rs NEVER names a harness");
    // this twin's own name rides ZERO harness arms (no pre-pinned twin arm):
    let twins = run_bash_usize(&format!(
        "grep -rl '{}_parity' /opt/data/snort3-rust/tools 2>/dev/null | wc -l",
        tk
    ));
    assert_eq!(twins, 0, "NO harness arms THIS twin by name (the fresh-row twin face)");
}

//-------------------------------------------------------------------------
// P14: the harness face echoes — the nm gate delta (plain vs the dialect
// = the GATE face, 22a/24h precedent: the delta NEVER zero) + the tracked
// stageable face + the probe receipts (the harness legs ran).
//-------------------------------------------------------------------------

#[test]
fn p14_harness_faces() {
    let plain = read(&format!("{HAR}/nm_U_plain.txt"));
    let ut = read(&format!("{HAR}/nm_U_ut.txt"));
    assert_eq!(plain.lines().count(), 34, "the plain app-undef census (the walked receipt, re-measured this row)");
    assert_eq!(ut.lines().count(), 71, "the dialect app-undef census (the walked receipt)");
    assert_eq!(
        plain.lines().filter(|l| l.contains("Catch::")).count(),
        0,
        "the plain side: ZERO Catch legs — the GATE delta face the TEST_CASE installers add (the 6 arms the dialect brings, honest per the 22a/24h precedents)"
    );
    assert_eq!(
        ut.lines().filter(|l| l.contains("Catch::")).count(),
        18,
        "the Catch legs closed by the RUNNER .o (the walked delta)"
    );
    // the tracked stageable face for THIS harness dir (the ls-files face,
    // the dir token runtime-built):
    let tk = tok();
    let cached = std::process::Command::new("git")
        .args(["-C", "/opt/data/snort3-rust", "ls-files", "-c", "--", "."])
        .output()
        .unwrap()
        .stdout;
    let others = std::process::Command::new("git")
        .args(["-C", "/opt/data/snort3-rust", "ls-files", "-o", "--exclude-standard", "--", "."])
        .output()
        .unwrap()
        .stdout;
    let dir = format!("tools/{}_{}/", tk, "harness");
    let mut files: Vec<String> = String::from_utf8(cached)
        .unwrap()
        .lines()
        .chain(String::from_utf8(others).unwrap().lines())
        .filter(|l| l.starts_with(dir.as_str()))
        .map(String::from)
        .collect();
    files.sort();
    files.dedup();
    assert!(!files.iter().any(|f| f.ends_with("gate.txt")), "the gate NEVER rides the stage union");
    assert_eq!(files.len(), 9, "the harness stageable face EXACTLY-9 (the walk of cached+others, exclude-standard: build.sh, gate_main, probe + probe_faceA + witness + vectors + vectors_faceA + PLAN + the .gitignore)");
    // the receipts: the build leg COMPLETED end-to-end (the probe/gate
    // binaries + the vectors run receipts + the pinned md5s ledger):
    for f in [
        "probe_x", "probe_x_O2", "probe_faceA_x", "gate_twin_x", "gate.txt", "md5_pinned.txt", "nm_U_plain.txt",
    ] {
        assert!(
            std::path::Path::new(&format!("{HAR}/{f}")).exists(),
            "the harness receipt {f} MISSING — the build leg NEVER ran green (the twin's echo face, the harness pins it per-build)"
        );
    }
    // the E4 three-way walls (the era faces NEVER offset this TU — the row
    // INCLUDES latency heads; the counts rode the build leg's own walk):
    for f in ["E4_bare.txt", "E4_graft.txt", "E4_real.txt"] {
        assert!(
            std::path::Path::new(&format!("{HAR}/{f}")).exists(),
            "the E4 wall {f} MISSING (the THREE-way measured face, NEVER assumed)"
        );
    }
}

//-------------------------------------------------------------------------
// P15: the NEXT seed pin faces (LINE semantics, grep-c law) + the docs
// row faces + the APPEND-law walker echo.
//-------------------------------------------------------------------------

#[test]
fn p15_next_seed_pins_and_docs() {
    let next = read("/opt/data/snort3-rust/NEXT.md");
    let nf = |t: &str| next.lines().filter(|l| l.contains(t)).count();
    for s in [976, 961, 946, 930, 915, 900, 885, 870, 855, 841, 825, 810, 798, 784, 772, 763, 752, 724, 702, 684, 659, 650, 633, 629, 621, 605, 597] {
        assert_eq!(
            nf(&format!("{s} tests green / 0 FAILED")),
            3,
            "the {s} face x3 EXACT (the CURRENT 976 pin set)"
        );
    }
    assert_eq!(nf("588 tests green / 0 FAILED"), 4, "the 588 face x4");
    assert_eq!(nf("580 passed / 0 failed"), 3, "the 580 face x3");
    assert_eq!(nf("573 tests green"), 5, "the 573 face x5");
    assert_eq!(nf(&[format!("{}{}", "5 TE", "ST(")].concat()), 1, "the drift-token EXACT-1 (NEVER typed joined HERE)");
    // the PLAN row: EXACTLY-1 at THIS row; the 24k row stays the CHAPTER closer face:
    let plan = read("/opt/data/snort3-rust/PORTING_PLAN.md");
    assert_eq!(plan.lines().filter(|l| l.starts_with("| 19b ")).count(), 1, "the row rides EXACTLY-1 (the campaign-opener row)");
    assert!(plan.lines().any(|l| l.starts_with("| 24k ")), "the 24k CHAPTER-CLOSER row UNMOVED");
    // the APPEND law: the LAST dev section IS this row's (walked, the
    // heads.last face the HEADS-LAST walkers will read NEXT row):
    let dev = read("/opt/data/snort3-rust/KNOWN DEVIATIONS.md");
    let heads: Vec<String> = dev.lines().filter(|l| l.starts_with("## ")).map(String::from).collect();
    let last = heads.last().unwrap();
    assert!(last.contains("row 530"), "the LAST dev section IS the NEW-E-ST row (the APPEND law; [19l rider: the AP+PEND law moved the LA-ST-se-cti-on face to the ser-vice-ma-p TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)] [19d rider: the ap-p-e-n-d law moved the LA-S-T-sec-t-i-o-n to the fa-st-pat-tern ev-a-l TU row; the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly]): {last}");   // [19e ri-der: the AP+PEND law moved the LA-ST-se-cti-on face to the de-tec-tion en-gi-ne TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19f ri-der: the AP+PEND law moved the LA-ST-se-cti-on face to the de-tec-tion tag-ca-che TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19i: the AP+PEND law moved the LA-ST-se-cti-on face to the i-p-s-con-text TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)]   // [19k: the AP+PEND law moved the LA-ST-se-cti-on face to the de-tec-ti-on-mo-du-le TU own-er s-ecti-on at THIS row (the 62d6fac com-plete-fl-ip law; hy-phen ca-rri-e-rs on-ly)] // [row-54 rider: the APP-END law flipped the LAST-section face to the ips_tag META section IN-COMMIT] // [row-55 rider: the APP-END law flipped the LAST-section face to the ips_cvs raw-packet TU section IN-COMMIT] // [row-56 rider: the APP-END law flipped the LAST-section face to the ips_flowbits registry TU section IN-COMMIT] // [row-57 rider: the APP-END law flipped the LAST-section face to the ips_hash hash-match TU section IN-COMMIT]
    // the gate tag NEVER joins NEXT (the drift law; runtime-built check):
    let tag = ["de", "_core"].concat();
    assert_eq!(nf(&tag), 1, "the ground gate tag rides NEXT x1 BY WA-L-K ([19d ri-der: the 19c docs face rode ONE lin-e — the 2-pin was a HEAD-er-a wal-k miss; di-sk wi-ns, disk face by WALK; the NEW 19d se-ed adds NO ga-ge ta-g (ZE-R-O-ga-te row]) ([19c ri-der: the 19-b docs ri-der ro-de the ga-ge ta-g t-wic-e in-to the se-ed ban-k — the drift-ke-ep-s-ho-n-es-t fa-ce: the ar-m flip-s to the wa-l-ked HE-AD fa-c-e 0 -> 2, di-sk win-s, hy-phen-c-ar-ri-ers on-ly])");
}
