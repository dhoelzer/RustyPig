//! P2d recheck-wiring parity twin: window-option and negated content rules are
//! decided by the ported `uni_search_real` / `check_and_pattern_match` recheck
//! (ground's two-stage shape) instead of the BM matcher stopgap.
//!
//! WHAT THIS PROVES (unit P2d, the recheck wiring):
//! (a) DEPTH CORPUS: a `depth:30` rule does NOT fire and a `depth:70` rule
//!     DOES fire, driven through the REAL AC engine + recheck exactly as the
//!     spine fire-leg does. 'sqlmap' sits at payload offset 53, so the depth:30
//!     window [0,30) excludes it while the depth:70 window [0,70) admits it.
//!     This is ground's two-stage shape: the AC pre-filter (batch_search,
//!     fp_detect.cc:863-:897) records the literal's PRESENCE, then the recheck
//!     (uniSearchReal, ips_content.cc:285-:428) applies the depth window and
//!     suppresses the depth:30 candidate.
//! (b) NEGATE SEMANTICS: a negated rule fires ONLY when its literal is ABSENT
//!     from the window (ground CheckANDPatternMatch, ips_content.cc:430-:440,
//!     `found ^= pmd.is_negated()` at cc:436). Present -> no fire; absent ->
//!     fire.
//! (c) NO DOUBLE-FIRE: a window rule fires from exactly ONE leg. Under the AC
//!     policy the seam routes non-AC-expressible (window/negate) rules to the
//!     recheck ONLY (matcher.rs `ContentPolicy` seam); the BM `content_matches`
//!     leg is reserved for the Interim (AC-compile-fail) policy, so a window
//!     rule is never decided twice.
//! (d) NO REGRESSION: a plain AC-expressible rule still fires via AC-set
//!     membership (the P2c contract), proving the seam left the expressible
//!     branch intact.
//!
//! WHY THE RECHECK IS THE AUTHORITY (NOT AC MEMBERSHIP): the AC engine has no
//! window concept (acsmx2.cc:1015-:1077 reads neither `negative` nor any
//! offset/depth/distance/within), so the recorded (gid,sid) set reflects only
//! literal PRESENCE and cannot decide a window rule. The recheck searches the
//! payload directly — the mission's "stand in the BM search as the pre-filter"
//! posture, implemented via the ported recheck rather than the stopgap.
//!
//! House MD5 block + twin conventions (tests/p2c_fire_leg_parity_test.rs).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use snort3::detection::matcher::{content_search_slice, match_rules, match_rules_with_ac};
use snort3::detection::mpse_from_rules::{
    compile_engine_from_rules, p2b_clear_engine, p2b_clear_matches, p2b_drive_search,
    p2b_recorded_matches, p2b_register_engine,
};
use snort3::detection::parse_rule::{LiteralContent, RuleCoreState};
use snort3::detection::treenodes::{
    OptTreeNode, RuleHeader, RuleTreeNode, RtnHandle, add_opt_func_to_list,
};
use snort3::framework::ips_option::OptionType;
use snort3::protocols::packet::Packet;

// ============================================================================
// House MD5 block (tests/p2c_fire_leg_parity_test.rs:56-:138)
// ============================================================================

fn md5_rust(bytes: &[u8]) -> [u8; 16] {
    // MD5 implementation (RFC 1321) — std-only, no external crates.
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6,
        10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;

    let mut msg = bytes.to_vec();
    let orig_len_bits = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&orig_len_bits.to_le_bytes());

    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, word) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        }

        let (mut aa, mut bb, mut cc, mut dd) = (a, b, c, d);

        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((bb & cc) | ((!bb) & dd), i),
                1 => ((dd & bb) | ((!dd) & cc), (5 * i + 1) % 16),
                2 => (bb ^ cc ^ dd, (3 * i + 5) % 16),
                _ => (cc ^ (bb | ((!dd))), (7 * i) % 16),
            };

            let temp = dd;
            dd = cc;
            cc = bb;
            bb = bb.wrapping_add(
                aa.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]).rotate_left(S[i]),
            );
            aa = temp;
        }

        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }

    let mut result = [0u8; 16];
    result[0..4].copy_from_slice(&a.to_le_bytes());
    result[4..8].copy_from_slice(&b.to_le_bytes());
    result[8..12].copy_from_slice(&c.to_le_bytes());
    result[12..16].copy_from_slice(&d.to_le_bytes());
    result
}

fn md5_hex(bytes: &[u8]) -> String {
    md5_rust(bytes).iter().map(|b| format!("{:02x}", b)).collect()
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {}", path, e))
}

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

/// Ground identity pins for the faces P2d stands on.
#[test]
fn p2d_ground_identity_pins() {
    let base = ground_base();

    // Ground ips_content.cc — the home of the RECHECK P2d wires into the
    // fire-leg (uniSearchReal :285-:428 applies offset/distance/depth/within/
    // negate; CheckANDPatternMatch :430-:440 XORs the negate flag).
    let ips_content_cc = format!("{}/src/ips_options/ips_content.cc", base);
    let ips_content_content = read(&ips_content_cc);
    assert_eq!(
        md5_hex(ips_content_content.as_bytes()),
        "7e29049ca765bcc6e791448f698d9d94",
        "ground ips_content.cc md5 drifted (the content recheck home)"
    );
    assert_eq!(
        ips_content_content.lines().count(),
        900,
        "ground ips_content.cc line count drifted"
    );

    // Ground acsmx2.cc — the AC engine P2d's pre-filter. It has NO window
    // concept (:1015-:1077 reads neither `negative` nor any window option),
    // which is WHY the recheck (not AC membership) decides window rules.
    let acsmx2_cc = format!("{}/src/search_engines/acsmx2.cc", base);
    let acsmx2_content = read(&acsmx2_cc);
    assert_eq!(
        md5_hex(acsmx2_content.as_bytes()),
        "9021ec956b4937de7fc96cda82e650f5",
        "ground acsmx2.cc md5 drifted (the AC engine / pre-filter home)"
    );
    assert_eq!(
        acsmx2_content.lines().count(),
        1363,
        "ground acsmx2.cc line count drifted"
    );

    // Ground fp_detect.cc — the home of the AC pre-filter batch_search
    // (:863-:897) that picks the candidate rules the recheck then decides.
    let fp_detect_cc = format!("{}/src/detection/fp_detect.cc", base);
    let fp_detect_content = read(&fp_detect_cc);
    assert_eq!(
        md5_hex(fp_detect_content.as_bytes()),
        "e73cf3b4c887d93dd5b31745b89ffd43",
        "ground fp_detect.cc md5 drifted (the fast-pattern pre-filter home)"
    );
    assert_eq!(
        fp_detect_content.lines().count(),
        1399,
        "ground fp_detect.cc line count drifted"
    );
}

// ============================================================================
// Builders (tests/p2c_fire_leg_parity_test.rs:213-:313 shape)
// ============================================================================

const PROTO_TCP: u8 = 6;

fn lc(pattern: &[u8], nocase: bool) -> LiteralContent {
    LiteralContent {
        pattern: pattern.to_vec(),
        nocase,
        negate: false,
        depth: 0,
        depth_set: false,
        offset: 0,
        offset_set: false,
        distance: 0,
        distance_set: false,
        feasible: true,
    }
}

/// A depth:N literal (parse_rule.rs fold_content_depth -> depth_set).
fn lc_depth(pattern: &[u8], depth: usize, nocase: bool) -> LiteralContent {
    LiteralContent {
        depth,
        depth_set: true,
        ..lc(pattern, nocase)
    }
}

/// Hand-build one content-bearing rule (OTN + RTN header + captured literal),
/// mirroring the parse path's shape (tests/p2c_fire_leg_parity_test.rs:243-
/// :280). `proto`/`dst_port` gate the header.
fn add_content_rule(
    sc: &mut RuleCoreState,
    msg: &str,
    gid: u32,
    sid: u32,
    rev: u32,
    proto: &str,
    dst_port: &str,
    literals: Vec<LiteralContent>,
) {
    let mut otn = OptTreeNode::new();
    otn.sigInfo.message = msg.to_string();
    otn.sigInfo.gid = gid;
    otn.sigInfo.sid = sid;
    otn.sigInfo.rev = rev;

    let mut rtn = RuleTreeNode::new();
    rtn.header = Some(Box::new(RuleHeader {
        action: "alert".to_string(),
        proto: proto.to_string(),
        src_nets: "any".to_string(),
        src_ports: "any".to_string(),
        dir: "->".to_string(),
        dst_nets: "any".to_string(),
        dst_ports: dst_port.to_string(),
    }));
    let rtn_handle: RtnHandle = Rc::new(RefCell::new(rtn));
    otn.proto_nodes.push(Some(Rc::clone(&rtn_handle)));
    otn.proto_node_num = 1;

    // Content node in the opt_func chain (parse-path shape).
    let node = add_opt_func_to_list(None, &mut otn);
    node.borrow_mut().opt_type = OptionType::Content;

    sc.otn_map.entries.push(Rc::new(RefCell::new(otn)));
    sc.literal_contents_by_rule
        .insert((gid, sid), literals);
}

/// Synthetic IPv4+TCP packet: IHL=5, protocol TCP at offset 9, sport 8080 /
/// dport 80, TCP doff=5, then `payload` as the L4 body (the cooked payload the
/// recheck searches).
fn make_tcp_pkt(payload: &[u8]) -> Packet {
    let mut data = vec![0u8; 40]; // 20 IP + 20 TCP
    data[0] = 0x45;
    data[9] = PROTO_TCP;
    data[20] = 0x1f;
    data[21] = 0x90; // sport 8080
    data[22] = 0x00;
    data[23] = 0x50; // dport 80
    data[20 + 12] = 0x50; // TCP doff = 5 at transport+12
    data.extend_from_slice(payload);
    let mut pkt = Packet::new(data, 101);
    pkt.ip_proto_next = PROTO_TCP;
    pkt
}

/// Build a payload with `needle` starting EXACTLY at byte offset `at` (padded
/// with `fill`), so a depth:N window [0,N) admits/excludes it deterministically.
fn payload_with_needle_at(needle: &[u8], at: usize, fill: u8) -> Vec<u8> {
    let mut payload: Vec<u8> = Vec::new();
    payload.extend_from_slice(b"GET /");
    while payload.len() < at {
        payload.push(fill);
    }
    payload.extend_from_slice(needle);
    payload.extend_from_slice(b" HTTP/1.1\r\n\r\n");
    payload
}

// ============================================================================
// (a) DEPTH CORPUS — depth:30 suppressed, depth:70 fires, via the recheck
// ============================================================================

#[test]
fn p2d_depth_corpus_recheck() {
    // The depth.rules corpus shape: sid 2000001 'sqlmap' nocase depth:30,
    // sid 2000002 'sqlmap' nocase depth:70. 'sqlmap' sits at payload offset
    // 53, so depth:30 (window [0,30)) excludes it and depth:70 (window
    // [0,70)) admits it.
    let payload = payload_with_needle_at(b"sqlmap", 53, b'x');
    assert_eq!(
        payload.windows(6).position(|w| w == b"sqlmap"),
        Some(53),
        "fixture: 'sqlmap' must start at offset 53"
    );
    let pkt = make_tcp_pkt(&payload);

    let mut sc = RuleCoreState::default();
    add_content_rule(
        &mut sc,
        "depth30 no",
        1,
        2000001,
        1,
        "tcp",
        "80",
        vec![lc_depth(b"sqlmap", 30, true)],
    );
    add_content_rule(
        &mut sc,
        "depth70 yes",
        1,
        2000002,
        1,
        "tcp",
        "80",
        vec![lc_depth(b"sqlmap", 70, true)],
    );

    // Drive the REAL AC engine over the content slice, exactly as the spine
    // fire-leg does (detection_engine.cc:206-:207 cooked payload). The AC
    // pre-filter records the literal's PRESENCE for BOTH rules (the engine has
    // no window concept), then the recheck applies the depth window.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 2000001), vec![lc_depth(b"sqlmap", 30, true)]);
    table.insert((1, 2000002), vec![lc_depth(b"sqlmap", 70, true)]);
    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);
    p2b_clear_matches();

    let slice = content_search_slice(&pkt);
    let nfound = p2b_drive_search(slice);
    // The AC pre-filter fired on the literal's presence for both rules — but
    // that is PRESENCE only; the recheck is the authority on the window.
    assert!(
        nfound >= 2,
        "the AC pre-filter must record the literal presence (got {})",
        nfound
    );

    let ac_set: HashSet<(u32, u32)> = p2b_recorded_matches()
        .into_iter()
        .map(|m| (m.gid, m.sid))
        .collect();
    // Both rules are AC candidates by PRESENCE (the engine recorded them)...
    assert!(
        ac_set.contains(&(1, 2000001)) && ac_set.contains(&(1, 2000002)),
        "the AC pre-filter must record both rules as candidates by presence"
    );

    // ...but the RECHECK decides the window: depth:30 is suppressed, depth:70
    // fires. This is ground's two-stage shape (ips_content.cc:285-:428).
    let fired = match_rules_with_ac(&sc, &pkt, &ac_set);
    assert_eq!(
        fired,
        vec![("depth70 yes".to_string(), 1, 2000002, 1)],
        "depth:30 must NOT fire (window excludes offset 53); depth:70 MUST fire"
    );
    // No double-fire: depth:70 appears exactly once.
    assert_eq!(
        fired.iter().filter(|m| m.2 == 2000002).count(),
        1,
        "depth:70 must fire from exactly one leg"
    );

    p2b_clear_engine();
}

// ============================================================================
// (b) NEGATE SEMANTICS — fire only when the literal is ABSENT
// ============================================================================

#[test]
fn p2d_negated_recheck() {
    // A negated rule is NOT AC-expressible (ac_expressible requires
    // !negate), so the seam routes it to the recheck. Ground CheckANDPatternMatch
    // XORs the negate flag (ips_content.cc:436 `found ^= pmd.is_negated()`),
    // so the rule matches exactly when the literal is ABSENT from the window.

    // Case 1: literal ABSENT -> negated rule FIRES.
    let mut sc = RuleCoreState::default();
    add_content_rule(
        &mut sc,
        "Negated",
        1,
        3000002,
        1,
        "tcp",
        "80",
        vec![LiteralContent {
            negate: true,
            ..lc(b"sqlmap", true)
        }],
    );
    let pkt_clean = make_tcp_pkt(b"GET /clean HTTP/1.1\r\n\r\n");
    let empty: HashSet<(u32, u32)> = HashSet::new();
    let fired = match_rules_with_ac(&sc, &pkt_clean, &empty);
    assert_eq!(
        fired,
        vec![("Negated".to_string(), 1, 3000002, 1)],
        "a negated rule must fire when its literal is ABSENT (recheck negate XOR)"
    );

    // Case 2: literal PRESENT -> negated rule does NOT fire.
    let pkt_dirty = make_tcp_pkt(b"GET /x?q=sqlmap HTTP/1.1\r\n\r\n");
    let fired = match_rules_with_ac(&sc, &pkt_dirty, &empty);
    assert!(
        fired.is_empty(),
        "a negated rule must NOT fire when its literal is PRESENT (got {:?})",
        fired
    );
}

// ============================================================================
// (c) NO DOUBLE-FIRE — a window rule fires from exactly one leg
// ============================================================================

#[test]
fn p2d_window_rule_single_leg() {
    // A window rule (offset) is not AC-expressible, so under the AC policy the
    // seam routes it to the recheck ONLY — never to the BM `content_matches`
    // leg (reserved for Interim). Prove the rule fires exactly once and that
    // the Interim policy still decides it too (the compile-fail fallback).
    let mut sc = RuleCoreState::default();
    add_content_rule(
        &mut sc,
        "Windowed",
        1,
        3000001,
        1,
        "tcp",
        "80",
        vec![LiteralContent {
            offset: 8,
            offset_set: true,
            ..lc(b"sqlmap", true)
        }],
    );
    // "sqlmap" at payload offset 8 ("GET /xx?" is 8 bytes).
    let pkt = make_tcp_pkt(b"GET /xx?sqlmap=1 HTTP/1.1\r\n\r\n");

    // AC policy: the recheck decides (offset window admits offset 8).
    let empty: HashSet<(u32, u32)> = HashSet::new();
    let fired_ac = match_rules_with_ac(&sc, &pkt, &empty);
    assert_eq!(
        fired_ac,
        vec![("Windowed".to_string(), 1, 3000001, 1)],
        "the AC policy must decide the window rule via the recheck"
    );
    assert_eq!(
        fired_ac.iter().filter(|m| m.2 == 3000001).count(),
        1,
        "the window rule must fire from exactly ONE leg (no double-fire)"
    );

    // Interim policy (AC-compile-fail fallback): the BM leg decides, same
    // verdict — the two policies agree, so the fallback never regresses.
    let fired_interim = match_rules(&sc, &pkt);
    assert_eq!(
        fired_interim,
        vec![("Windowed".to_string(), 1, 3000001, 1)],
        "the Interim (compile-fail) policy must still decide the window rule"
    );
}

// ============================================================================
// (d) NO REGRESSION — a plain AC-expressible rule still uses AC membership
// ============================================================================

#[test]
fn p2d_plain_rule_still_uses_ac_membership() {
    // A plain feasible literal (no negate, no window) IS AC-expressible, so the
    // AC policy decides it by AC-set membership (the P2c contract). The seam
    // must not have disturbed that branch.
    let mut sc = RuleCoreState::default();
    add_content_rule(
        &mut sc,
        "SQLMAP attempt",
        1,
        1000001,
        3,
        "tcp",
        "80",
        vec![lc(b"sqlmap", true)],
    );
    let pkt = make_tcp_pkt(b"GET /x?q=sqlmap HTTP/1.1\r\n\r\n");

    // Drive the real engine so the membership set is populated as in production.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 1000001), vec![lc(b"sqlmap", true)]);
    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);
    p2b_clear_matches();
    let slice = content_search_slice(&pkt);
    p2b_drive_search(slice);
    let ac_set: HashSet<(u32, u32)> = p2b_recorded_matches()
        .into_iter()
        .map(|m| (m.gid, m.sid))
        .collect();
    assert!(
        ac_set.contains(&(1, 1000001)),
        "the AC pre-filter must record the plain rule"
    );

    // Membership decides the plain rule.
    let fired = match_rules_with_ac(&sc, &pkt, &ac_set);
    assert_eq!(
        fired,
        vec![("SQLMAP attempt".to_string(), 1, 1000001, 3)],
        "a plain AC-expressible rule must still fire via AC-set membership"
    );

    // With an EMPTY set the plain rule is suppressed (membership is decisive) —
    // proving the plain branch did NOT fall through to the recheck/BM leg.
    let empty: HashSet<(u32, u32)> = HashSet::new();
    let fired_empty = match_rules_with_ac(&sc, &pkt, &empty);
    assert!(
        fired_empty.is_empty(),
        "a plain rule with an empty AC set must be suppressed (membership is the sole authority)"
    );

    p2b_clear_engine();
}
