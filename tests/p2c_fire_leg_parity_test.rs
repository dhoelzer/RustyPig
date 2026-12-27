//! P2c fire-leg parity twin: the AC-recorded matches decide content rules and
//! fire through the landed fast-alert face, exactly once each.
//!
//! WHAT THIS PROVES (unit P2c, the fire-leg):
//! (a) A recorded AC match for (gid,sid) resolves to the rule's real msg+rev
//!     through `match_rules_with_ac` — the fire-leg's decision face — so the
//!     `(msg, gid, sid, rev)` handed to `fire_alerts` is correct (the rev
//!     leg is the D2 04af9e17 contract: alert_fast.cc:353-354 prints the
//!     rule's real revision).
//! (b) The proto/port header gates still apply on the AC path — the AC engine
//!     carries NO header logic (ground's header gate is fp_eval_header_ip,
//!     fp_detect.cc:1059-:1074, upstream of fp_search), so the matcher must
//!     keep gating: a TCP-only rule never fires on a UDP packet, and a dst
//!     port gate still rejects.
//! (c) NO DOUBLE-FIRE: each content rule appears at most once in the
//!     fire-leg output even when BOTH the interim BM scan and the AC set
//!     would have matched it — the AC set membership is the sole content
//!     authority for AC-expressible rules, and output order follows OTN
//!     insertion order (ground's rule walk), NOT AC record order.
//! (d) Offset recovery: `p2c_match_start` converts the engine's ONE-PAST-END
//!     recorded offset into the match START (ground acsmx2.cc:1100 computes
//!     the callback index as `T - Tx` after stepping `Tx` past the pattern,
//!     with the case check reading back `T - mlist->n`; the port twin pins
//!     `start = offset - pattern_len`).
//!
//! WHY THE TWIN STOPS AT THE DECISION FACE: the end-to-end fire (file write)
//! is carried by the empirical gate — the live
//! `-A fast -R detect.rules -r http_sqlmap.pcap` run whose alert_fast.txt the
//! P2c mission captures (the same split tests/alert_fire_parity_test.rs uses:
//! hermetic matcher twin + the CLI repro as the end-to-end proof).
//!
//! House MD5 block + twin conventions (tests/p2b_search_drive_parity_test.rs).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use snort3::detection::matcher::{
    content_search_slice, match_rules, match_rules_with_ac, p2c_match_start,
};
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
// House MD5 block (tests/p2b_search_drive_parity_test.rs:27-:113)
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

/// Ground identity pins for the faces P2c stands on.
#[test]
fn p2c_ground_identity_pins() {
    let base = ground_base();

    // Ground acsmx2.cc — the home of the one-past-end match index the
    // fire-leg's offset recovery inverts (:1100-:1101).
    let acsmx2_cc = format!("{}/src/search_engines/acsmx2.cc", base);
    let acsmx2_content = read(&acsmx2_cc);
    assert_eq!(
        md5_hex(acsmx2_content.as_bytes()),
        "9021ec956b4937de7fc96cda82e650f5",
        "ground acsmx2.cc md5 drifted (the one-past-end match index home)"
    );
    assert_eq!(
        acsmx2_content.lines().count(),
        1363,
        "ground acsmx2.cc line count drifted"
    );

    // Ground fp_detect.cc — the home of the fast-pattern search legs P2c
    // stands in for (fp_search :855-:932 driving batch_search; the header
    // gate fp_eval_header_ip :1059-:1074 the fire-leg keeps in the matcher).
    let fp_detect_cc = format!("{}/src/detection/fp_detect.cc", base);
    let fp_detect_content = read(&fp_detect_cc);
    assert_eq!(
        md5_hex(fp_detect_content.as_bytes()),
        "e73cf3b4c887d93dd5b31745b89ffd43",
        "ground fp_detect.cc md5 drifted (the fast-pattern search home)"
    );
    assert_eq!(
        fp_detect_content.lines().count(),
        1399,
        "ground fp_detect.cc line count drifted"
    );

    // Ground alert_fast.cc — the home of the fire-leg's output format
    // (:353-:354 `TextLog_Print(fast_log, "[%u:%u:%u] ", gid, sid, rev)`).
    let alert_fast_cc = format!("{}/src/loggers/alert_fast.cc", base);
    let alert_fast_content = read(&alert_fast_cc);
    assert_eq!(
        md5_hex(alert_fast_content.as_bytes()),
        "00bd7fb729206fd1f3c22a6e68d98560",
        "ground alert_fast.cc md5 drifted (the fast-alert format home)"
    );
    assert_eq!(
        alert_fast_content.lines().count(),
        489,
        "ground alert_fast.cc line count drifted"
    );

    // Ground ips_content.cc — the home of the RECHECK the fire-leg does NOT
    // stand in for (uniSearchReal :285 applies offset/distance/depth/within/
    // negate; the AC engine ignores all of them, which is why
    // match_rules_with_ac delegates only AC-expressible rules to the set).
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
}

// ============================================================================
// Builders
// ============================================================================

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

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

fn lc_with_window(pattern: &[u8], offset: usize, offset_set: bool) -> LiteralContent {
    LiteralContent {
        offset,
        offset_set,
        ..lc(pattern, true)
    }
}

/// Hand-build one content-bearing rule (OTN + RTN header + captured literal),
/// mirroring the parse path's shape (tests/alert_fire_parity_test.rs:54-:90).
/// `proto`/`dst_port` gate the header; `with_content_node` appends the
/// Content opt_func node the way the parse path does.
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
/// dport 80, TCP doff=5, then `payload` as the L4 body (tests/
/// content_matcher_parity_test.rs:126-:139 shape).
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

/// Same, but UDP: a TCP rule must not fire on it (the proto gate leg).
fn make_udp_pkt(payload: &[u8]) -> Packet {
    let mut data = vec![0u8; 28]; // 20 IP + 8 UDP
    data[0] = 0x45;
    data[9] = PROTO_UDP;
    data[20] = 0x1f;
    data[21] = 0x90;
    data[22] = 0x00;
    data[23] = 0x50;
    data.extend_from_slice(payload);
    let mut pkt = Packet::new(data, 101);
    pkt.ip_proto_next = PROTO_UDP;
    pkt
}

// ============================================================================
// (a) Recorded AC match -> msg+rev resolution through the fire-leg face
// ============================================================================

#[test]
fn p2c_recorded_match_resolves_to_msg_and_rev() {
    // The detect.rules corpus shape: content-bearing rules whose recorded AC
    // match must resolve to the rule's real msg + rev on the fire-leg face.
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
    add_content_rule(
        &mut sc,
        "Admin login",
        1,
        1000002,
        1,
        "tcp",
        "80",
        vec![lc(b"/admin", false)],
    );

    let pkt = make_tcp_pkt(b"GET /admin/login HTTP/1.1\r\nUser-Agent: sqlmap/1.0\r\n\r\n");

    // Drive the REAL AC engine over the content slice, exactly as the spine
    // fire-leg does (detection_engine.cc:206-:207 cooked payload).
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 1000001), vec![lc(b"sqlmap", true)]);
    table.insert((1, 1000002), vec![lc(b"/admin", false)]);
    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);
    p2b_clear_matches();

    let slice = content_search_slice(&pkt);
    let nfound = p2b_drive_search(slice);
    assert_eq!(nfound, 2, "the AC drive must record both content hits");

    let ac_set: HashSet<(u32, u32)> = p2b_recorded_matches()
        .into_iter()
        .map(|m| (m.gid, m.sid))
        .collect();

    // The fire-leg face: membership decides, msg/rev come from the OTN.
    let matches = match_rules_with_ac(&sc, &pkt, &ac_set);
    assert_eq!(matches.len(), 2, "both content rules fire exactly once");

    // Order follows OTN INSERTION order (1000001 first), NOT AC record order
    // (the engine recorded /admin's offset 10 before sqlmap's 59 in the
    // live probe — the payload order differs from the rule order).
    assert_eq!(
        matches[0],
        ("SQLMAP attempt".to_string(), 1, 1000001, 3),
        "sid 1000001 must resolve to its own msg+rev and fire first (OTN order)"
    );
    assert_eq!(
        matches[1],
        ("Admin login".to_string(), 1, 1000002, 1),
        "sid 1000002 must resolve to its own msg+rev"
    );

    // The exact line fire_alerts -> fire_one_fast writes (alert_fast.cc:354
    // `TextLog_Print(fast_log, "[%u:%u:%u] ", gid, sid, rev)`).
    let (msg, gid, sid, rev) = &matches[0];
    assert_eq!(format!("[**] [{}:{}:{}] {}", gid, sid, rev, msg), "[**] [1:1000001:3] SQLMAP attempt");
    let (msg, gid, sid, rev) = &matches[1];
    assert_eq!(format!("[**] [{}:{}:{}] {}", gid, sid, rev, msg), "[**] [1:1000002:1] Admin login");

    p2b_clear_engine();
}

// ============================================================================
// (b) Proto/port header gates still apply on the AC path
// ============================================================================

#[test]
fn p2c_proto_port_gates_still_apply_on_ac_path() {
    let mut sc = RuleCoreState::default();
    add_content_rule(
        &mut sc,
        "TCP only",
        1,
        2000001,
        1,
        "tcp",
        "80",
        vec![lc(b"evil", true)],
    );

    let payload = b"GET /evil HTTP/1.1\r\n\r\n";

    // TCP packet, right port -> fires.
    let ac_set: HashSet<(u32, u32)> = [(1u32, 2000001u32)].into_iter().collect();
    let pkt_tcp = make_tcp_pkt(payload);
    assert_eq!(
        match_rules_with_ac(&sc, &pkt_tcp, &ac_set).len(),
        1,
        "the AC path must not skip the proto/port gates"
    );

    // UDP packet carrying the same bytes -> the TCP rule must NOT fire, even
    // though the AC set says (1,2000001) matched (the engine has no header
    // logic; the matcher owns the gate — ground fp_detect.cc:1059-:1074).
    let pkt_udp = make_udp_pkt(payload);
    assert!(
        match_rules_with_ac(&sc, &pkt_udp, &ac_set).is_empty(),
        "a TCP rule must never fire on a UDP packet (proto gate)"
    );

    // TCP packet, wrong dst port -> gate rejects.
    let mut sc2 = RuleCoreState::default();
    add_content_rule(
        &mut sc2,
        "Wrong port",
        1,
        2000002,
        1,
        "tcp",
        "443",
        vec![lc(b"evil", true)],
    );
    let pkt80 = make_tcp_pkt(payload); // dport 80
    let set_2000002: HashSet<(u32, u32)> = [(1u32, 2000002u32)].into_iter().collect();
    assert!(
        match_rules_with_ac(&sc2, &pkt80, &set_2000002).is_empty(),
        "dst-port gate must reject a dport-80 packet for a 443 rule"
    );
}

// ============================================================================
// (c) No double-fire: AC membership is the sole content authority
// ============================================================================

#[test]
fn p2c_no_double_fire_when_both_legs_would_match() {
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
    add_content_rule(
        &mut sc,
        "Admin login",
        1,
        1000002,
        1,
        "tcp",
        "80",
        vec![lc(b"/admin", false)],
    );

    // A packet where BOTH rules match: the interim BM matcher would fire
    // both; so would a naive AC fire-pass. The fire-leg must emit each
    // exactly ONCE.
    let pkt = make_tcp_pkt(b"GET /admin?q=sqlmap HTTP/1.1\r\n\r\n");
    let bm = match_rules(&sc, &pkt);
    assert_eq!(bm.len(), 2, "BM baseline fires both (the duplicate source)");

    // Empty AC set -> the AC authority says NOTHING matched -> no content
    // rule fires (membership is decisive; a raw pre-filter miss is a no-match).
    let empty: HashSet<(u32, u32)> = HashSet::new();
    assert!(
        match_rules_with_ac(&sc, &pkt, &empty).is_empty(),
        "AC-set absence must suppress content rules (no BM fallback when the engine is live)"
    );

    // Full AC set -> each fires exactly once, no duplicates.
    let ac_set: HashSet<(u32, u32)> =
        [(1u32, 1000001u32), (1, 1000002)].into_iter().collect();
    let fired = match_rules_with_ac(&sc, &pkt, &ac_set);
    assert_eq!(fired.len(), 2, "each content rule fires exactly once");
    let sids: Vec<u32> = fired.iter().map(|m| m.2).collect();
    assert_eq!(sids, vec![1000001, 1000002], "one entry per rule, OTN order");

    // Partial AC set -> only the recorded rule fires; the other is suppressed
    // (the pre-filter is the authority per ground's batch_search shape).
    let partial: HashSet<(u32, u32)> = [(1u32, 1000002u32)].into_iter().collect();
    let fired = match_rules_with_ac(&sc, &pkt, &partial);
    assert_eq!(
        fired,
        vec![("Admin login".to_string(), 1, 1000002, 1)],
        "unrecorded rule must not fire on the AC path"
    );
}

// ============================================================================
// (d) Offset recovery: one-past-end -> start
// ============================================================================

#[test]
fn p2c_match_start_recovers_offset_from_one_past_end() {
    let mut sc = RuleCoreState::default();
    add_content_rule(
        &mut sc,
        "Admin login",
        1,
        1000002,
        1,
        "tcp",
        "80",
        vec![lc(b"/admin", false)],
    );

    // Ground acsmx2.cc:1100 records the match callback index as the
    // ONE-PAST-END offset (T steps past the pattern). The live probe recorded
    // offset 10 for "/admin" (6 bytes) at payload offset 4 -> start 4.
    assert_eq!(p2c_match_start(&sc, 1, 1000002, 0, 10), Some(4));
    // Literal index names WHICH literal (multi-pattern rules); index 1 of a
    // 6-byte pattern recorded at one-past-end 20 starts at 14.
    sc.literal_contents_by_rule
        .insert((1, 1000003), vec![lc(b"aa", true), lc(b"BBBBBB", true)]);
    assert_eq!(p2c_match_start(&sc, 1, 1000003, 1, 20), Some(14));
    // Unknown rule / unknown literal / offset shorter than the pattern ->
    // None (the caller skips rather than wrapping).
    assert_eq!(p2c_match_start(&sc, 1, 9999999, 0, 10), None);
    assert_eq!(p2c_match_start(&sc, 1, 1000002, 7, 10), None);
    assert_eq!(p2c_match_start(&sc, 1, 1000002, 0, 3), None);
}

// ============================================================================
// (e) Window rules stay on the BM recheck (the offset/depth limitation flag)
// ============================================================================

#[test]
fn p2c_window_rules_stay_on_bm_recheck() {
    // A rule with offset/depth/within/negate is NOT AC-expressible: the AC
    // engine ignores all window options (acsmx2.cc:1015-:1077) and still
    // fires on a negated pattern's PRESENCE. The fire-leg must keep such
    // rules on the BM recheck (ground uniSearchReal, ips_content.cc:285)
    // instead of firing a raw pre-filter hit.
    let mut sc = RuleCoreState::default();
    add_content_rule(
        &mut sc,
        "Windowed",
        1,
        3000001,
        1,
        "tcp",
        "80",
        vec![lc_with_window(b"sqlmap", 8, true)],
    );
    let pkt = make_tcp_pkt(b"GET /xx?sqlmap=1 HTTP/1.1\r\n\r\n");
    // "sqlmap" sits at payload offset 8 ("GET /xx?" is 8 bytes), so the
    // offset-8 window [8..] still contains it — the BM recheck matches.

    // Empty AC set: a plain rule would be suppressed, but the window rule
    // falls back to the BM scan, which MATCHES (pattern present at offset
    // 8 >= offset 8) -> it still fires. This proves the delegation gate
    // routes window rules to the recheck, not to AC-set membership.
    let empty: HashSet<(u32, u32)> = HashSet::new();
    let fired = match_rules_with_ac(&sc, &pkt, &empty);
    assert_eq!(
        fired,
        vec![("Windowed".to_string(), 1, 3000001, 1)],
        "window rules must fall back to the BM recheck, not AC-set membership"
    );

    // A negate rule: the AC engine would fire on PRESENCE (it never reads
    // `negative`), so the fire-leg must NOT delegate it to the set — the BM
    // recheck owns the negation. Here the pattern is ABSENT, so the negated
    // rule matches under BM and must still fire with an EMPTY AC set.
    let mut sc2 = RuleCoreState::default();
    add_content_rule(
        &mut sc2,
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
    let fired = match_rules_with_ac(&sc2, &pkt_clean, &empty);
    assert_eq!(
        fired,
        vec![("Negated".to_string(), 1, 3000002, 1)],
        "negated rules must stay on the BM recheck (the AC set cannot model negation)"
    );
}

// ============================================================================
// (f) AC engine inertness fallback (compile-failure posture)
// ============================================================================

#[test]
fn p2c_inert_engine_keeps_bm_fallback() {
    // The spine fire-leg falls back to match_rules when the compile failed
    // (ac_ready == false) so content alerts never regress to silence. Mirror
    // that posture: with no engine registered, the drive records nothing and
    // the fallback matcher (NOT the AC face) decides.
    p2b_clear_engine();
    p2b_clear_matches();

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

    // Inert drive: 0 recorded.
    let nfound = p2b_drive_search(content_search_slice(&pkt));
    assert_eq!(nfound, 0, "no engine -> inert drive");
    assert!(p2b_recorded_matches().is_empty());

    // The fallback (interim) matcher still fires the content rule.
    let fired = match_rules(&sc, &pkt);
    assert_eq!(
        fired,
        vec![("SQLMAP attempt".to_string(), 1, 1000001, 3)],
        "the compile-failure fallback must keep content alerts"
    );
}