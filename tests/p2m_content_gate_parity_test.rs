//! P2m — the Content-node gate twin: a dot-tree Content node's evaluate
//! provider GATES its leaf. The provider reads the per-rule literals from
//! the DOT_CONTENT_LITERALS seat, matches them against the packet's
//! payload-windowed bytes (DotPacketEvalView::payload_bytes), and returns
//! MATCH / NO_MATCH; NO_MATCH short-circuits the walk so the leaf under
//! the Content node is never reached.
//!
//! GROUND: detection_options.cc :532 the node-eval short-circuit — a node
//! whose evaluate returns NO_MATCH stops the child walk; ips_content.cc
//! :470 the content parse that feeds the gate; fp_detect.cc :640 the
//! MatchArray sort (order authority, cited in the P2m order note).
//!
//! P2m seated the gate the dot tree previously lacked (P2l measured the
//! tree root->leaf with NO Content node, so the ladder matched RTN-only
//! and over-fired). This twin drives the REAL production provider
//! (dot_content_provider) over a real DotOptionHost + a payload-carrying
//! packet view and proves:
//!   (1) content_matches_payload — the pure matcher the provider calls —
//!       matches a nocase literal present in the payload and rejects an
//!       absent one;
//!   (2) dot_content_provider returns MATCH when the seated literals hit
//!       and NO_MATCH when they miss (the gate face);
//!   (3) the default payload_bytes() is empty, so a view that does not
//!       override it gates NO_MATCH (no under-fire on byte-less views);
//!   (4) dot_content_seat_install + the provider round-trip a multi-
//!       literal set (ALL must match — the recheck_matches AND face).

#![allow(dead_code)]

use snort3::detection::detection_options::{
    DotCursor, DotOptionDataLeg, DotOptionHost, DotPacketEvalView, DotPacketHandle, DotTimeVal,
    dot_content_provider, dot_content_seat_install,
};
use snort3::detection::matcher::content_matches_payload;
use snort3::detection::parse_rule::LiteralContent;
use snort3::detection::rtn_checks::{IpApiLite, PacketLite};
use snort3::framework::ips_option::{CursorActionType, IpsOption, OptionType};
use std::cell::RefCell;
use std::rc::Rc;

/// the twin packet view — overrides payload_bytes() to carry real bytes
/// (the production FpPacketViewImpl face; the p2k/fprd TwinPkt pattern).
#[derive(Default)]
struct TwinPkt {
    payload: Vec<u8>,
}

impl DotPacketEvalView for TwinPkt {
    fn pkth_ts(&self) -> DotTimeVal {
        DotTimeVal::default()
    }
    fn context_num(&self) -> u64 {
        0
    }
    fn packet_flags(&self) -> u32 {
        0
    }
    fn set_packet_flags(&mut self, _flags: u32) {}
    fn proto_bits(&self) -> u32 {
        0
    }
    fn ptrs_udph_nonnull(&self) -> bool {
        false
    }
    fn has_flow(&self) -> bool {
        false
    }
    fn get_snort_protocol_id(&mut self) -> u16 {
        0
    }
    fn context_otnx_seat(&self) -> u64 {
        0
    }
    fn push_matched_buffer(&mut self, _name: &str, _bytes: &[u8], _size: usize) {}
    fn ensure_pkth(&mut self) {}
    fn pkt_lite_mirror(&self) -> PacketLite {
        PacketLite {
            proto_bits: 0,
            sp: 0,
            dp: 0,
            ip_api: IpApiLite::default(),
        }
    }
    // the P2m override: the Content gate's byte face (detection_options.rs
    // :1007-:1014 default is empty; the production view returns the payload).
    fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }
}

fn twin_handle(payload: &[u8]) -> DotPacketHandle {
    Rc::new(RefCell::new(TwinPkt {
        payload: payload.to_vec(),
    })) as DotPacketHandle
}

/// one literal entry (the LiteralContent shape, parse_rule.rs :216-:240).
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

/// a DotOptionHost seat for the provider's option-data leg.
fn content_host() -> Rc<RefCell<DotOptionHost>> {
    Rc::new(RefCell::new(DotOptionHost {
        base: IpsOption::new("content", OptionType::Content),
        cursor_type: CursorActionType::CatNone,
        retry_face: None,
        pattern: None,
        flowbits_setter: false,
    }))
}

fn cursor() -> DotCursor {
    DotCursor {
        inner: snort3::framework::cursor::Cursor::default(),
        extensible: false,
    }
}

// ---------------------------------------------------------------------------
// (1) content_matches_payload — the pure matcher the provider calls
// ---------------------------------------------------------------------------
#[test]
fn t01_content_matches_payload_hits_and_misses() {
    let payload = b"GET /admin/login HTTP/1.1 sqlmap/1.0".to_vec();
    // nocase "sqlmap" present -> true
    assert!(content_matches_payload(&[lc(b"sqlmap", true)], &payload));
    // case-sensitive "SQLMAP" absent (payload has lowercase) -> false
    assert!(!content_matches_payload(&[lc(b"SQLMAP", false)], &payload));
    // case-sensitive "sqlmap" present -> true
    assert!(content_matches_payload(&[lc(b"sqlmap", false)], &payload));
    // absent literal -> false
    assert!(!content_matches_payload(&[lc(b"nobody", true)], &payload));
    // empty payload never matches a non-empty literal
    assert!(!content_matches_payload(&[lc(b"sqlmap", true)], b""));
}

#[test]
fn t02_content_matches_payload_multi_literal_and_face() {
    let payload = b"GET /admin/login sqlmap/1.0".to_vec();
    // BOTH present -> true (the recheck_matches AND face)
    assert!(content_matches_payload(
        &[lc(b"/admin", false), lc(b"sqlmap", true)],
        &payload
    ));
    // ONE absent -> false
    assert!(!content_matches_payload(
        &[lc(b"/admin", false), lc(b"nobody", true)],
        &payload
    ));
    // empty pattern is the defensive false (matcher.rs :529)
    assert!(!content_matches_payload(&[lc(b"", true)], &payload));
}

// ---------------------------------------------------------------------------
// (2) dot_content_provider — the gate face over a real DotOptionHost
// ---------------------------------------------------------------------------
#[test]
fn t03_provider_match_when_literal_present() {
    let host = content_host();
    let ptr = Rc::as_ptr(&host).addr() as usize;
    dot_content_seat_install(ptr, vec![lc(b"sqlmap", true)]);

    let leg = DotOptionDataLeg::Option(Rc::clone(&host));
    let mut cur = cursor();
    let pkt = twin_handle(b"GET /admin sqlmap/1.0");
    // MATCH_INT == EvalStatus::Match as i32 == 1 (detection_options.rs :199)
    assert_eq!(dot_content_provider(&leg, &mut cur, &pkt), 1);
}

#[test]
fn t04_provider_no_match_when_literal_absent() {
    let host = content_host();
    let ptr = Rc::as_ptr(&host).addr() as usize;
    dot_content_seat_install(ptr, vec![lc(b"sqlmap", true)]);

    let leg = DotOptionDataLeg::Option(Rc::clone(&host));
    let mut cur = cursor();
    let pkt = twin_handle(b"GET /admin/login HTTP/1.1");
    // NO_MATCH_INT == EvalStatus::NoMatch as i32 == 0 (:198)
    assert_eq!(dot_content_provider(&leg, &mut cur, &pkt), 0);
}

#[test]
fn t05_provider_multi_literal_gate() {
    let host = content_host();
    let ptr = Rc::as_ptr(&host).addr() as usize;
    dot_content_seat_install(ptr, vec![lc(b"/admin", false), lc(b"sqlmap", true)]);

    let leg = DotOptionDataLeg::Option(Rc::clone(&host));
    let mut cur = cursor();
    // both present -> MATCH
    let pkt = twin_handle(b"GET /admin/login sqlmap/1.0");
    assert_eq!(dot_content_provider(&leg, &mut cur, &pkt), 1);
    // one absent -> NO_MATCH
    let pkt2 = twin_handle(b"GET /admin/login");
    assert_eq!(dot_content_provider(&leg, &mut cur, &pkt2), 0);
}

// ---------------------------------------------------------------------------
// (3) default payload_bytes() is empty -> a byte-less view gates NO_MATCH
// ---------------------------------------------------------------------------
#[derive(Default)]
struct ByteLessPkt;
impl DotPacketEvalView for ByteLessPkt {
    fn pkth_ts(&self) -> DotTimeVal {
        DotTimeVal::default()
    }
    fn context_num(&self) -> u64 {
        0
    }
    fn packet_flags(&self) -> u32 {
        0
    }
    fn set_packet_flags(&mut self, _flags: u32) {}
    fn proto_bits(&self) -> u32 {
        0
    }
    fn ptrs_udph_nonnull(&self) -> bool {
        false
    }
    fn has_flow(&self) -> bool {
        false
    }
    fn get_snort_protocol_id(&mut self) -> u16 {
        0
    }
    fn context_otnx_seat(&self) -> u64 {
        0
    }
    fn push_matched_buffer(&mut self, _name: &str, _bytes: &[u8], _size: usize) {}
    fn ensure_pkth(&mut self) {}
    fn pkt_lite_mirror(&self) -> PacketLite {
        PacketLite::default()
    }
    // inherits the EMPTY default (detection_options.rs :1012)
}

#[test]
fn t06_default_payload_bytes_empty() {
    let pkt = ByteLessPkt::default();
    assert!(pkt.payload_bytes().is_empty());
    // an empty payload never matches a non-empty literal -> NO_MATCH
    assert!(!content_matches_payload(&[lc(b"sqlmap", true)], pkt.payload_bytes()));
}

// ---------------------------------------------------------------------------
// (4) seat round-trip + no-literals no-gate face
// ---------------------------------------------------------------------------
#[test]
fn t07_seat_roundtrip_and_unseated_node() {
    let host = content_host();
    let ptr = Rc::as_ptr(&host).addr() as usize;
    dot_content_seat_install(ptr, vec![lc(b"admin", false)]);

    let leg = DotOptionDataLeg::Option(Rc::clone(&host));
    let mut cur = cursor();
    let pkt = twin_handle(b"/admin");
    assert_eq!(dot_content_provider(&leg, &mut cur, &pkt), 1);

    // a NON-option node carries no content gate -> MATCH (no-gate face,
    // dot_content_provider :774): the Null leg never short-circuits.
    let null_leg = DotOptionDataLeg::Null;
    assert_eq!(dot_content_provider(&null_leg, &mut cur, &pkt), 1);
}