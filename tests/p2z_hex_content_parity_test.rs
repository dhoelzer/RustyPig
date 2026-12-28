// tests/p2z_hex_content_parity_test.rs — twin test for P2z: hex/pipe content
// parsing wiring (src/detection/parse_rule.rs capture_content_witness).
//
// WHAT THIS PROVES: the content witness runs the option token through the
// ground-faithful byte-code decoder parse_byte_code (twin of ground
// parser/parse_utils.cc:47-121) exactly like ground's parse_content
// (ips_content.cc:470-494: `parse_byte_code(rule, negated, buf)` on the RAW
// token), so:
//   (a) `content:"|73 71|"` decodes to bytes [0x73,0x71] and is feasible;
//   (b) the canonical negate form `content:!"|81 80|"` (bang OUTSIDE the
//       quotes — ground's own example, ips_isdataat.cc:33 `content:!"|0a|"`)
//       sets negate and decodes [0x81,0x80]; a bang INSIDE the quotes is a
//       LITERAL 0x21 byte (ground parse_utils.cc state 2 pushes it; the
//       `!`-only-in-state-0/1 rule means inside-quote `!` never negates);
//   (c) plain `content:"abc"` still decodes to b"abc" (state 2 passthrough,
//       parse_utils.cc:80-88) — unchanged behavior;
//   (d) mixed `content:"abc|21|def"` decodes to b"abc!def".
//
// GROUND IDENTITY ANCHORS (measured 2026-12-28):
// - decoder: ground src/parser/parse_utils.cc:47-121 (state machine:
//   state 0/1 `!` + quote strip, state 2 text passthrough + `|` entry,
//   state 4 hex accumulate + space flush); port twin
//   src/parser/parse_utils.rs:53-131.
// - call site: ground src/ips_options/ips_content.cc:470-494 parse_content —
//   feeds the raw quoted token, set_literal()/set_negated() on the DECODED
//   buffer unconditionally; failure -> early return (no option).
// - feasibility: ground has NO printable/metachar gate on decoded content
//   (ips_content.cc:478-491 copies buf.size() bytes verbatim) — the port's
//   old literal_bytes_feasible gate was removed; feasibility is now
//   !pattern.is_empty() (an empty pattern can never match: the honest
//   no-match posture).

use snort3::detection::parse_rule::{parse_rule_opt_set, RuleCoreState};

/// Drive the public witness entry (parse_rule_opt_set ->
/// capture_content_witness) exactly like the parse stream does for a
/// `content:<token>` option segment, and return the captured literals.
fn capture(opt: &str) -> snort3::detection::parse_rule::RuleCoreState {
    let mut sc = RuleCoreState::default();
    parse_rule_opt_set(&mut sc, "content", opt, "");
    sc
}

#[test]
fn hex_pipe_content_decodes_and_is_feasible() {
    // (a) content:"|73 71|" -> [0x73,0x71] ("sq"), feasible, not negated.
    let sc = capture("\"|73 71|\"");
    assert_eq!(sc.literal_contents.len(), 1);
    let lc = &sc.literal_contents[0];
    assert_eq!(lc.pattern, vec![0x73, 0x71]);
    assert!(lc.feasible);
    assert!(!lc.negate);
    assert!(!lc.nocase);
}

#[test]
fn negate_prefix_outside_quotes_sets_negate() {
    // (b) canonical ground form: content:!"|81 80|" — bang OUTSIDE the quotes
    // (ips_isdataat.cc:33 `content:!"|0a|"`). Decoder state 0 sees `!` ->
    // negate=true, state 1 strips the quotes, state 4 decodes the hex.
    let sc = capture("!\"|81 80|\"");
    assert_eq!(sc.literal_contents.len(), 1);
    let lc = &sc.literal_contents[0];
    assert!(lc.negate, "bang outside quotes must set negate");
    assert_eq!(lc.pattern, vec![0x81, 0x80]);
    assert!(lc.feasible, "decoded bytes are arbitrary; non-printable is fine");
}

#[test]
fn bang_inside_quotes_is_a_literal_byte_not_negate() {
    // (b') GROUND-AUTHORITY correction of the brief's phrasing: in
    // content:"!|81 80|" the `!` is INSIDE the quotes, so the decoder is in
    // state 2 (text passthrough, parse_utils.cc:80-88) and pushes 0x21 as a
    // literal byte; negate stays false. Ground behaves identically (same
    // state machine) — ground wins on this dispute.
    let sc = capture("\"!|81 80|\"");
    assert_eq!(sc.literal_contents.len(), 1);
    let lc = &sc.literal_contents[0];
    assert!(!lc.negate, "inside-quote `!` is literal 0x21, never negate");
    assert_eq!(lc.pattern, vec![0x21, 0x81, 0x80]);
    assert!(lc.feasible);
}

#[test]
fn plain_ascii_content_unchanged() {
    // (c) content:"abc" -> b"abc" passthrough via state 2.
    let sc = capture("\"abc\"");
    assert_eq!(sc.literal_contents.len(), 1);
    let lc = &sc.literal_contents[0];
    assert_eq!(lc.pattern, b"abc".to_vec());
    assert!(lc.feasible);
    assert!(!lc.negate);
}

#[test]
fn mixed_text_and_hex_content_decodes() {
    // (d) content:"abc|21|def" -> b"abc!def" (0x21 = '!').
    let sc = capture("\"abc|21|def\"");
    assert_eq!(sc.literal_contents.len(), 1);
    let lc = &sc.literal_contents[0];
    assert_eq!(lc.pattern, b"abc!def".to_vec());
    assert!(lc.feasible);
    assert!(!lc.negate);
}

#[test]
fn decoded_nonprintable_and_metachar_bytes_are_feasible() {
    // The old conservative gate (printable ASCII + regex-metachar exclusion)
    // is GONE: ground set_literal()s the decoded buffer unconditionally
    // (ips_content.cc:485-488). Control bytes and metachars decode to
    // feasible literals (the interim matchers are byte-level, so metachars
    // carry no special meaning).
    let sc = capture("\"|01 02 2e 2a|\"");
    let lc = &sc.literal_contents[0];
    assert_eq!(lc.pattern, vec![0x01, 0x02, 0x2e, 0x2a]);
    assert!(lc.feasible, "arbitrary decoded bytes must be feasible");
}

#[test]
fn malformed_and_empty_content_stay_infeasible() {
    // Truly malformed byte-code (`!` prefix then garbage before the quote):
    // decoder state 1 rejects (c must be '"' when input[len-1] == '"') ->
    // ok=false -> the honest no-match entry (empty pattern, feasible=false).
    // Ground: parse_content returns early on failure (ips_content.cc:475-476).
    let sc = capture("!ab\"");
    let lc = &sc.literal_contents[0];
    assert!(lc.pattern.is_empty());
    assert!(!lc.feasible);

    // GROUND QUIRK (documented in the port twin, parse_utils.rs:9-10): a
    // dangling hex run without a closing `|` never flushes — `"|73 71"`
    // (missing closing pipe) decodes to [0x73] with ok=true (the space
    // flushed 0x73; the trailing 0x71 run is dropped). Ground behaves
    // identically (same state machine, parse_utils.cc:90-116) — twin-pinned.
    let sc = capture("\"|73 71\"");
    let lc = &sc.literal_contents[0];
    assert_eq!(lc.pattern, vec![0x73]);
    assert!(lc.feasible);

    // Empty content "": decodes ok to an EMPTY buffer -> feasible=false
    // (an empty pattern can never match; honest no-match posture).
    let sc = capture("\"\"");
    let lc = &sc.literal_contents[0];
    assert!(lc.pattern.is_empty());
    assert!(!lc.feasible);
}

#[test]
fn hex_content_keeps_modifier_folds() {
    // FIX-3/D2 preservation: offset/depth/nocase folds still apply to a
    // hex-decoded literal (the modifier witness folds into the last entry).
    let mut sc = RuleCoreState::default();
    parse_rule_opt_set(&mut sc, "content", "\"|73 71|\"", "");
    parse_rule_opt_set(&mut sc, "content", "nocase", "");
    parse_rule_opt_set(&mut sc, "depth", "10", "");
    let lc = &sc.literal_contents[0];
    assert_eq!(lc.pattern, vec![0x73, 0x71]);
    assert!(lc.nocase);
    assert_eq!(lc.depth, 10);
    assert!(lc.depth_set);
    assert!(lc.feasible);
}