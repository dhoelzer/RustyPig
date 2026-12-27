//! P2b search-drive seam parity twin: verify the AC engine runs over payload
//! bytes and records matched (gid,sid,offset) with correct case semantics.
//!
//! House MD5 block + twin conventions (tests/p2a_engine_compile_parity_test.rs).
//!
//! Tests (req 5):
//! (a) Compile a small literal table, register in seat, run the drive over a
//!     buffer containing one literal -> recorded match has the right (gid,sid)
//!     and offset.
//! (b) A NON-nocase literal does NOT match mismatched-case input (the
//!     case-semantics point, req 3).
//! (c) A nocase literal DOES match mixed-case.
//! (d) Zero matches when the buffer contains none.

use std::collections::HashMap;

use snort3::detection::mpse_from_rules::{
    compile_engine_from_rules, p2b_batch_fire, p2b_clear_engine, p2b_clear_matches,
    p2b_drive_search, p2b_recorded_matches, p2b_register_engine, p2b_stash_batch,
};
use snort3::detection::parse_rule::LiteralContent;

// ============================================================================
// House MD5 block (tests/p2a_engine_compile_parity_test.rs:35-:116)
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
                aa
                    .wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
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

#[test]
fn p2b_ground_identity_pins() {
    let base = ground_base();

    // Ground acsmx2.cc (the AC_SEARCH_ALL macro lives here, :1089-:1114)
    let acsmx2_cc = format!("{}/src/search_engines/acsmx2.cc", base);
    let acsmx2_content = read(&acsmx2_cc);
    assert_eq!(
        md5_hex(acsmx2_content.as_bytes()),
        "9021ec956b4937de7fc96cda82e650f5",
        "ground acsmx2.cc md5 drifted (the AC_SEARCH_ALL macro home)"
    );
    assert_eq!(
        acsmx2_content.lines().count(),
        1363,
        "ground acsmx2.cc line count drifted"
    );

    // Ground ac_full.cc (the search_all impl, :122-:131)
    let ac_full_cc = format!("{}/src/search_engines/ac_full.cc", base);
    let ac_full_content = read(&ac_full_cc);
    assert_eq!(
        md5_hex(ac_full_content.as_bytes()),
        "bfd14a30de45663e1faa17ae731c60cb",
        "ground ac_full.cc md5 drifted (the search_all impl home)"
    );
    assert_eq!(
        ac_full_content.lines().count(),
        199,
        "ground ac_full.cc line count drifted"
    );

    // Ground mpse.cc (the batch drive, :74-:75 uses single search)
    let mpse_cc = format!("{}/src/framework/mpse.cc", base);
    let mpse_content = read(&mpse_cc);
    assert_eq!(
        md5_hex(mpse_content.as_bytes()),
        "eef02119515f86787aaa3bac60065af3",
        "ground mpse.cc md5 drifted (the batch drive home)"
    );
    assert_eq!(
        mpse_content.lines().count(),
        113,
        "ground mpse.cc line count drifted"
    );
}

// ============================================================================
// P2b twin tests (req 5)
// ============================================================================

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

#[test]
fn p2b_record_match_with_correct_identity_and_offset() {
    // Test (a): compile a small literal table, register in seat, run the drive
    // over a buffer containing one literal -> recorded match has the right
    // (gid,sid) and offset.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 100), vec![lc(b"GET ", true)]);
    table.insert((1, 200), vec![lc(b"evil", false), lc(b"BADAGENT", true)]);

    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);

    p2b_clear_matches();
    let nfound = p2b_drive_search(b"GET /path HTTP/1.1\r\n");

    assert_eq!(nfound, 1, "expected 1 match for 'GET '");
    let matches = p2b_recorded_matches();
    assert_eq!(matches.len(), 1, "expected 1 recorded match");
    assert_eq!(matches[0].gid, 1);
    assert_eq!(matches[0].sid, 100);
    // GROUND semantics (acsmx2.cc:1100-:1101): the match callback's `index` is
    // `T - Tx` evaluated AFTER T steps past the pattern, and the case check reads
    // back `T - mlist->n` — so `index` is the one-past-END offset of the match.
    // "GET " is 4 bytes starting at offset 0, so it ends at offset 4.
    assert_eq!(
        matches[0].offset, 4,
        "'GET ' (4 bytes) at offset 0 ends at one-past-end offset 4 (ground AC_SEARCH_ALL)"
    );

    p2b_clear_engine();
}

#[test]
fn p2b_non_nocase_does_not_match_mismatched_case() {
    // Test (b): a NON-nocase literal does NOT match mismatched-case input
    // (the case-semantics point, req 3).
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 300), vec![lc(b"ABC", false)]); // Case-sensitive

    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);

    // Mismatched case should NOT match
    p2b_clear_matches();
    let nfound = p2b_drive_search(b"abc");
    assert_eq!(nfound, 0, "non-nocase 'ABC' should NOT match 'abc'");
    assert_eq!(p2b_recorded_matches().len(), 0);

    // Exact case should match
    p2b_clear_matches();
    let nfound = p2b_drive_search(b"ABC");
    assert_eq!(nfound, 1, "non-nocase 'ABC' SHOULD match 'ABC'");
    assert_eq!(p2b_recorded_matches().len(), 1);

    p2b_clear_engine();
}

#[test]
fn p2b_nocase_matches_mixed_case() {
    // Test (c): a nocase literal DOES match mixed-case.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 400), vec![lc(b"ABC", true)]); // Case-insensitive

    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);

    // Lowercase should match
    p2b_clear_matches();
    let nfound = p2b_drive_search(b"abc");
    assert_eq!(nfound, 1, "nocase 'ABC' SHOULD match 'abc'");
    assert_eq!(p2b_recorded_matches().len(), 1);

    // Mixed case should match
    p2b_clear_matches();
    let nfound = p2b_drive_search(b"AbC");
    assert_eq!(nfound, 1, "nocase 'ABC' SHOULD match 'AbC'");
    assert_eq!(p2b_recorded_matches().len(), 1);

    // Uppercase should match
    p2b_clear_matches();
    let nfound = p2b_drive_search(b"ABC");
    assert_eq!(nfound, 1, "nocase 'ABC' SHOULD match 'ABC'");
    assert_eq!(p2b_recorded_matches().len(), 1);

    p2b_clear_engine();
}

#[test]
fn p2b_zero_matches_when_buffer_contains_none() {
    // Test (d): zero matches when the buffer contains none.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 500), vec![lc(b"NEVER", true)]);

    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);

    p2b_clear_matches();
    let nfound = p2b_drive_search(b"this buffer contains none of the patterns");
    assert_eq!(nfound, 0, "expected 0 matches");
    assert_eq!(p2b_recorded_matches().len(), 0);

    p2b_clear_engine();
}

#[test]
fn p2b_multiple_matches_in_single_buffer() {
    // Additional: multiple matches in a single buffer.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 600), vec![lc(b"foo", true)]);
    table.insert((2, 700), vec![lc(b"bar", true)]);

    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);

    p2b_clear_matches();
    let nfound = p2b_drive_search(b"foo and bar together");
    assert_eq!(nfound, 2, "expected 2 matches");
    let matches = p2b_recorded_matches();
    assert_eq!(matches.len(), 2);

    // Both matches should be present (order may vary due to HashMap iteration)
    let has_foo = matches.iter().any(|m| m.gid == 1 && m.sid == 600);
    let has_bar = matches.iter().any(|m| m.gid == 2 && m.sid == 700);
    assert!(has_foo, "expected match for (1,600)");
    assert!(has_bar, "expected match for (2,700)");

    p2b_clear_engine();
}

// ============================================================================
// P2b batch-fire leg tests (req 1b + 2): the stash-at-push → engine_batch_fire
// cycle that `fp_batch_search` (fp_detect.rs:2404-:2416) + `fp_search_sync`
// (fp_detect.rs:2355-:2369) perform. The stash holds OWNED bytes because the
// raw `MpseBatchKeyFace.buf: usize` is UNSOUND to reconstruct at fire time (the
// PMT-PDU leg's buffer is scope-local, fp_detect.rs:2507, dropped before fire).
// ============================================================================

#[test]
fn p2b_batch_fire_drives_stashed_buffer() {
    // The full push→fire cycle: stash a buffer (as fp_batch_search does), then
    // engine_batch_fire drives the engine over the stashed bytes and records.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 800), vec![lc(b"GET ", true)]);
    table.insert((1, 900), vec![lc(b"evil", false)]);

    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);

    p2b_clear_matches();
    let payload = b"HEAD /x HTTP/1.1\r\nGET /y HTTP/1.0\r\n";
    p2b_stash_batch(payload, payload.len() as u32);
    // Fire with the items-count arg (fp_search_sync passes items.len(); the fn
    // ignores it — it reads the stash, mirroring the C's map walk).
    p2b_batch_fire(1);

    let matches = p2b_recorded_matches();
    assert_eq!(matches.len(), 1, "expected exactly the 'GET ' match via the batch fire");
    assert_eq!(matches[0].gid, 1);
    assert_eq!(matches[0].sid, 800);
    // 'HEAD /x HTTP/1.1\r\n' is 18 bytes (indices 0-17), so 'GET ' starts at
    // offset 18 and ends at one-past-end offset 22 (ground AC_SEARCH_ALL,
    // acsmx2.cc:1100).
    assert_eq!(matches[0].offset, 22);

    p2b_clear_engine();
}

#[test]
fn p2b_batch_fire_dedups_repeated_keys() {
    // The same (ptr,len) key stashed twice (the same window searched by two
    // groups, fp_detect.rs:2409-:2415 entry().or_default()) is searched ONCE —
    // mirroring the C's items[key] map semantics (mpse_batch.h :71-:85).
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 1000), vec![lc(b"needle", true)]);

    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);

    p2b_clear_matches();
    let payload = b"hay needle stack";
    p2b_stash_batch(payload, payload.len() as u32);
    p2b_stash_batch(payload, payload.len() as u32); // same key — dedup
    p2b_batch_fire(2);

    let matches = p2b_recorded_matches();
    assert_eq!(
        matches.len(),
        1,
        "dedup: the repeated (ptr,len) key must be searched exactly once"
    );

    p2b_clear_engine();
}

#[test]
fn p2b_batch_fire_honors_len_clamp() {
    // The stash searches `len` bytes, NOT the whole buffer (ground searches
    // `item.first.len`, mpse.cc:74-:75; the pkt leg's detect_limit can be
    // SHORTER than data.len(), fp_detect.rs:2474-:2478). A pattern that lives
    // beyond `len` must NOT match.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 1100), vec![lc(b"TAIL", true)]);

    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);

    p2b_clear_matches();
    let payload = b"HEAD-TAIL";
    p2b_stash_batch(payload, 4); // len=4 → only "HEAD" is searched; "TAIL" is beyond
    p2b_batch_fire(1);

    assert_eq!(
        p2b_recorded_matches().len(),
        0,
        "the len clamp must exclude 'TAIL' (beyond len=4)"
    );

    // Now stash with the full length → 'TAIL' matches.
    p2b_clear_matches();
    let payload2 = b"HEAD-TAIL";
    p2b_stash_batch(payload2, payload2.len() as u32);
    p2b_batch_fire(1);
    assert_eq!(
        p2b_recorded_matches().len(),
        1,
        "full-length stash must find 'TAIL'"
    );

    p2b_clear_engine();
}

#[test]
fn p2b_batch_fire_inert_without_engine() {
    // The zero-growth gate: with NO engine registered, stashing nothing and
    // firing nothing — the detect path's common no-P2b path must not grow the
    // stash or record (the stash fn's seat gate).
    p2b_clear_matches();
    // No register — drive over a buffer directly: inert.
    let nfound = p2b_drive_search(b"GET /x");
    assert_eq!(nfound, 0, "no engine → inert drive");
    assert_eq!(p2b_recorded_matches().len(), 0);

    // Stash without an engine → gated out (nothing stashed).
    p2b_stash_batch(b"GET /x", 6);
    p2b_batch_fire(1);
    assert_eq!(
        p2b_recorded_matches().len(),
        0,
        "no engine → stash gated, fire inert"
    );
}

#[test]
fn p2b_record_carries_literal_index() {
    // Req 2: the record carries which_literal_index — a rule with TWO literals
    // must record the index of the literal that matched.
    let mut table: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
    table.insert((1, 1200), vec![lc(b"FIRST", true), lc(b"SECOND", true)]);

    let engine = compile_engine_from_rules(&table).unwrap();
    p2b_register_engine(engine);

    p2b_clear_matches();
    // 'SECOND' is literal_index 1.
    let nfound = p2b_drive_search(b"the SECOND rule");
    assert_eq!(nfound, 1);
    let matches = p2b_recorded_matches();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].gid, 1);
    assert_eq!(matches[0].sid, 1200);
    assert_eq!(matches[0].literal_index, 1, "must record WHICH literal matched");

    p2b_clear_engine();
}