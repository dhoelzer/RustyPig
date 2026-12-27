// p2a_engine_compile_parity_test.rs — Unit P2a twin: the engine-from-rules
// compile seam (src/detection/mpse_from_rules.rs).
//
// Proves the helper builds ONE ground-shaped AcfMpse from a
// literal_contents_by_rule-style table, adds every literal (nocase/negate
// mapped, rule identity in the user seat, NULL agent), compiles to a DFA, and
// that the compiled DFA matches.
//
// Ground files acted on (identity pins below):
// - detection/fp_create.cc (add leg: fpFinishRuleGroupRule :398-:435,
//   PatternDescriptor :430-:431, add_pattern :433)
// - search_engines/ac_full.cc (AcfMpse ctor/add_pattern/prep_patterns/search)
// - search_engines/acsmx2.cc (acsmAddPattern2 :790-:819, acsmCompile2 :971-:977)
//
// Engine-behaviour facts this test is built on (measured, not guessed):
// - Single acsm_search_dfa_full is case-INSENSITIVE for every pattern: the
//   DFA is built from the uppercased `patrn` (acsmx2.cc:550 AddPatternStates)
//   and the input is xlat-converted per byte (acsmx2.cc:995 sindex =
//   xlatcase[T[0]]). The nocase-vs-memcmp(casepatrn) discrimination lives in
//   acsm_search_dfa_full_all (acsmx2.cc:1101; port twin acsmx2.rs:1662-:1677),
//   so the nocase flag test uses search_all with a non-nocase negative control.
// - The negated bit is stored on ACSM_PATTERN2.negative (acsmx2.cc:811) but
//   consumed ONLY by acsmBuildMatchStateTrees2 (acsmx2.cc:864), which the null
//   agent skips; AcfMpse.obj is private, so the bit is not observable via the
//   public API. Test (d) asserts the observable consequence (a negate literal
//   still compiles and still DFA-matches — negation is applied by the
//   option-tree recheck, recon §5) and documents the non-observability.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ac_full_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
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
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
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
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

// ---------------------------------------------------------------------------
// identity pins (ground identity law: re-measured 2026-12-27)
// ---------------------------------------------------------------------------
#[cfg(test)]
mod identity_pins {
    use super::*;

    #[test]
    fn ground_ac_full_cc_identity() {
        let bytes = read(&Path::new(&format!(
            "{}/src/search_engines",
            ground_base()
        ))
        .join("ac_full.cc"));
        assert_eq!(md5_hex(&bytes), "bfd14a30de45663e1faa17ae731c60cb", "ac_full.cc md5");
        assert_eq!(bytes.len(), 5005, "ac_full.cc size");
        assert_eq!(String::from_utf8_lossy(&bytes).lines().count(), 199, "ac_full.cc line count");
    }

    #[test]
    fn ground_fp_create_cc_identity() {
        let bytes = read(&Path::new(&format!(
            "{}/src/detection",
            ground_base()
        ))
        .join("fp_create.cc"));
        assert_eq!(md5_hex(&bytes), "18fc9ec759ed366727d7244ba8233f08", "fp_create.cc md5");
        assert_eq!(bytes.len(), 52347, "fp_create.cc size");
        assert_eq!(String::from_utf8_lossy(&bytes).lines().count(), 1713, "fp_create.cc line count");
    }
}

// ---------------------------------------------------------------------------
// functional: the P2a compile seam
// ---------------------------------------------------------------------------
#[cfg(test)]
mod p2a_compile_seam {
    use std::collections::HashMap;
    use std::os::raw::{c_int, c_void};
    use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};

    use snort3::detection::mpse_from_rules::{
        compile_engine_from_rules, resolve_rule_identity,
    };
    use snort3::detection::parse_rule::LiteralContent;
    use snort3::framework::mpse::MpseBase;
    use snort3::search_engines::ac_full::full_counts_snapshot;

    // Synthetic LiteralContent (all fields pub, parse_rule.rs:216-:240).
    // Window fields default to unset (P2a ignores them — recon §5).
    fn lc(pattern: &[u8], nocase: bool, negate: bool) -> LiteralContent {
        LiteralContent {
            pattern: pattern.to_vec(),
            nocase,
            negate,
            depth: 0,
            depth_set: false,
            offset: 0,
            offset_set: false,
            distance: 0,
            distance_set: false,
            feasible: true,
        }
    }

    // 2 rules, 3 literals total (the brief's required shape):
    //   rule (1,100): "GET " (plain)
    //   rule (1,200): "evil" (plain) + "BADAGENT" (nocase)
    fn synthetic_table() -> HashMap<(u32, u32), Vec<LiteralContent>> {
        let mut t: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
        t.insert((1, 100), vec![lc(b"GET ", false, false)]);
        t.insert(
            (1, 200),
            vec![lc(b"evil", false, false), lc(b"BADAGENT", true, false)],
        );
        t
    }

    // Match callback that counts invocations and records the resolved rule
    // identity of the FIRST match (context = *const Rec). Returning 0 keeps
    // the search running (ground acsmx2.cc:1002-:1006: >0 stops at first).
    struct Rec {
        count: AtomicI32,
        first_rule: AtomicU64, // packed (gid << 32) | sid; u64::MAX = unset
    }

    unsafe extern "C" fn counting_match(
        user: *mut c_void,
        _tree: *mut c_void,
        _index: c_int,
        context: *mut c_void,
        _list: *mut c_void,
    ) -> c_int {
        if context.is_null() {
            return 0;
        }
        let rec = context as *mut Rec;
        let n = unsafe { (*rec).count.fetch_add(1, Ordering::SeqCst) };
        if n == 0 {
            // Resolve the rule-identity seat (the P2a user-seat contract).
            let gid_sid = resolve_rule_identity(user);
            if let Some((gid, sid)) = gid_sid {
                let packed = ((gid as u64) << 32) | (sid as u64);
                unsafe {
                    (*std::ptr::addr_of_mut!((*rec).first_rule)).store(packed, Ordering::SeqCst)
                };
            }
        }
        0
    }

    fn new_rec() -> Rec {
        Rec {
            count: AtomicI32::new(0),
            first_rule: AtomicU64::new(u64::MAX),
        }
    }

    // (a) build an engine from the synthetic table; assert pattern count and
    // that the compile (prep_patterns inside the helper) succeeded — a failed
    // compile would surface as Err here.
    #[test]
    fn compile_from_synthetic_table_counts_and_compiles() {
        let table = synthetic_table();
        let compiled = compile_engine_from_rules(&table).expect("compile must succeed");
        // 3 literals across 2 rules (the brief's required shape).
        assert_eq!(compiled.pattern_count(), 3, "three literals registered");
        assert_eq!(compiled.seat_count(), 3, "one rule-identity seat per pattern");
        // The engine seat is a live ac_full engine.
        assert_eq!(compiled.engine().get_pattern_count(), 3, "engine pattern count");
    }

    // (b) the compiled engine, searched over a buffer containing one literal,
    // reports that match — and the match callback resolves the rule identity
    // from the P2a user seat.
    #[test]
    fn compiled_engine_search_hits_report_rule_identity() {
        let table = synthetic_table();
        let mut compiled = compile_engine_from_rules(&table).expect("compile");
        let rec = new_rec();
        let before = full_counts_snapshot();
        let text = b"xxGET / HTTP/1.1yy";
        let mut state: i32 = 0;
        let found = compiled.engine_mut().search(
            text.as_ptr() as *const u8,
            text.len() as c_int,
            counting_match,
            &rec as *const Rec as *mut c_void,
            &mut state,
        );
        assert!(found >= 1, "at least one DFA match for 'GET ' in the buffer");
        assert!(rec.count.load(Ordering::SeqCst) >= 1, "match callback fired");
        // The first recorded match must carry rule (1,100)'s identity.
        let packed = rec.first_rule.load(Ordering::SeqCst);
        assert_ne!(packed, u64::MAX, "rule identity seat resolved");
        assert_eq!(packed >> 32, 1, "gid from seat");
        assert_eq!(packed & 0xffff_ffff, 100, "sid from seat");
        // cc:113-:114 + cc:118-:119 counting legs ride the thread-local seat.
        let after = full_counts_snapshot();
        assert_eq!(after.searches - before.searches, 1, "searches counted");
        assert_eq!(after.bytes - before.bytes, text.len() as u64, "bytes counted");
    }

    // (c) a nocase literal matches mixed-case input. Measured engine fact: the
    // single-search DFA is case-insensitive for EVERY pattern (DFA built from
    // uppercased patrn, acsmx2.cc:550; input xlat-converted, acsmx2.cc:995),
    // so the nocase flag's real discrimination lives in search_all
    // (acsmx2.cc:1101 `if ( mlist->nocase || (memcmp (mlist->casepatrn, ...`),
    // port twin acsmx2.rs:1662-:1677). This test therefore uses search_all
    // with a NON-nocase negative control: the nocase pattern matches
    // mixed-case input, the plain pattern does NOT.
    #[test]
    fn nocase_literal_matches_mixed_case_via_search_all() {
        let mut t: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
        t.insert((2, 300), vec![lc(b"badagent", true, false)]); // nocase
        t.insert((2, 301), vec![lc(b"badagent", false, false)]); // case-sensitive control
        let mut compiled = compile_engine_from_rules(&t).expect("compile");

        // Mixed-case input.
        let text = b"prefixBADAGENTsuffix";

        // search_all with the nocase engine: the nocase pattern fires.
        let rec_nc = new_rec();
        let mut state: i32 = 0;
        let found_nc = compiled.engine_mut().search_all(
            text.as_ptr() as *const u8,
            text.len() as c_int,
            counting_match,
            &rec_nc as *const Rec as *mut c_void,
            &mut state,
        );
        assert!(found_nc >= 1, "nocase pattern matches mixed-case input via search_all");
        assert_eq!(rec_nc.first_rule.load(Ordering::SeqCst) >> 32, 2, "nocase rule gid");
        assert_eq!(rec_nc.first_rule.load(Ordering::SeqCst) & 0xffff_ffff, 300, "nocase rule sid");

        // Negative control: a SEPARATE engine with the plain (case-sensitive)
        // pattern must NOT fire on the mixed-case buffer under search_all
        // (memcmp against casepatrn fails, acsmx2.cc:1101).
        let mut t2: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
        t2.insert((2, 301), vec![lc(b"badagent", false, false)]);
        let mut compiled2 = compile_engine_from_rules(&t2).expect("compile control");
        let rec_cs = new_rec();
        let mut state2: i32 = 0;
        let found_cs = compiled2.engine_mut().search_all(
            text.as_ptr() as *const u8,
            text.len() as c_int,
            counting_match,
            &rec_cs as *const Rec as *mut c_void,
            &mut state2,
        );
        assert_eq!(found_cs, 0, "case-sensitive control must NOT match mixed-case input");
        assert_eq!(rec_cs.count.load(Ordering::SeqCst), 0, "control callback silent");
    }

    // (d) a negate literal: the negated bit rides PatternDescriptor.negated
    // (ground fp_create.cc:431 desc(pmd->is_no_case(), pmd->is_negated(), ...)
    // → acsmAddPattern2 :811 plist->negative = negative). It is NOT observable
    // via the public API (AcfMpse.obj is private; the bit is consumed only by
    // acsmBuildMatchStateTrees2, acsmx2.cc:864, which the null agent skips).
    // The observable P2a consequence: a negate literal still compiles and
    // still DFA-matches (negation is applied later by the option-tree recheck,
    // recon §5 / ips_content.cc:353-:359 uniSearchReal).
    #[test]
    fn negate_literal_compiles_and_still_matches() {
        let mut t: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
        t.insert((3, 400), vec![lc(b"stealth", false, true)]); // negate = true
        let mut compiled = compile_engine_from_rules(&t).expect("negate literal must compile");
        assert_eq!(compiled.pattern_count(), 1, "negate literal registered");

        let rec = new_rec();
        let text = b"payload stealth here";
        let mut state: i32 = 0;
        let found = compiled.engine_mut().search(
            text.as_ptr() as *const u8,
            text.len() as c_int,
            counting_match,
            &rec as *const Rec as *mut c_void,
            &mut state,
        );
        assert!(found >= 1, "negate literal still DFA-matches (negation = recheck concern)");
        assert_eq!(rec.first_rule.load(Ordering::SeqCst) & 0xffff_ffff, 400, "negate rule sid");
    }

    // Edge: an empty table compiles to a zero-pattern engine (no patterns,
    // prep_patterns succeeds). Guards the no-literal boot case.
    #[test]
    fn empty_table_compiles_zero_patterns() {
        let t: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
        let compiled = compile_engine_from_rules(&t).expect("empty table must compile");
        assert_eq!(compiled.pattern_count(), 0, "zero patterns");
        assert_eq!(compiled.seat_count(), 0, "zero seats");
    }

    // Edge: the zero-byte parse artifact (unbalanced quote, parse_rule.rs:1091)
    // is skipped — it must not become a pattern.
    #[test]
    fn empty_pattern_artifact_is_skipped() {
        let mut t: HashMap<(u32, u32), Vec<LiteralContent>> = HashMap::new();
        t.insert((4, 500), vec![lc(b"", false, false), lc(b"real", false, false)]);
        let compiled = compile_engine_from_rules(&t).expect("compile");
        assert_eq!(compiled.pattern_count(), 1, "zero-byte artifact skipped");
    }

    // Ownership: compile → drop → recompile must keep working (the rule seats
    // are freed exactly once by CompiledEngine::drop; the engine frees its own
    // ACSM_STRUCT2 via AcfMpse::drop → acsmFree2). Running this after the
    // other tests in the same binary exercises the free path repeatedly.
    #[test]
    fn drop_and_recompile_is_clean() {
        for _ in 0..3 {
            let table = synthetic_table();
            let compiled = compile_engine_from_rules(&table).expect("compile");
            assert_eq!(compiled.pattern_count(), 3);
            // compiled drops here → seats freed + engine freed.
        }
        // A fourth compile after three drops must still be healthy.
        let table = synthetic_table();
        let mut compiled = compile_engine_from_rules(&table).expect("compile after drops");
        let rec = new_rec();
        let text = b"evil";
        let mut state: i32 = 0;
        let found = compiled.engine_mut().search(
            text.as_ptr() as *const u8,
            text.len() as c_int,
            counting_match,
            &rec as *const Rec as *mut c_void,
            &mut state,
        );
        assert!(found >= 1, "engine healthy after repeated compile/drop cycles");
    }
}