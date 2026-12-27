//! mpse_from_rules.rs — Unit P2a: the engine-from-rules compile seam.
//!
//! Builds ONE ground-shaped `AcfMpse` (Aho-Corasick full) from the port's
//! already-captured per-rule literal-content table (`RuleCoreState::
//! literal_contents_by_rule`, parse_rule.rs:320), adds every literal as a
//! pattern (nocase/negate mapped, rule identity in the `user` seat, NULL
//! agent to skip tree-building), and compiles to a DFA. This is the
//! "engine-from-rules compile" seam; it is unit-testable in isolation (no
//! packet, no spine).
//!
//! WHY THIS HOME (src/detection/, not src/search_engines/):
//! - The INPUT is a detection-side structure: `LiteralContent` +
//!   `literal_contents_by_rule` live in `detection/parse_rule.rs`.
//! - The ground chain this mirrors is detection-side: `fpFinishRuleGroupRule`
//!   (detection/fp_create.cc:398-:435) builds the PatternDescriptor and calls
//!   `mpse->add_pattern`, and `compile_mpses` (detection/fp_utils.cc:723-:746)
//!   drives `prep_patterns`. The house puts the detection compile chain in
//!   `detection/` (fp_create.rs, fp_utils.rs, matcher.rs all live there).
//! - It CONSUMES the search engine (`AcfMpse` from search_engines/ac_full.rs)
//!   but does not extend it; search_engines/ holds engine primitives, not
//!   rule→engine wiring.
//!
//! GROUND COMPILE CHAIN (recon §1, re-verified against the tree):
//! - `fpFinishRuleGroupRule` builds
//!   `Mpse::PatternDescriptor desc(pmd->is_no_case(), pmd->is_negated(),
//!   pmd->is_literal(), false, pmd->mpse_flags)` (fp_create.cc:430-:431) then
//!   `mpse->add_pattern(pattern, len, desc, pmx)` (fp_create.cc:433).
//! - `AcfMpse::add_pattern` → `acsmAddPattern2(obj, P, m, desc.no_case,
//!   desc.negated, user)` (ac_full.cc:93-:94; acsmx2.cc:790-:819). NOTE:
//!   `acsmAddPattern2` reads ONLY `no_case` and `negated` from the descriptor
//!   (acsmx2.cc:811 `plist->nocase = nocase; plist->negative = negative;`);
//!   `literal`/`multi_match`/`flags` are NOT engine-observable.
//! - Compile: `compile_mpses` → `prep_patterns` → `acsmCompile2` (acsmx2.cc:971).
//!   `acsmCompile2` only calls `acsmBuildMatchStateTrees2` when the agent is
//!   NON-NULL (acsmx2.cc:976-:977; port twin acsmx2.rs:1437-:1439). For P2a we
//!   PASS A NULL AGENT — skip tree-building entirely; carry the rule identity
//!   (gid,sid) in the `user` seat so a later unit can resolve it.
//!
//! NEGATE SEMANTICS (recon §5, measured): the `negative` bit is stored on
//! `ACSM_PATTERN2.negative` (acsmx2.h:71) but is consumed ONLY by
//! `acsmBuildMatchStateTrees2` (acsmx2.cc:864 `if (mlist->negative)` →
//! `agent->negate_list`), which the null agent skips. `acsm_search_dfa_full`
//! (acsmx2.cc:1015-:1077) does NOT read `negative` — a negate literal still
//! produces a DFA match; the negation is applied later by the rule-option-tree
//! recheck (uniSearchReal, ips_content.cc:353-:359). So P2a maps negate →
//! `desc.negated` faithfully and the bit rides the pattern for the later unit.
//!
//! WINDOW FIELDS (offset/depth/distance/within): these are RECHECK concerns
//! (recon §5) — ground's AC engine matches raw literal occurrences and knows
//! nothing about windows. P2a adds the raw literal bytes ONLY; the window
//! math stays in the option-tree recheck (uni_search_real, ips_content.rs:266).
//!
//! OWNERSHIP CONTRACT:
//! - `CompiledEngine` owns the `AcfMpse` (which owns the `ACSM_STRUCT2` seat
//!   and frees it via Drop → `acsmFree2`, ac_full.rs:267-:285 → acsmx2.rs:1850).
//! - Each pattern's `user` seat is a leaked `Box<(u32, u32)>` (rule identity).
//!   The engine does NOT free these: with a null agent, `acsmFree2` skips
//!   `user_free` (acsmx2.rs:1900 `if !(*acsm).agent.is_null() && ...`).
//!   `CompiledEngine::drop` frees them explicitly via the stored `rule_seats`.
//!   Net: no leak, no double-free.
//!
//! P2a scope: compile seam ONLY. P2b (search-drive) and P2c (fire-leg) are
//! separate later units.

use std::collections::HashMap;
use std::os::raw::c_void;
use std::sync::Once;

use crate::detection::parse_rule::LiteralContent;
use crate::framework::mpse::{MpseBase, PatternDescriptor};
use crate::search_engines::ac_full::{acf_init, AcfMpse};

/// cc:158-:162 `acf_init` → `acsmx2_init_xlatcase()` + `acsm_init_summary()`.
/// Run ONCE per process (house `ensure_init()` pattern,
/// ac_full_parity_test.rs:157-:161): `acsmx2_init_xlatcase` fills the
/// `xlatcase` table the first time and self-disables via the `xlatinit` flag
/// (acsmx2.rs:406-:424), so the Once guard avoids needlessly re-zeroing the
/// global `summary` on every compile. REQUIRED before any `add_pattern`:
/// `ConvertCaseEx` (acsmx2.rs:434-:441) reads `xlatcase`, which is all-zero
/// until init — without it every pattern byte converts to 0 and nocase
/// matching would break.
fn ensure_engine_init() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| unsafe { acf_init() });
}

/// A compiled Aho-Corasick engine built from the per-rule literal table.
///
/// Owns the `AcfMpse` (which owns the `ACSM_STRUCT2` and frees it via Drop)
/// AND the rule-identity seats passed as `user` to each pattern (the engine
/// does not free them — null agent — so this struct owns them).
pub struct CompiledEngine {
    /// The compiled AC engine. Its Drop frees the ACSM_STRUCT2 (ac_full.rs:267-:285).
    engine: AcfMpse,
    /// Rule-identity seats: one leaked `Box<(u32, u32)>` per pattern, stored as
    /// raw pointers. Freed by this struct's Drop (the engine will not, null agent).
    rule_seats: Vec<*mut (u32, u32)>,
}

impl CompiledEngine {
    /// Borrow the underlying engine (for `get_pattern_count`, `print_info`, etc.).
    #[inline]
    pub fn engine(&self) -> &AcfMpse {
        &self.engine
    }

    /// Mutably borrow the underlying engine (for `search`, which takes `&mut self`).
    #[inline]
    pub fn engine_mut(&mut self) -> &mut AcfMpse {
        &mut self.engine
    }

    /// Number of patterns registered (== number of non-empty literals added).
    #[inline]
    pub fn pattern_count(&self) -> i32 {
        self.engine.get_pattern_count()
    }

    /// Number of patterns registered that carry a rule-identity seat.
    /// (Equals `pattern_count` — every added pattern got a seat.)
    #[inline]
    pub fn seat_count(&self) -> usize {
        self.rule_seats.len()
    }
}

impl Drop for CompiledEngine {
    fn drop(&mut self) {
        // Free the rule-identity seats. AcfMpse::drop → acsmFree2 does NOT free
        // them: with a null agent the `user_free` leg is skipped (acsmx2.rs:1900).
        for ptr in self.rule_seats.drain(..) {
            // SAFETY: each ptr is a live Box<(u32,u32)> pushed by
            // compile_engine_from_rules; every seat is freed exactly once here.
            unsafe {
                drop(Box::from_raw(ptr));
            }
        }
        // self.engine drops here → AcfMpse::drop → acsmFree2 (ac_full.rs:275-:284).
    }
}

/// Build a compiled `AcfMpse` from the per-rule literal-content table.
///
/// Mirrors ground's `fpFinishRuleGroupRule` add leg (fp_create.cc:430-:433) +
/// `compile_mpses` compile leg (fp_utils.cc:723-:746), with a NULL agent so
/// `acsmCompile2` skips `acsmBuildMatchStateTrees2` (acsmx2.rs:1437-:1439).
///
/// # Arguments
/// * `literal_contents_by_rule` — the (gid,sid) → Vec<LiteralContent> table
///   captured at parse time (parse_rule.rs:320, stashed at parse_rule.rs:2118).
///
/// # Returns
/// `Result<CompiledEngine, i32>` — the compiled engine on success, or the
/// `add_pattern`/`prep_patterns` error code on failure (seats are freed on the
/// error path; no leak).
///
/// # Skip policy
/// Entries with an EMPTY pattern (the unbalanced-quote parse artifact,
/// parse_rule.rs:1091-:1102) are skipped — they carry zero bytes and are not
/// literals. Every other entry is added verbatim: the `feasible` flag is a
/// matcher concern (recon §5 — the AC engine is a pre-filter; the option-tree
/// recheck applies offset/depth/distance/within/negate), so P2a does NOT
/// filter on it. NOTE (interim-capture limitation, documented): a hex/pipe
/// content witness stores its RAW option bytes in `LiteralContent.pattern`
/// (the port's capture does not resolve `|hex|`), so such a pattern matches
/// its raw bytes, not the decoded literal — a pre-existing capture limitation,
/// not a P2a defect.
///
/// # Init precondition
/// Calls `acf_init()` first (ac_full.cc:158-:162 → `acsmx2_init_xlatcase` +
/// `acsm_init_summary`). REQUIRED: `acsmAddPattern2` → `ConvertCaseEx` reads
/// the `xlatcase` table (acsmx2.rs:434-:441), which is all-zero until init —
/// without it every pattern byte would convert to 0 and nocase matching would
/// break. `acsmx2_init_xlatcase` is idempotent (acsmx2.rs:406-:409).
///
/// This function is safe to call; all FFI safety is handled internally and
/// cited.
pub fn compile_engine_from_rules(
    literal_contents_by_rule: &HashMap<(u32, u32), Vec<LiteralContent>>,
) -> Result<CompiledEngine, i32> {
    // cc:158-:162 acf_init (Once-guarded): fills xlatcase before any pattern
    // conversion. REQUIRED — see ensure_engine_init doc.
    ensure_engine_init();

    // SAFETY: null agent is sound — acsmNew2 stores it WITHOUT dereferencing
    // (acsmx2.rs:1145-:1146); the ac_full.rs:250-:253 SAFETY cite and the
    // acsmx2_parity_test.rs:183-:185 null-agent precedent both pin this.
    let mut engine = unsafe { AcfMpse::new(std::ptr::null()) };
    let mut rule_seats: Vec<*mut (u32, u32)> = Vec::new();

    for (gid_sid, literals) in literal_contents_by_rule {
        let (gid, sid) = *gid_sid;

        for lc in literals {
            // Skip the zero-byte parse artifact (unbalanced quote, parse_rule.rs:1091).
            if lc.pattern.is_empty() {
                continue;
            }

            // One rule-identity seat per pattern (ground's PMX seat,
            // fp_create.cc:426-:428; here the minimal (gid,sid) identity).
            // Box + leak into a raw pointer; ownership is 1:1 (one seat per
            // pattern, freed exactly once by CompiledEngine::drop).
            let seat: *mut (u32, u32) = Box::into_raw(Box::new((gid, sid)));
            rule_seats.push(seat);

            // Map LiteralContent flags → PatternDescriptor, mirroring ground
            // fp_create.cc:430-:431:
            //   Mpse::PatternDescriptor desc(pmd->is_no_case(), pmd->is_negated(),
            //                                pmd->is_literal(), false, pmd->mpse_flags);
            // - no_case ← LiteralContent.nocase
            // - negated ← LiteralContent.negate
            // - literal ← true (this IS a literal pattern; ground sets LITERAL at
            //   ips_content.cc:488 `cd->pmd.set_literal()`). NOT engine-observable
            //   (acsmAddPattern2 ignores it) but rides for descriptor faithfulness.
            // - multi_match ← false (ground passes false, fp_create.cc:431)
            // - flags ← 0 (LiteralContent carries no mpse_flags; ground's
            //   pmd->mpse_flags is only ever set by ips_regex.cc, not content).
            let desc = PatternDescriptor::new(
                lc.nocase, // no_case
                lc.negate, // negated
                true,      // literal
                false,     // multi_match
                0,         // flags
            );

            // SAFETY: engine.obj is the live acsm seat from new(); lc.pattern is a
            // Vec<u8> with len() readable bytes (acsmx2.rs:1160 SAFETY cite);
            // seat is a valid live Box<(u32,u32)> raw pointer.
            // (MpseBase::add_pattern is a SAFE trait method — the FFI unsafe lives
            // inside AcfMpse's impl, ac_full.rs:287-:330 — so no `unsafe {}` here.)
            let rc = engine.add_pattern(
                lc.pattern.as_ptr() as *const u8,
                lc.pattern.len() as u32,
                &desc,
                seat as *mut c_void,
            );
            // acsmAddPattern2 returns 0 on success (acsmx2.cc:818). Propagate any
            // non-zero as a failure, freeing the seats allocated so far.
            if rc != 0 {
                for ptr in rule_seats {
                    unsafe { drop(Box::from_raw(ptr)); }
                }
                return Err(rc);
            }
        }
    }

    // Compile to DFA. Ground: compile_mpses → prep_patterns → acsmCompile2
    // (fp_utils.cc:723-:746; acsmx2.cc:971). Null sc is sound (ac_full.rs:307).
    let cr = engine.prep_patterns(std::ptr::null_mut());
    if cr != 0 {
        for ptr in rule_seats {
            unsafe { drop(Box::from_raw(ptr)); }
        }
        return Err(cr);
    }

    Ok(CompiledEngine { engine, rule_seats })
}

/// Resolve the (gid, sid) rule identity from a `user` seat pointer.
///
/// A later unit (P2b/P2c) receives this pointer as the first argument of the
/// MPSE match callback (`MpseMatch`, search_common.rs:100 — `user` is arg 0).
///
/// # Safety (caller contract)
/// The pointer must be a valid seat produced by `compile_engine_from_rules`
/// (a `Box<(u32, u32)>` that has not been freed), or null. This fn is declared
/// SAFE (it only null-checks + reads), but passing a dangling/freed/wrong-type
/// pointer is UB — the caller must honor the contract.
///
/// Returns `None` for a null seat.
pub fn resolve_rule_identity(user: *mut c_void) -> Option<(u32, u32)> {
    if user.is_null() {
        None
    } else {
        // SAFETY: caller guarantees user is a live seat (gid,sid) Box or null.
        Some(unsafe { *(user as *const (u32, u32)) })
    }
}