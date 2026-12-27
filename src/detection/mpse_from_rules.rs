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
    /// Rule-identity seats: one leaked `Box<(gid, sid, literal_index)>` per
    /// pattern, stored as raw pointers. Freed by this struct's Drop (the engine
    /// will not, null agent). `literal_index` is the 0-based index of the
    /// literal within its rule's `Vec<LiteralContent>` (P2b's `which_literal_index`;
    /// P2a only reads the first two fields via `resolve_rule_identity`).
    rule_seats: Vec<*mut (u32, u32, u32)>,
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
            // SAFETY: each ptr is a live Box<(u32,u32,u32)> pushed by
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
    let mut rule_seats: Vec<*mut (u32, u32, u32)> = Vec::new();

    for (gid_sid, literals) in literal_contents_by_rule {
        let (gid, sid) = *gid_sid;

        for (literal_index, lc) in literals.iter().enumerate() {
            // Skip the zero-byte parse artifact (unbalanced quote, parse_rule.rs:1091).
            if lc.pattern.is_empty() {
                continue;
            }

            // One rule-identity seat per pattern (ground's PMX seat,
            // fp_create.cc:426-:428; here the (gid,sid,literal_index) identity —
            // the index is P2b's `which_literal_index`, the 0-based position of
            // this literal within its rule's Vec). Box + leak into a raw pointer;
            // ownership is 1:1 (one seat per pattern, freed exactly once by
            // CompiledEngine::drop).
            let seat: *mut (u32, u32, u32) =
                Box::into_raw(Box::new((gid, sid, literal_index as u32)));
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
/// (a `Box<(u32, u32, u32)>` that has not been freed), or null. This fn is
/// declared SAFE (it only null-checks + reads), but passing a dangling/freed/
/// wrong-type pointer is UB — the caller must honor the contract.
///
/// Returns `None` for a null seat. The seat's third field (`literal_index`) is
/// NOT returned here — use `resolve_rule_identity_full` for P2b's record leg.
pub fn resolve_rule_identity(user: *mut c_void) -> Option<(u32, u32)> {
    resolve_rule_identity_full(user).map(|(gid, sid, _)| (gid, sid))
}

/// Resolve the full (gid, sid, literal_index) rule identity from a seat pointer.
///
/// P2b's record leg needs the `literal_index` (the `which_literal_index` the
/// brief requires); this reads the whole 3-tuple seat that
/// `compile_engine_from_rules` allocates. `resolve_rule_identity` delegates here
/// and drops the index, so both share one read path.
///
/// # Safety (caller contract)
/// Same as `resolve_rule_identity`: `user` must be a live `Box<(u32,u32,u32)>`
/// seat or null. Returns `None` for null.
pub fn resolve_rule_identity_full(user: *mut c_void) -> Option<(u32, u32, u32)> {
    if user.is_null() {
        None
    } else {
        // SAFETY: caller guarantees user is a live seat (gid,sid,literal_index)
        // Box or null.
        Some(unsafe { *(user as *const (u32, u32, u32)) })
    }
}

// ============================================================================
// P2b — search-drive seam: run the compiled engine over payload bytes and
// record matched (gid,sid,offset) WITHOUT alert emission.
// ============================================================================

use std::cell::RefCell;

/// A recorded match: (gid, sid, offset, literal_index).
///
/// The engine assigns one `(gid, sid, literal_index)` seat per literal
/// (mpse_from_rules.rs:209-:210), so the record can name WHICH literal of a
/// multi-literal rule matched (req 2's `which_literal_index`).
///
/// # Offset convention (ground `AC_SEARCH_ALL`)
/// `offset` is the match callback's `index`, which ground computes as `T - Tx` AFTER T
/// steps past the pattern (acsmx2.cc:1100), with the case check reading back
/// `T - mlist->n` (acsmx2.cc:1101). So `offset` is the ONE-PAST-END offset of the match:
/// a `k`-byte literal starting at byte position `p` records `offset == p + k`. This is
/// the ground-faithful value (the port's `acsm_search_dfa_full_all` passes the same `index`
/// through, acsmx2.rs:1661); P2c's fire-leg can recover the start as `offset - pattern_len`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct P2bMatch {
    pub gid: u32,
    pub sid: u32,
    pub offset: usize,
    /// Which literal in the rule's `Vec<LiteralContent>` matched (0-based).
    /// Sourced from the third field of the `(gid, sid, literal_index)` seat
    /// allocated by `compile_engine_from_rules` (see `resolve_rule_identity_full`).
    pub literal_index: u32,
}

// The thread-local search seat: holds the compiled engine + recorded matches
// + the batch-buffer stash.
//
// House precedent: dtn.rs:180-:183 (`DTN_CURSOR_NAME`/`DTN_CURSOR_POS` use
// `thread_local!` + `Cell`), context_switcher.rs:292/:326, ips_context_data.rs:41.
// The seat is self-contained (no references into `ctx`) to avoid aliasing UB when
// `engine_batch_fire` fires while `ctx` is mutably borrowed.
//
// BATCH-STASH SAFETY (req 1b — measured, not guessed): `fp_batch_search` stores
// `MpseBatchKeyFace { buf: usize, len: u32 }` (fp_detect.rs:1154) — a RAW
// POINTER, not a slice. Reconstructing `&[u8]` from that `usize` is UNSOUND for
// at least one leg: the PMT-PDU arm builds a SCOPE-LOCAL owned buffer
// (`let (buf, size) = (c.buffer().to_vec(), c.size());` fp_detect.rs:2507, used
// at :2508) which is DROPPED at the end of the arm, while `engine_batch_fire`
// fires LATER from `fp_search_sync` (fp_detect.rs:2361). So the stash holds OWNED
// payload bytes captured at PUSH time (the brief's sanctioned fallback route).
thread_local! {
    // The compiled engine seat (registered once after compile, cleared on drop).
    static P2B_ENGINE_SEAT: RefCell<Option<CompiledEngine>> = const { RefCell::new(None) };

    // The recorded matches collector (cleared before each drive, read by twin).
    static P2B_MATCH_COLLECTOR: RefCell<Vec<P2bMatch>> = const { RefCell::new(Vec::new()) };

    // The batch-buffer stash: owned payload bytes captured at batch-push time,
    // each keyed by the `(ptr, len)` identity that `fp_batch_search` uses for
    // its map key (fp_detect.rs:2409). `p2b_batch_fire` drives the engine over
    // each stashed buffer and clears the stash (mirrors the C's items-clear,
    // mpse_batch.cc :59). Gated on engine registration so the common no-engine
    // path grows nothing.
    static P2B_BATCH_STASH: RefCell<Vec<((usize, u32), Vec<u8>)>> =
        const { RefCell::new(Vec::new()) };
}

/// Register the compiled engine in the thread-local seat.
///
/// Call once after `compile_engine_from_rules` succeeds, before the detect path runs.
/// The seat holds the engine for the lifetime of the current run (cleared on drop).
///
/// # House precedent
/// dtn.rs:188-:203 (`dtn_cursor_name_set`/`dtn_cursor_pos_set`), context_switcher.rs:292
/// (`CswCursorName::set`), ips_context_data.rs:41 (`IcdCtx::set`).
pub fn p2b_register_engine(engine: CompiledEngine) {
    P2B_ENGINE_SEAT.with(|seat| {
        *seat.borrow_mut() = Some(engine);
    });
}

/// Clear the engine seat (called on drop or reset).
pub fn p2b_clear_engine() {
    P2B_ENGINE_SEAT.with(|seat| {
        *seat.borrow_mut() = None;
    });
}

/// Clear the match collector (called before each drive).
pub fn p2b_clear_matches() {
    P2B_MATCH_COLLECTOR.with(|col| {
        col.borrow_mut().clear();
    });
}

/// Read the recorded matches (the twin test reads this after a drive).
pub fn p2b_recorded_matches() -> Vec<P2bMatch> {
    P2B_MATCH_COLLECTOR.with(|col| col.borrow().clone())
}

/// Record a match (gid, sid, offset, literal_index).
fn p2b_record_match(gid: u32, sid: u32, offset: usize, literal_index: u32) {
    P2B_MATCH_COLLECTOR.with(|col| {
        col.borrow_mut().push(P2bMatch { gid, sid, offset, literal_index });
    });
}

/// Stash a batched payload buffer at push time (called from `fp_batch_search`'s
/// non-tunneled arm, fp_detect.rs:2404-:2416).
///
/// The stash holds OWNED bytes keyed by the same `(ptr, len)` identity that
/// `fp_batch_search` uses for its map key (fp_detect.rs:2409
/// `MpseBatchKeyFace { buf: buf.as_ptr().addr(), len }`), so a repeated key
/// (the same window searched by several groups) is stashed once — mirroring the
/// C's `items[key]` map semantics (mpse_batch.h :71-:85). Gated on engine
/// registration: with no engine in the seat the detect path stashes nothing, so
/// the common no-P2b path grows zero memory.
///
/// SAFETY-OF-ROUTE (req 1b): capturing the bytes HERE — while the packet/window
/// is alive — is the sound alternative to reconstructing a `&[u8]` from the raw
/// `buf: usize` at fire time (the PMT-PDU leg's buffer is scope-local and
/// dropped before `engine_batch_fire` fires; see the seat comment).
pub fn p2b_stash_batch(buf: &[u8], len: u32) {
    P2B_ENGINE_SEAT.with(|seat| {
        if seat.borrow().is_none() {
            return; // No engine registered → stash nothing (zero-growth gate).
        }
        // The search length is the batch key's `len`, NOT the buffer's full size
        // (ground searches `item.first.len` bytes, mpse.cc:74-:75). Clamp so a
        // `len` shorter than `buf` (the pkt leg's data-vs-length split) is honored.
        let n = std::cmp::min(len as usize, buf.len());
        let key = (buf.as_ptr().addr(), len);
        P2B_BATCH_STASH.with(|stash| {
            let mut st = stash.borrow_mut();
            if !st.iter().any(|(k, _)| *k == key) {
                st.push((key, buf[..n].to_vec()));
            }
        });
    });
}

/// The `MpseMatch` callback for P2b: resolves rule identity and records the match.
///
/// The callback signature is `unsafe extern "C" fn(user, tree, index, context,
/// neg_list) -> c_int` (search_common.rs:100-:101). For P2b we:
/// 1. Resolve the rule identity via `resolve_rule_identity(user)`.
/// 2. Record `(gid, sid, index)` where `index` is the match offset.
/// 3. Return 0 to continue matching (returning > 0 would stop the search early).
///
/// Ground `AC_SEARCH_ALL` (acsmx2.cc:1089-:1114) checks `mlist->nocase ||
/// memcmp(mlist->casepatrn, T - mlist->n, mlist->n) == 0` BEFORE calling `match`,
/// so the callback is only invoked for case-valid matches.
unsafe extern "C" fn p2b_match_callback(
    user: *mut c_void,
    _tree: *mut c_void,
    index: std::ffi::c_int,
    _context: *mut c_void,
    _neg_list: *mut c_void,
) -> std::ffi::c_int {
    if let Some((gid, sid, literal_index)) = resolve_rule_identity_full(user) {
        p2b_record_match(gid, sid, index as usize, literal_index);
    }
    0 // Continue matching all patterns (return > 0 would stop early)
}

/// Drive the compiled engine over a payload buffer and record matches.
///
/// This is the core P2b function: it runs `AcfMpse::search_all` (which uses the
/// ground `AC_SEARCH_ALL` macro, acsmx2.cc:1089-:1114) over the buffer and records
/// each match via the callback.
///
/// # Case semantics (req 3 — critical correctness point)
/// - Single `search` is case-insensitive for ALL patterns (DFA built from uppercased
///   pattern, acsmx2.cc:802; input xlat-converted, acsmx2.cc:996).
/// - `search_all` discriminates nocase vs case-exact: the `AC_SEARCH_ALL` macro
///   (acsmx2.cc:1089-:1114) checks `mlist->nocase || memcmp(...) == 0`, so a
///   non-nocase literal does NOT match mismatched-case input.
///
/// P2b uses `search_all` to preserve case semantics. Ground's batch drive
/// (mpse.cc:74-:75) uses single `search`, but P2b deviates to ensure correctness.
///
/// # Returns
/// The number of matches found (the engine's `nfound` count).
pub fn p2b_drive_search(buf: &[u8]) -> std::ffi::c_int {
    P2B_ENGINE_SEAT.with(|seat| {
        let mut engine_ref = seat.borrow_mut();
        if let Some(engine) = engine_ref.as_mut() {
            let acf_mpse = &mut engine.engine_mut();
            // Use `search_all` for case discrimination (req 3).
            // The engine's `search_all` method calls `acsm_search_dfa_full_all`
            // (acsmx2.rs:1614-:1754), which implements the ground `AC_SEARCH_ALL`
            // macro (acsmx2.cc:1089-:1114) with nocase discrimination.
            //
            // `current_state` MUST be a valid `int*` out-param, NOT null: the
            // engine's entry contract rejects a null state
            // (acsm_search_dfa_full_all, acsmx2.rs:1637-:1639 — the ground
            // `if (current_state == nullptr) return 0;` entry guard). The P2a
            // twin passes `&mut state: i32 = 0` (p2a twin test:260-:267).
            let mut state: std::ffi::c_int = 0;
            acf_mpse.search_all(
                buf.as_ptr(),
                buf.len() as std::ffi::c_int,
                p2b_match_callback,
                std::ptr::null_mut(),
                &mut state,
            )
        } else {
            0 // No engine registered
        }
    })
}

/// Compile the engine from the rules state, register it in the seat, and
/// install the P2b fn pointers into a fresh `FpRuntime`.
///
/// This is the registration function the spine calls once per packet (the
/// detect ladder rebuilds `FpRuntime::default()` per packet, so the install
/// rides the same cadence). The seat holds the engine for the detect path; the
/// two fn seats point at the bare-fn P2b implementations (a bare `fn` cannot
/// capture, so they read the thread-local seat — the house pattern).
///
/// # House precedent
/// The compile + register pattern follows the P2a seam (mpse_from_rules.rs:178-
/// :259), with the seat registration following the dtn.rs:188-:203 pattern.
pub fn p2b_compile_and_register(
    rules: &crate::detection::parse_rule::RuleCoreState,
    rt: &mut crate::detection::fp_detect::FpRuntime,
) -> Result<(), i32> {
    let engine = compile_engine_from_rules(&rules.literal_contents_by_rule)?;
    p2b_register_engine(engine);
    // Install the P2b fire legs into the runtime fn seats (req 4). The defaults
    // (fp_detect.rs:1097-:1098) are no-ops; these point at the seat-reading
    // bare fns. `engine_direct_search` shares `p2b_direct_search` →
    // `p2b_drive_search` → `search_all` (case-preserving, req 3).
    rt.engine_batch_fire = p2b_batch_fire;
    rt.engine_direct_search = p2b_direct_search;
    Ok(())
}

/// The `engine_batch_fire` implementation: drive the compiled engine over each
/// batched payload buffer and record matches.
///
/// This is the fn pointer installed into `FpRuntime.engine_batch_fire`
/// (fp_detect.rs:1035, fired from `fp_search_sync` :2361 with only
/// `ctx.searches.items.len()`). The bare fn cannot capture state, so it reads
/// the compiled engine from the thread-local engine seat and the batched
/// buffers from the thread-local batch stash (filled at push time by
/// `p2b_stash_batch`, called from `fp_batch_search`'s non-tunneled arm).
///
/// # Batch buffer safety (req 1b — the measured route)
/// `fp_batch_search` stores `MpseBatchKeyFace { buf: usize, len: u32 }`
/// (fp_detect.rs:1154) — a RAW POINTER, not a slice. Reconstructing `&[u8]`
/// from that `usize` is UNSOUND for the PMT-PDU leg: its buffer is scope-local
/// (`c.buffer().to_vec()` fp_detect.rs:2507) and DROPPED before
/// `engine_batch_fire` fires from `fp_search_sync` (:2361). So P2b captures the
/// OWNED bytes at PUSH time (`p2b_stash_batch`) and drives over those — the
/// brief's sanctioned fallback. The stash is keyed by the same `(ptr, len)`
/// identity as the batch map, so each unique window is searched exactly once
/// (mirroring the C's `items[key]` map + `Mpse::search` loop, mpse.cc:55-:79).
///
/// # Case semantics (req 3)
/// Drives via `p2b_drive_search` → `AcfMpse::search_all` →
/// `acsm_search_dfa_full_all` (acsmx2.rs:1614-:1754), which implements the
/// ground `AC_SEARCH_ALL` nocase-vs-case-exact discrimination (acsmx2.cc:1089-
/// :1114). So a non-nocase literal does NOT match mismatched-case input.
///
/// # Fire-leg boundary (P2c)
/// This fn only RECORDS matches into the thread-local collector. It does NOT
/// call `fire_alerts` / FastLogger / any alert emission — that is P2c.
pub fn p2b_batch_fire(_items_len: usize) {
    P2B_ENGINE_SEAT.with(|seat| {
        if seat.borrow().is_none() {
            return; // No engine registered → nothing to drive.
        }
    });
    // Drive over each stashed buffer. The stash is taken (swapped out) so the
    // collector can record without re-borrowing the stash, and so a nested
    // drive would not double-search. Mirrors the C's items-clear after search
    // (mpse_batch.cc :59 / fp_detect.rs:2365).
    let stashed = P2B_BATCH_STASH.with(|stash| std::mem::take(&mut *stash.borrow_mut()));
    for (_key, buf) in &stashed {
        p2b_drive_search(buf);
    }
    // stashed drops here — the owned buffers are freed (the raw-pointer keys
    // were never dereferenced; only their addresses used for dedup).
}

/// The `engine_direct_search` implementation: drive the compiled engine over
/// the provided buffer and record matches.
///
/// This is the fn pointer that gets installed into `FpRuntime.engine_direct_search`
/// (fp_detect.rs:1030). Unlike `engine_batch_fire`, this fn receives the buffer
/// directly, so it can drive the engine immediately.
///
/// # Ground precedent
/// Ground `fp_immediate_group` (fp_detect.cc:840) calls the engine directly with
/// the provided buffer, so this fn follows the same pattern.
pub fn p2b_direct_search(
    _group: &crate::detection::fp_create::MpseGroupFace,
    buf: &[u8],
) -> std::ffi::c_int {
    p2b_drive_search(buf)
}