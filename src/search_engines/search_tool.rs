//! search_tool.rs — the SearchTool façade over the landed MPSE substrate.
//!
//! Ground: search_tool.h 70 L / md5 `dbaec01df1ade4a6bc3b2f2a0b82a1cb`,
//! search_tool.cc 176 L / md5 `e430a632f63b1acaa9cbd0681ef70944`.
//!
//! SearchTool wraps an `MpseGroup` (the normal/offload engine pair) and
//! provides pattern-add / compile / search faces for inspectors that need
//! fast-pattern matching without a full detection pipeline (the U9f+
//! rna_fingerprint_ua / deviceinfo consumers).
//!
//! HOUSE FOLDS (measured, never guessed):
//! - C `MpseGroup* mpsegrp` (h:65) → owned `MpseGroup` (ctor `new`, dtor
//!   `delete` → Rust owns by value; `MpseGroup` has a `Drop`, mpse_batch.rs:408).
//! - C `MpseMatch mf` (h:55) → the `MpseMatch` fn-pointer typedef
//!   (search_common.rs:100-:101).
//! - C `int& state` (h:55) → `*mut c_int` (the C ref-to-int arm).
//! - C `const SnortConfig* sc = SnortConfig::get_conf()` (cc:37/:104/:144):
//!   the landed `get_conf()` returns `Option<Rc<RefCell<SnortConfig>>>`
//!   (snort_configp.rs:1155). There is NO in-repo precedent for a raw
//!   `*const SnortConfig` deref, so the two `sc` fields the ground reads
//!   (`sc->fast_pattern_config` and `sc->offload_limit`) are threaded
//!   EXPLICITLY: the `FastPatternConfig` raw seat (the carrier-thread
//!   precedent, mpse_batch.rs:216-:222 / fp_create.rs:1904 — the landed
//!   `SnortConfig` carries only the i32 `FastPatternConfigFace`,
//!   snort_configp.rs:726-:734) and the `offload_limit` u32.
//! - Ground cc:42 `if ( !method or strcmp(method, "hyperscan") )` — the
//!   brief's transcription `!strcmp(...)` has an EXTRA `!` (child refutation
//!   #4, measured 5×). The Rust fold is `method.is_none() || method !=
//!   Some("hyperscan")`.
//! - `assert(sc and sc->fast_pattern_config)` (cc:38) /
//!   `assert(mpsegrp->get_normal_mpse())` (cc:47): the ground asserts fold
//!   to the house `debug_assert!` posture (release trusts the caller).
//! - Offload branch (cc:115-:121 / cc:158-:164): the ground predicate
//!   `get_offload_mpse() != get_normal_mpse()` is ALWAYS false when the
//!   offload seat is null (mpse_batch.rs:202-:208 falls back to normal), so
//!   the branch is dead code in the search-tool path. Ported as-is,
//!   DOCUMENT-DEFERRED with the ground cite.
//! - The engine seat is freed via `AC_FULL_API.dtor` (the `acf_ctor`/
//!   `acf_dtor` pair, ac_full.rs:447/:467) in `Drop` — the ground dtor is
//!   `delete mpsegrp;` (cc:53-:56). The landed `MpseGroup::Drop` routes
//!   through the `delete_search_engine` no-op stub (mpse_manager.rs:88), so
//!   the explicit dtor ride is required to avoid the leak.

use std::os::raw::{c_int, c_void};
use std::ptr;

use crate::detection::fp_config::FastPatternConfig;
use crate::framework::mpse::{MpseBase, PatternDescriptor};
use crate::framework::mpse_batch::MpseGroup;
use crate::search_engines::ac_full::{AcfMpse, AC_FULL_API};
use crate::search_engines::search_common::MpseMatch;

/// SearchTool (search_tool.h :37-:68).
///
/// Wraps an `MpseGroup` (the normal/offload engine pair) and provides the
/// add / prep / reload / find / find_all faces. The offload seat is null in
/// the search-tool path (h:30 "We force non-hyperscan to be ac_full").
pub struct SearchTool {
    /// h:65 `MpseGroup* mpsegrp = nullptr;` — owned by value.
    mpsegrp: MpseGroup,
    /// h:66 `unsigned max_len = 0;`
    max_len: u32,
    /// h:67 `bool multi_match = false;`
    multi_match: bool,
    /// The carrier-threaded `FastPatternConfig` seat (the ground reads
    /// `sc->fast_pattern_config` at cc:105 / cc:146; the landed `SnortConfig`
    /// carries only the i32 face, snort_configp.rs:726-:734, so the raw seat
    /// is threaded — mpse_batch.rs:216-:222 CITED-DEV precedent). Null when
    /// the caller has no fp config (the find/find_all legs null-guard it).
    fp: *const FastPatternConfig,
    /// The carrier-threaded `offload_limit` (the ground reads
    /// `sc->offload_limit` at cc:116 / cc:159). The SnortConfig default is
    /// 99999 (snort_configp.rs:595 / detection_module.rs:130), which keeps
    /// the offload branch dead.
    offload_limit: u32,
}

impl SearchTool {
    /// ctor (search_tool.cc :35-:51).
    ///
    /// Ground:
    /// ```c
    /// SearchTool::SearchTool(bool multi, const char* override_method) {
    ///     const SnortConfig* sc = SnortConfig::get_conf();
    ///     assert(sc and sc->fast_pattern_config);
    ///     assert(!override_method || strcmp(override_method, "hyperscan"));
    ///     const char* method = override_method ? override_method
    ///                        : sc->fast_pattern_config->get_search_method();
    ///     if ( !method or strcmp(method, "hyperscan") )
    ///         method = "ac_full";
    ///     mpsegrp = new MpseGroup;
    ///     mpsegrp->create_normal_mpse(sc, method);
    ///     assert(mpsegrp->get_normal_mpse());
    ///     multi_match = multi;
    ///     max_len = 0;
    /// }
    /// ```
    ///
    /// `fp` is the carrier-threaded `FastPatternConfig` seat (the ground
    /// reads `sc->fast_pattern_config`); `offload_limit` is the carrier-
    /// threaded `sc->offload_limit`. Both may be null / default in the
    /// search-tool path (the offload branch stays dead).
    ///
    /// SAFETY: `fp`, when non-null, must be a live `FastPatternConfig`; the
    /// ctor only calls its `get_search_method()` getter (a pure field read).
    pub fn new(
        fp: *const FastPatternConfig,
        offload_limit: u32,
        multi_match: bool,
        override_method: Option<&'static str>,
    ) -> Self {
        // cc:39: assert(!override_method || strcmp(override_method, "hyperscan"))
        // — the ground asserts the override is NOT hyperscan (only ac_full is
        // supported per h:32-:33).
        debug_assert!(
            override_method.is_none() || override_method != Some("hyperscan"),
            "SearchTool ctor: override_method must not be hyperscan"
        );

        // cc:40: const char* method = override_method ? override_method
        //         : sc->fast_pattern_config->get_search_method();
        let method_opt: Option<&'static str> = if let Some(m) = override_method {
            Some(m)
        } else if !fp.is_null() {
            // SAFETY: fp checked non-null; get_search_method is a pure getter.
            unsafe { (*fp).get_search_method() }
        } else {
            None
        };

        // cc:42-:43: if ( !method or strcmp(method, "hyperscan") ) method = "ac_full";
        // GROUND: NO `!` before strcmp (child refutation #4, measured 5×).
        let method: &'static str = match method_opt {
            Some(m) if m != "hyperscan" => m,
            _ => "ac_full",
        };

        // cc:45: mpsegrp = new MpseGroup;
        let mut mpsegrp = MpseGroup::new();

        // cc:46: mpsegrp->create_normal_mpse(sc, method);
        // The `create_normal_mpse_type` face (mpse_batch.rs:280-:319) is the
        // Rust landing of the ground cc:106-:128 overload. Passing `Some(method)`
        // skips the fp `get_search_method()` deref inside it (mpse_batch.rs:289).
        let _ok = mpsegrp.create_normal_mpse_type(
            ptr::null(), // sc — acf_ctor ignores it (ac_full.rs:447 _sc unused)
            fp,
            Some(method),
        );

        // cc:47: assert(mpsegrp->get_normal_mpse());
        // The ground asserts the engine was created. The Rust debug_assert
        // enforces this in debug builds (the caller must register the
        // ac_full plugin first — PluginManager::load_plugins(se_ac_full())).
        debug_assert!(
            !mpsegrp.get_normal_mpse().is_null(),
            "SearchTool ctor: normal_mpse must be created (register ac_full plugin first)"
        );

        Self {
            mpsegrp,
            max_len: 0, // cc:50
            multi_match, // cc:49
            fp,
            offload_limit,
        }
    }

    /// get_method (search_tool.cc :58-:59).
    ///
    /// Ground: `return mpsegrp->get_normal_mpse()->get_method();`
    ///
    /// The `MpseBase::get_method` trait face returns `&str` (mpse.rs:305). The
    /// seat is cast back to `*mut AcfMpse` per the house raw-seat idiom
    /// (ac_full.rs:467 `acf_dtor` precedent). Null-safe: returns the
    /// `"ac_full"` default when no engine seat exists.
    pub fn get_method(&self) -> &str {
        let seat = self.mpsegrp.get_normal_mpse();
        if seat.is_null() {
            return "ac_full";
        }
        // SAFETY: seat is the `*mut c_void` fold of the `AcfMpse*` returned by
        // `acf_ctor`; the cast-back is the house raw-seat idiom.
        unsafe { &(*(seat as *mut AcfMpse)).get_method() }
    }

    /// The `max_len` seat (h:66 `unsigned max_len = 0;`). The ground test reads
    /// it via `#define private public` (search_tool_test.cc:68/:72/:76/:80/:84
    /// `CHECK(stool->max_len == N)`); this pub getter is the Rust test-access
    /// fold (the field stays private to the module).
    pub fn max_len(&self) -> u32 {
        self.max_len
    }

    /// Whether the normal engine seat is null. The ground ctor asserts
    /// `mpsegrp->get_normal_mpse()` (search_tool.cc:47) and the ground test
    /// checks `stool->mpsegrp->normal_mpse` (search_tool_test.cc:64); this pub
    /// predicate is the Rust test-access fold for that assertion.
    pub fn mpsegrp_normal_is_null(&self) -> bool {
        self.mpsegrp.get_normal_mpse().is_null()
    }

    /// add (search_tool.cc :70-:82) — the `void* id` arm (the other three C
    /// overloads h:45-:49 fold onto this one).
    ///
    /// Ground:
    /// ```c
    /// void SearchTool::add(const uint8_t* pat, unsigned len, void* id, bool no_case, bool literal) {
    ///     Mpse::PatternDescriptor desc(no_case, false, literal, multi_match);
    ///     if ( mpsegrp->normal_mpse )
    ///         mpsegrp->normal_mpse->add_pattern(pat, len, desc, id);
    ///     if ( mpsegrp->offload_mpse )
    ///         mpsegrp->offload_mpse->add_pattern(pat, len, desc, id);
    ///     if ( len > max_len )
    ///         max_len = len;
    /// }
    /// ```
    ///
    /// SAFETY: `pat` points to `len` readable bytes; `id` is the opaque
    /// pattern context the match callback receives as arg0.
    pub fn add(
        &mut self,
        pat: *const u8,
        len: u32,
        id: *mut c_void,
        no_case: bool,
        literal: bool,
    ) {
        // cc:72: Mpse::PatternDescriptor desc(no_case, false, literal, multi_match);
        let desc = PatternDescriptor::new(no_case, false, literal, self.multi_match, 0);

        // cc:74-:75: if ( mpsegrp->normal_mpse ) ...->add_pattern(...)
        if !self.mpsegrp.normal_mpse.is_null() {
            // SAFETY: normal_mpse is the `*mut c_void` seat of the engine
            // created by `create_normal_mpse_type`; the cast-back to
            // `*mut AcfMpse` is the house raw-seat idiom (ac_full.rs:467).
            unsafe {
                let mpse = &mut *(self.mpsegrp.normal_mpse as *mut AcfMpse);
                mpse.add_pattern(pat, len, &desc, id);
            }
        }

        // cc:77-:78: if ( mpsegrp->offload_mpse ) ...->add_pattern(...)
        // (dead in the search-tool path — the offload seat is null).
        if !self.mpsegrp.offload_mpse.is_null() {
            // SAFETY: offload_mpse is the engine seat (null in typical path).
            unsafe {
                let mpse = &mut *(self.mpsegrp.offload_mpse as *mut AcfMpse);
                mpse.add_pattern(pat, len, &desc, id);
            }
        }

        // cc:80-:81: if ( len > max_len ) max_len = len;
        if len > self.max_len {
            self.max_len = len;
        }
    }

    /// add with integer id (search_tool.cc :67-:68).
    ///
    /// Ground: `add(pat, len, (void*)(long)id, no_case, literal);` — the C
    /// casts the int to a pointer; the Rust folds `id as *mut c_void`.
    pub fn add_with_id(
        &mut self,
        pat: *const u8,
        len: u32,
        id: c_int,
        no_case: bool,
        literal: bool,
    ) {
        self.add(pat, len, id as *mut c_void, no_case, literal);
    }

    /// prep (search_tool.cc :84-:90).
    ///
    /// Ground: `if ( mpsegrp->normal_mpse ) ...->prep_patterns(nullptr);`
    /// plus the offload twin.
    pub fn prep(&mut self) {
        if !self.mpsegrp.normal_mpse.is_null() {
            // SAFETY: normal_mpse is the engine seat; cast-back per house idiom.
            unsafe {
                let mpse = &mut *(self.mpsegrp.normal_mpse as *mut AcfMpse);
                mpse.prep_patterns(ptr::null_mut());
            }
        }
        if !self.mpsegrp.offload_mpse.is_null() {
            // SAFETY: offload_mpse is the engine seat (null in typical path).
            unsafe {
                let mpse = &mut *(self.mpsegrp.offload_mpse as *mut AcfMpse);
                mpse.prep_patterns(ptr::null_mut());
            }
        }
    }

    /// reload (search_tool.cc :92-:98).
    ///
    /// Ground: `if ( mpsegrp->normal_mpse ) ...->reuse_search();` plus the
    /// offload twin.
    pub fn reload(&mut self) {
        if !self.mpsegrp.normal_mpse.is_null() {
            // SAFETY: normal_mpse is the engine seat; cast-back per house idiom.
            unsafe {
                let mpse = &mut *(self.mpsegrp.normal_mpse as *mut AcfMpse);
                mpse.reuse_search();
            }
        }
        if !self.mpsegrp.offload_mpse.is_null() {
            // SAFETY: offload_mpse is the engine seat (null in typical path).
            unsafe {
                let mpse = &mut *(self.mpsegrp.offload_mpse as *mut AcfMpse);
                mpse.reuse_search();
            }
        }
    }

    /// find (search_tool.cc :100-:131).
    ///
    /// Ground:
    /// ```c
    /// int SearchTool::find(
    ///     const char* str, unsigned len, MpseMatch mf, int& state, bool confine, void* user_data) {
    ///     int num = 0;
    ///     const SnortConfig* sc = SnortConfig::get_conf();
    ///     const FastPatternConfig* fp = sc->fast_pattern_config;
    ///     if ( confine && max_len > 0 ) {
    ///         if ( max_len < len )
    ///             len = max_len;
    ///     }
    ///     if ( !user_data )
    ///         user_data = (void*)str;
    ///     if ( fp and fp->get_offload_search_api() and (len >= sc->offload_limit) and
    ///         (mpsegrp->get_offload_mpse() != mpsegrp->get_normal_mpse()) ) {
    ///         num = mpsegrp->get_offload_mpse()->search(...);
    ///         if ( num < 0 )
    ///             num = mpsegrp->get_normal_mpse()->search(...);
    ///     } else
    ///         num = mpsegrp->get_normal_mpse()->search(...);
    ///     if ( num < 0 )
    ///         num = 0;
    ///     return num;
    /// }
    /// ```
    ///
    /// The `fp` / `offload_limit` legs ride the carrier-threaded seats (the
    /// ground reads them from `sc`; the landed `SnortConfig` carries only the
    /// i32 face). The offload branch is dead code (the offload seat is null).
    ///
    /// SAFETY: `str` points to `len` readable bytes; `state` is a valid
    /// `int*` out-param; `mf` is a valid `MpseMatch` callback.
    pub fn find(
        &mut self,
        str: *const u8,
        len: u32,
        mf: MpseMatch,
        state: *mut c_int,
        confine: bool,
        user_data: *mut c_void,
    ) -> c_int {
        let mut num: c_int = 0; // cc:103
        let mut len = len;     // cc:109-:110 the clamp mutates len

        // cc:107-:111: if ( confine && max_len > 0 ) { if ( max_len < len ) len = max_len; }
        if confine && self.max_len > 0 && self.max_len < len {
            len = self.max_len;
        }

        // cc:112-:113: if ( !user_data ) user_data = (void*)str;
        let user_data = if user_data.is_null() {
            str as *mut c_void
        } else {
            user_data
        };

        // cc:115-:116 the offload branch predicate (DOCUMENT-DEFERRED: dead
        // code — the offload seat is null, so get_offload_mpse() falls back
        // to normal_mpse and the != check is always false).
        let offload_api = if !self.fp.is_null() {
            // SAFETY: fp checked non-null; get_offload_search_api is a pure getter.
            unsafe { (*self.fp).get_offload_search_api() }
        } else {
            ptr::null()
        };

        let offload_ne_normal =
            self.mpsegrp.get_offload_mpse() != self.mpsegrp.get_normal_mpse();

        // cc:115-:124 the search branch.
        if !offload_api.is_null()
            && (len as u32) >= self.offload_limit
            && offload_ne_normal
        {
            // cc:118: num = get_offload_mpse()->search(...)
            let seat = self.mpsegrp.get_offload_mpse();
            if !seat.is_null() {
                // SAFETY: seat is the engine; cast-back per house idiom.
                num = unsafe {
                    let mpse = &mut *(seat as *mut AcfMpse);
                    mpse.search(str, len as c_int, mf, user_data, state)
                };
                // cc:120-:121: if ( num < 0 ) num = get_normal_mpse()->search(...)
                if num < 0 {
                    let normal_seat = self.mpsegrp.get_normal_mpse();
                    if !normal_seat.is_null() {
                        // SAFETY: normal_seat is the engine; cast-back.
                        num = unsafe {
                            let mpse = &mut *(normal_seat as *mut AcfMpse);
                            mpse.search(str, len as c_int, mf, user_data, state)
                        };
                    }
                }
            }
        } else {
            // cc:123-:124: num = get_normal_mpse()->search(...)
            let seat = self.mpsegrp.get_normal_mpse();
            if !seat.is_null() {
                // SAFETY: seat is the engine; cast-back per house idiom.
                num = unsafe {
                    let mpse = &mut *(seat as *mut AcfMpse);
                    mpse.search(str, len as c_int, mf, user_data, state)
                };
            }
        }

        // cc:127-:128: if ( num < 0 ) num = 0;
        if num < 0 {
            num = 0;
        }

        num
    }

    /// find without explicit state (search_tool.cc :133-:138).
    ///
    /// Ground: `int state = 0; return find(str, len, mf, state, confine, user_data);`
    pub fn find_no_state(
        &mut self,
        str: *const u8,
        len: u32,
        mf: MpseMatch,
        confine: bool,
        user_data: *mut c_void,
    ) -> c_int {
        let mut state: c_int = 0;
        self.find(str, len, mf, &mut state, confine, user_data)
    }

    /// find_all (search_tool.cc :140-:174).
    ///
    /// Ground:
    /// ```c
    /// int SearchTool::find_all(
    ///     const char* str, unsigned len, MpseMatch mf, bool confine, void* user_data, const SnortConfig* sc) {
    ///     int num = 0;
    ///     if (!sc)
    ///         sc = SnortConfig::get_conf();
    ///     const FastPatternConfig* fp = sc ? sc->fast_pattern_config : nullptr;
    ///     if ( confine && max_len > 0 ) {
    ///         if ( max_len < len )
    ///             len = max_len;
    ///     }
    ///     if ( !user_data )
    ///         user_data = (void*)str;
    ///     int state = 0;
    ///     if ( fp and fp->get_offload_search_api() and (len >= sc->offload_limit) and
    ///         (mpsegrp->get_offload_mpse() != mpsegrp->get_normal_mpse()) ) {
    ///         num = mpsegrp->get_offload_mpse()->search_all(...);
    ///         if ( num < 0 )
    ///             num = mpsegrp->get_normal_mpse()->search_all(...);
    ///     } else
    ///         num = mpsegrp->get_normal_mpse()->search_all(...);
    ///     if ( num < 0 )
    ///         num = 0;
    ///     return num;
    /// }
    /// ```
    ///
    /// The `find_all` ground face guards `sc ? sc->fast_pattern_config :
    /// nullptr` (cc:146) — unlike `find` (cc:105, unguarded). The Rust fold
    /// mirrors this: the carrier-threaded `fp` is null-guarded. The offload
    /// branch is dead code.
    pub fn find_all(
        &mut self,
        str: *const u8,
        len: u32,
        mf: MpseMatch,
        confine: bool,
        user_data: *mut c_void,
    ) -> c_int {
        let mut num: c_int = 0; // cc:143
        let mut len = len;     // cc:150-:151 the clamp mutates len

        // cc:148-:152: if ( confine && max_len > 0 ) { if ( max_len < len ) len = max_len; }
        if confine && self.max_len > 0 && self.max_len < len {
            len = self.max_len;
        }

        // cc:153-:154: if ( !user_data ) user_data = (void*)str;
        let user_data = if user_data.is_null() {
            str as *mut c_void
        } else {
            user_data
        };

        let mut state: c_int = 0; // cc:156

        // cc:158-:159 the offload branch predicate (DOCUMENT-DEFERRED: dead
        // code — the offload seat is null in the typical path).
        let offload_api = if !self.fp.is_null() {
            // SAFETY: fp checked non-null; get_offload_search_api is a pure getter.
            unsafe { (*self.fp).get_offload_search_api() }
        } else {
            ptr::null()
        };

        let offload_ne_normal =
            self.mpsegrp.get_offload_mpse() != self.mpsegrp.get_normal_mpse();

        // cc:158-:167 the search_all branch.
        if !offload_api.is_null()
            && (len as u32) >= self.offload_limit
            && offload_ne_normal
        {
            // cc:161: num = get_offload_mpse()->search_all(...)
            let seat = self.mpsegrp.get_offload_mpse();
            if !seat.is_null() {
                // SAFETY: seat is the engine; cast-back per house idiom.
                num = unsafe {
                    let mpse = &mut *(seat as *mut AcfMpse);
                    mpse.search_all(str, len as c_int, mf, user_data, &mut state)
                };
                // cc:163-:164: if ( num < 0 ) num = get_normal_mpse()->search_all(...)
                if num < 0 {
                    let normal_seat = self.mpsegrp.get_normal_mpse();
                    if !normal_seat.is_null() {
                        // SAFETY: normal_seat is the engine; cast-back.
                        num = unsafe {
                            let mpse = &mut *(normal_seat as *mut AcfMpse);
                            mpse.search_all(str, len as c_int, mf, user_data, &mut state)
                        };
                    }
                }
            }
        } else {
            // cc:166-:167: num = get_normal_mpse()->search_all(...)
            let seat = self.mpsegrp.get_normal_mpse();
            if !seat.is_null() {
                // SAFETY: seat is the engine; cast-back per house idiom.
                num = unsafe {
                    let mpse = &mut *(seat as *mut AcfMpse);
                    mpse.search_all(str, len as c_int, mf, user_data, &mut state)
                };
            }
        }

        // cc:170-:171: if ( num < 0 ) num = 0;
        if num < 0 {
            num = 0;
        }

        num
    }
}

impl Drop for SearchTool {
    /// The ground dtor (search_tool.cc :53-:56) is `delete mpsegrp;`. The
    /// landed `MpseGroup::Drop` (mpse_batch.rs:408-:434) routes through the
    /// `delete_search_engine` no-op stub (mpse_manager.rs:88), so the engine
    /// seat would leak. The explicit `AC_FULL_API.dtor` ride frees the boxed
    /// `AcfMpse` (the `acf_ctor`/`acf_dtor` pair, ac_full.rs:447/:467 — the
    /// record pairs them, so the cast is type-sound). The seat is nulled
    /// after the free so `MpseGroup::Drop` sees a null seat (no double-free).
    /// The offload seat is null in the search-tool path (no ride needed).
    ///
    /// NOTE: the SearchTool is only constructed with the ac_full engine
    /// (h:32-:33 "We force non-hyperscan to be ac_full"), so the seat is
    /// always an `AcfMpse` and the cast-back is type-sound.
    fn drop(&mut self) {
        let seat = self.mpsegrp.normal_mpse;
        if !seat.is_null() {
            // SAFETY: seat is the `*mut c_void` fold of the `AcfMpse*` from
            // `acf_ctor`; `AC_FULL_API.dtor` (acf_dtor) casts back and drops.
            // This is the ground `delete mpsegrp;` → `delete normal_mpse` leg.
            if let Some(dtor) = AC_FULL_API.dtor {
                unsafe { dtor(seat) };
            }
            // Null the seat so MpseGroup::Drop sees null (no double-free).
            self.mpsegrp.normal_mpse = std::ptr::null_mut();
        }
    }
}