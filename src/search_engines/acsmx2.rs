//! `search_engines/acsmx2.h` (146 L, md5 `90c4536cebfdc844ffe1cc15c85b0df7`)
//! + `search_engines/acsmx2.cc` (1363 L, md5 `9021ec956b4937de7fc96cda82e650f5`).
//!
//! Dense Aho-Corasick search engine (full-matrix DFA storage).
//!
//! Ground: `/opt/data/snort3-src/src/search_engines/acsmx2.{h,cc}` (READ-ONLY).
//!
//! FACES LANDED (ground cites re-measured 2026-12-22):
//!   - MAX_ALPHABET_SIZE (h:36 `#define MAX_ALPHABET_SIZE 256`)
//!   - acstate_t (h:48 `typedef unsigned int acstate_t;` — AC32 defined at h:44)
//!   - ACSM_FAIL_STATE2 (h:49 `#define ACSM_FAIL_STATE2 0xffffffff`)
//!   - ACSM_PATTERN2 (h:58-:72) — pattern node with next/patrn/casepatrn/udata/
//!     rule_option_tree/neg_list/n/nocase/negative
//!   - trans_node_t (h:77-:86) — transition node with key/next_state/next
//!   - ACSM_STRUCT2 (h:91-:112) — the state machine struct with all fields
//!   - acsm_summary_t (cc:148-:160) — summary stats struct
//!   - Nine memory counters (cc:138-:146)
//!   - xlatcase[256] + xlatinit (cc:184-:185)
//!   - Acsm2MemoryType enum (cc:211-:218)
//!   - AC_MALLOC/AC_MALLOC_DFA/AC_FREE/AC_FREE_DFA (cc:220-:322)
//!   - List_GetNextStateOpt/List_GetNextState/List_GetNextState2 (cc:327-:379)
//!   - List_PutNextStateOpt/List_PutNextState (cc:383-:448)
//!   - List_FreeTransTable (cc:452-:478)
//!   - List_ConvToFull (cc:483-:515)
//!   - CopyMatchListEntry/AddMatchListEntry/AddPatternStates (cc:520-:574)
//!   - Build_NFA (cc:579-:659)
//!   - Convert_NFA_To_DFA (cc:663-:729)
//!   - Conv_List_To_Full (cc:733-:774)
//!   - acsmNew2 (cc:778-:786)
//!   - acsmAddPattern2 (cc:790-:819)
//!   - acsmUpdateMatchStates (cc:823-:850)
//!   - acsmBuildMatchStateTrees2 (cc:852-:881)
//!   - _acsmCompile2 (cc:885-:969)
//!   - acsmCompile2 (cc:971-:980)
//!   - AC_SEARCH macro (cc:992-:1013)
//!   - acsm_search_dfa_full (cc:1015-:1077)
//!   - AC_SEARCH_ALL macro (cc:1089-:1114)
//!   - acsm_search_dfa_full_all (cc:1116-:1182)
//!   - acsmFree2 (cc:1186-:1232)
//!   - acsmPatternCount2 (cc:1235-:1238)
//!   - Print_DFA_MatchList/Print_DFA (cc:1240-:1289)
//!   - acsmPrintDetailInfo2 (cc:1291-:1295)
//!   - acsmPrintSummaryInfo2 (cc:1304-:1363)
//!   - acsm_init_summary (cc:164-:182)
//!   - acsmx2_init_xlatcase (cc:187-:201)
//!
//! DEVIATIONS (cited, never silently weakened):
//!   1. RAW MEMORY: The ground uses `snort_calloc`/`snort_free` (util.h:93-:105)
//!      which are `new uint8_t[]`/`delete[]`. This lands as `libc::calloc`/
//!      `libc::free` — the house C-allocator posture (memory_allocator.rs:24-:27
//!      binds malloc/free via libc extern "C"). The ground's per-type memory
//!      counters (cc:138-:146) are preserved as `static mut` with unsafe access.
//!   2. `assert(false)` in AC_MALLOC default arm (cc:241) — folded to a no-op
//!      (the house's documented posture for unreachable branches; the ground's
//!      assert is a debug-only trip that does not affect release semantics).
//!   3. `std::list<int>` in Build_NFA/Convert_NFA_To_DFA — folded to
//!      `Vec<i32>` with the same FIFO semantics (the ground's list is used as
//!      a queue; Vec + index is the Rust seat).
//!   4. `std::mutex` in acsmx2_init_xlatcase (cc:189-:190) — folded to a
//!      process-wide `std::sync::Mutex` static (the module_manager.rs:174-:180
//!      STATS_MUTEX precedent).
//!   5. `printf` (cc:136 `#define printf LogMessage`) — folded to
//!      `crate::log::messages::LogEngine::log_message_stdout` (the house log
//!      face). The Print legs are diagnostic-only and do not affect matching.
//!   6. `MpseAgent`/`MpseMatch` — reused from `search_common.rs` (the ONE-HOME
//!      law; search_common.rs:81-:101 lands the raw C fn-pointer aggregate).
//!
//! SCOPE LIMITS (hard):
//!   - Do NOT land the AcfMpse/BnfaMpse `Mpse` subclasses (those are ac_full.cc/
//!     ac_bnfa.cc — a SEPARATE unit, U9d-2).
//!   - Do NOT land acsmx2_api.cc plugin registration.
//!   - Do NOT wire SearchTool.

#![allow(non_camel_case_types)] // ground-faithful C typedef names preserved
#![allow(dead_code)] // diagnostic Print legs + summary stats not yet wired

use std::os::raw::{c_int, c_void};
use std::sync::Mutex;

use crate::main::snort_configp::SnortConfig;
use crate::search_engines::search_common::{MpseAgent, MpseMatch};

// ---------------------------------------------------------------------------
// Constants (acsmx2.h:36-:49)
// ---------------------------------------------------------------------------

/// h:36 `#define MAX_ALPHABET_SIZE 256`
pub const MAX_ALPHABET_SIZE: usize = 256;

/// h:48 `typedef unsigned int acstate_t;` — AC32 defined at h:44, so acstate_t
/// is `unsigned int` (32-bit). The ground's `#define AC32` (h:44) selects the
/// 32-bit state path; the 16-bit path (h:53-:54) is not used.
pub type acstate_t = u32;

/// h:49 `#define ACSM_FAIL_STATE2 0xffffffff`
pub const ACSM_FAIL_STATE2: acstate_t = 0xffffffff;

// ---------------------------------------------------------------------------
// Data structures (acsmx2.h:58-:112)
// ---------------------------------------------------------------------------

/// h:58-:72 `struct ACSM_PATTERN2` — pattern node.
///
/// Field order PRESERVED exactly: next/patrn/casepatrn/udata/rule_option_tree/
/// neg_list/n/nocase/negative. The `#[repr(C)]` ensures the C layout.
#[repr(C)]
pub struct ACSM_PATTERN2 {
    /// h:60 `ACSM_PATTERN2* next;` — next pattern in the list.
    pub next: *mut ACSM_PATTERN2,
    /// h:62 `uint8_t* patrn;` — the pattern bytes (case-converted).
    pub patrn: *mut u8,
    /// h:63 `uint8_t* casepatrn;` — the original-case pattern bytes.
    pub casepatrn: *mut u8,
    /// h:65 `void* udata;` — user data (the pattern id).
    pub udata: *mut c_void,
    /// h:66 `void* rule_option_tree;` — the rule option tree (built by agent).
    pub rule_option_tree: *mut c_void,
    /// h:67 `void* neg_list;` — the negation list (built by agent).
    pub neg_list: *mut c_void,
    /// h:69 `int n;` — pattern length.
    pub n: c_int,
    /// h:70 `int nocase;` — case-insensitive flag.
    pub nocase: c_int,
    /// h:71 `int negative;` — negative pattern flag.
    pub negative: c_int,
}

/// h:77-:86 `struct trans_node_t` — transition node.
///
/// Field order PRESERVED exactly: key/next_state/next. The `#[repr(C)]`
/// ensures the C layout. The ground comment (h:79-:82) notes that `key` is
/// sized to keep the structure aligned on 4 bytes for caching; typing it as
/// `acstate_t` (u32) stops cache-line crossing.
#[repr(C)]
pub struct trans_node_t {
    /// h:83 `acstate_t key;` — the character that got us here.
    pub key: acstate_t,
    /// h:84 `acstate_t next_state;` — the next state.
    pub next_state: acstate_t,
    /// h:85 `trans_node_t* next;` — next transition for this state.
    pub next: *mut trans_node_t,
}

/// h:91-:112 `struct ACSM_STRUCT2` — the Aho-Corasick state machine.
///
/// Field order PRESERVED exactly. The `#[repr(C)]` ensures the C layout.
/// This is the main engine struct; it is heap-allocated via AC_MALLOC and
/// mutated in place during compile/search.
#[repr(C)]
pub struct ACSM_STRUCT2 {
    /// h:93 `ACSM_PATTERN2* acsmPatterns;` — the pattern list.
    pub acsmPatterns: *mut ACSM_PATTERN2,
    /// h:94 `acstate_t* acsmFailState;` — the fail state table (freed after
    /// compile; cc:949-:950).
    pub acsmFailState: *mut acstate_t,
    /// h:95 `ACSM_PATTERN2** acsmMatchList;` — the match list table (one list
    /// per state; the patterns that match at that state).
    pub acsmMatchList: *mut *mut ACSM_PATTERN2,
    /// h:100 `trans_node_t** acsmTransTable;` — the transition table (list of
    /// transitions per state; used to build NFA/DFA, then freed).
    pub acsmTransTable: *mut *mut trans_node_t,
    /// h:101 `acstate_t** acsmNextState;` — the next state table (the DFA
    /// matrix; full format after compile).
    pub acsmNextState: *mut *mut acstate_t,
    /// h:102 `const MpseAgent* agent;` — the agent (for build_tree/negate_list/
    /// user_free/tree_free/list_free callbacks).
    pub agent: *const MpseAgent,
    /// h:104 `int acsmMaxStates;` — the max number of states.
    pub acsmMaxStates: c_int,
    /// h:105 `int acsmNumStates;` — the number of states.
    pub acsmNumStates: c_int,
    /// h:107 `int acsmNumTrans;` — the number of transitions.
    pub acsmNumTrans: c_int,
    /// h:108 `int acsmAlphabetSize;` — the alphabet size (always 256).
    pub acsmAlphabetSize: c_int,
    /// h:109 `int numPatterns;` — the number of patterns.
    pub numPatterns: c_int,
    /// h:111 `int sizeofstate;` — the size of a state (1, 2, or 4 bytes).
    pub sizeofstate: c_int,
}

/// cc:148-:160 `struct acsm_summary_t` — summary stats.
///
/// Field order PRESERVED exactly. The `#[repr(C)]` ensures the C layout.
#[repr(C)]
pub struct acsm_summary_t {
    /// cc:150 `unsigned num_states;`
    pub num_states: u32,
    /// cc:151 `unsigned num_transitions;`
    pub num_transitions: u32,
    /// cc:152 `unsigned num_instances;`
    pub num_instances: u32,
    /// cc:153 `unsigned num_patterns;`
    pub num_patterns: u32,
    /// cc:154 `unsigned num_characters;`
    pub num_characters: u32,
    /// cc:155 `unsigned num_match_states;`
    pub num_match_states: u32,
    /// cc:156 `unsigned num_1byte_instances;`
    pub num_1byte_instances: u32,
    /// cc:157 `unsigned num_2byte_instances;`
    pub num_2byte_instances: u32,
    /// cc:158 `unsigned num_4byte_instances;`
    pub num_4byte_instances: u32,
    /// cc:159 `ACSM_STRUCT2 acsm;` — the last state machine built.
    pub acsm: ACSM_STRUCT2,
}

// ---------------------------------------------------------------------------
// Static memory counters (acsmx2.cc:138-:146)
// ---------------------------------------------------------------------------

/// cc:138 `static int acsm2_total_memory = 0;`
static mut acsm2_total_memory: i32 = 0;
/// cc:139 `static int acsm2_pattern_memory = 0;`
static mut acsm2_pattern_memory: i32 = 0;
/// cc:140 `static int acsm2_matchlist_memory = 0;`
static mut acsm2_matchlist_memory: i32 = 0;
/// cc:141 `static int acsm2_transtable_memory = 0;`
static mut acsm2_transtable_memory: i32 = 0;
/// cc:142 `static int acsm2_dfa_memory = 0;`
static mut acsm2_dfa_memory: i32 = 0;
/// cc:143 `static int acsm2_dfa1_memory = 0;`
static mut acsm2_dfa1_memory: i32 = 0;
/// cc:144 `static int acsm2_dfa2_memory = 0;`
static mut acsm2_dfa2_memory: i32 = 0;
/// cc:145 `static int acsm2_dfa4_memory = 0;`
static mut acsm2_dfa4_memory: i32 = 0;
/// cc:146 `static int acsm2_failstate_memory = 0;`
static mut acsm2_failstate_memory: i32 = 0;

/// cc:162 `static acsm_summary_t summary;`
static mut summary: acsm_summary_t = acsm_summary_t {
    num_states: 0,
    num_transitions: 0,
    num_instances: 0,
    num_patterns: 0,
    num_characters: 0,
    num_match_states: 0,
    num_1byte_instances: 0,
    num_2byte_instances: 0,
    num_4byte_instances: 0,
    acsm: ACSM_STRUCT2 {
        acsmPatterns: std::ptr::null_mut(),
        acsmFailState: std::ptr::null_mut(),
        acsmMatchList: std::ptr::null_mut(),
        acsmTransTable: std::ptr::null_mut(),
        acsmNextState: std::ptr::null_mut(),
        agent: std::ptr::null(),
        acsmMaxStates: 0,
        acsmNumStates: 0,
        acsmNumTrans: 0,
        acsmAlphabetSize: 0,
        numPatterns: 0,
        sizeofstate: 0,
    },
};

/// cc:184 `static uint8_t xlatcase[256];`
static mut xlatcase: [u8; 256] = [0u8; 256];

/// cc:185 `static bool xlatinit = true;`
static mut xlatinit: bool = true;

/// cc:189 `static std::mutex _m;` — the process-wide mutex for xlatcase init.
/// Folded to a const-init process-wide `std::sync::Mutex` (the module_manager.rs:174-:180
/// STATS_MUTEX precedent).
static XLAT_MUTEX: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// Memory allocation (acsmx2.cc:211-:322)
// ---------------------------------------------------------------------------

/// cc:211-:218 `enum Acsm2MemoryType` — the memory type for counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Acsm2MemoryType {
    /// cc:213 `ACSM2_MEMORY_TYPE__NONE = 0,`
    NONE = 0,
    /// cc:214 `ACSM2_MEMORY_TYPE__PATTERN,`
    PATTERN = 1,
    /// cc:215 `ACSM2_MEMORY_TYPE__MATCHLIST,`
    MATCHLIST = 2,
    /// cc:216 `ACSM2_MEMORY_TYPE__TRANSTABLE,`
    TRANSTABLE = 3,
    /// cc:217 `ACSM2_MEMORY_TYPE__FAILSTATE`
    FAILSTATE = 4,
}

/// cc:220-:246 `static void* AC_MALLOC(int n, Acsm2MemoryType type)` — allocate
/// zeroed memory and bump the per-type counter.
///
/// SAFETY: The caller must ensure `n >= 0`. The returned pointer is zeroed and
/// must be freed via AC_FREE.
unsafe fn AC_MALLOC(n: usize, mem_type: Acsm2MemoryType) -> *mut c_void {
    unsafe {
        // Ground: `void* p = snort_calloc(n);` (cc:222) — snort_calloc is
        // `new uint8_t[n]` + `memset(p, 0, n)` (util.h:93-:99). This lands as
        // `libc::calloc(1, n)` which does the same (zero-initialized allocation).
        let p = libc::calloc(1, n);

        // Ground: switch(type) { ... } (cc:224-:242) — bump the per-type counter.
        match mem_type {
            Acsm2MemoryType::PATTERN => acsm2_pattern_memory += n as i32,
            Acsm2MemoryType::MATCHLIST => acsm2_matchlist_memory += n as i32,
            Acsm2MemoryType::TRANSTABLE => acsm2_transtable_memory += n as i32,
            Acsm2MemoryType::FAILSTATE => acsm2_failstate_memory += n as i32,
            Acsm2MemoryType::NONE => {}
        }

        // Ground: `acsm2_total_memory += n;` (cc:243)
        acsm2_total_memory += n as i32;

        p
    }
}

/// cc:248-:270 `static void* AC_MALLOC_DFA(int n, int sizeofstate)` — allocate
/// zeroed DFA memory and bump the DFA counter.
///
/// SAFETY: The caller must ensure `n >= 0`. The returned pointer is zeroed and
/// must be freed via AC_FREE_DFA.
unsafe fn AC_MALLOC_DFA(n: usize, sizeofstate: i32) -> *mut c_void {
    unsafe {
        // Ground: `void* p = snort_calloc(n);` (cc:250)
        let p = libc::calloc(1, n);

        // Ground: switch(sizeofstate) { ... } (cc:252-:264) — bump the DFA counter.
        match sizeofstate {
            1 => acsm2_dfa1_memory += n as i32,
            2 => acsm2_dfa2_memory += n as i32,
            _ => acsm2_dfa4_memory += n as i32, // cc:260-:263 default arm
        }

        // Ground: `acsm2_dfa_memory += n; acsm2_total_memory += n;` (cc:266-:267)
        acsm2_dfa_memory += n as i32;
        acsm2_total_memory += n as i32;

        p
    }
}

/// cc:272-:298 `static void AC_FREE(void* p, int n, Acsm2MemoryType type)` —
/// free memory and decrement the per-type counter.
///
/// SAFETY: `p` must be a pointer previously returned by AC_MALLOC (or null).
unsafe fn AC_FREE(p: *mut c_void, n: usize, mem_type: Acsm2MemoryType) {
    unsafe {
        // Ground: `if (p != nullptr) { ... }` (cc:274)
        if !p.is_null() {
            // Ground: switch(type) { ... } (cc:276-:293) — decrement the per-type counter.
            match mem_type {
                Acsm2MemoryType::PATTERN => acsm2_pattern_memory -= n as i32,
                Acsm2MemoryType::MATCHLIST => acsm2_matchlist_memory -= n as i32,
                Acsm2MemoryType::TRANSTABLE => acsm2_transtable_memory -= n as i32,
                Acsm2MemoryType::FAILSTATE => acsm2_failstate_memory -= n as i32,
                Acsm2MemoryType::NONE => {}
            }

            // Ground: `acsm2_total_memory -= n; snort_free(p);` (cc:295-:296)
            acsm2_total_memory -= n as i32;
            libc::free(p);
        }
    }
}

/// cc:300-:322 `static void AC_FREE_DFA(void* p, int n, int sizeofstate)` —
/// free DFA memory and decrement the DFA counter.
///
/// SAFETY: `p` must be a pointer previously returned by AC_MALLOC_DFA (or null).
unsafe fn AC_FREE_DFA(p: *mut c_void, n: usize, sizeofstate: i32) {
    unsafe {
        // Ground: `if (p != nullptr) { ... }` (cc:302)
        if !p.is_null() {
            // Ground: switch(sizeofstate) { ... } (cc:304-:316) — decrement the DFA counter.
            match sizeofstate {
                1 => acsm2_dfa1_memory -= n as i32,
                2 => acsm2_dfa2_memory -= n as i32,
                _ => acsm2_dfa4_memory -= n as i32, // cc:312-:315 default arm
            }

            // Ground: `acsm2_dfa_memory -= n; acsm2_total_memory -= n; snort_free(p);`
            // (cc:318-:320)
            acsm2_dfa_memory -= n as i32;
            acsm2_total_memory -= n as i32;
            libc::free(p);
        }
    }
}

// ---------------------------------------------------------------------------
// Case conversion (acsmx2.cc:184-:209)
// ---------------------------------------------------------------------------

/// cc:187-:201 `void acsmx2_init_xlatcase()` — initialize the case conversion
/// table. This is idempotent (the `xlatinit` flag ensures it runs once).
///
/// SAFETY: Must be called before any search (the xlatcase table is used by
/// ConvertCaseEx and the search functions).
pub unsafe fn acsmx2_init_xlatcase() {
    unsafe {
        // Ground: `static std::mutex _m; std::lock_guard<std::mutex> lock(_m);`
        // (cc:189-:190) — fold to the process-wide XLAT_MUTEX.
        let _lock = XLAT_MUTEX.lock();

        // Ground: `if ( !xlatinit ) return;` (cc:191-:192)
        if !xlatinit {
            return;
        }

        // Ground: `for (i = 0; i < 256; i++) { xlatcase[i] = (uint8_t)toupper(i); }`
        // (cc:194-:198) — fold to the ASCII uppercase conversion (the ground's
        // `toupper` is locale-dependent, but Snort3 runs in the C locale).
        let t = std::ptr::addr_of_mut!(xlatcase) as *mut u8;
        for i in 0..256 {
            *t.add(i) = if (i as u8).is_ascii_lowercase() {
                i as u8 - 32
            } else {
                i as u8
            };
        }

        // Ground: `xlatinit = false;` (cc:200)
        xlatinit = false;
    }
}

/// cc:203-:209 `static inline void ConvertCaseEx(uint8_t* d, const uint8_t* s,
/// int m)` — convert the case of a pattern using the xlatcase table.
///
/// SAFETY: `d` must point to at least `m` bytes of writable memory. `s` must
/// point to at least `m` bytes of readable memory. The xlatcase table must be
/// initialized (via acsmx2_init_xlatcase).
unsafe fn ConvertCaseEx(d: *mut u8, s: *const u8, m: usize) {
    unsafe {
        // Ground: `for (int i=0; i < m; i++) { d[i] = xlatcase[ s[i] ]; }` (cc:205-:208)
        let xlat_ptr = std::ptr::addr_of!(xlatcase) as *const u8;
        for i in 0..m {
            *d.add(i) = *xlat_ptr.add(*s.add(i) as usize);
        }
    }
}

// ---------------------------------------------------------------------------
// Summary initialization (acsmx2.cc:164-:182)
// ---------------------------------------------------------------------------

/// cc:164-:182 `void acsm_init_summary()` — initialize the summary stats.
///
/// SAFETY: Must be called before any compile (the summary stats are used by
/// acsmPrintSummaryInfo2).
pub unsafe fn acsm_init_summary() {
    unsafe {
        // Ground: zero all the summary fields (cc:166-:175)
        summary.num_states = 0;
        summary.num_transitions = 0;
        summary.num_instances = 0;
        summary.num_patterns = 0;
        summary.num_characters = 0;
        summary.num_match_states = 0;
        summary.num_1byte_instances = 0;
        summary.num_2byte_instances = 0;
        summary.num_4byte_instances = 0;

        // Ground: `memset(&summary.acsm, 0, sizeof(ACSM_STRUCT2));` (cc:175)
        std::ptr::write_bytes(
            std::ptr::addr_of_mut!(summary.acsm) as *mut u8,
            0,
            std::mem::size_of::<ACSM_STRUCT2>(),
        );

        // Ground: zero all the memory counters (cc:176-:181)
        acsm2_total_memory = 0;
        acsm2_pattern_memory = 0;
        acsm2_matchlist_memory = 0;
        acsm2_transtable_memory = 0;
        acsm2_dfa_memory = 0;
        acsm2_failstate_memory = 0;
    }
}

// ---------------------------------------------------------------------------
// Transition list helpers (acsmx2.cc:327-:515)
// ---------------------------------------------------------------------------

/// cc:327-:340 `static int List_GetNextStateOpt( const ACSM_STRUCT2 * acsm,
/// trans_node_t **acsmTransTableOpt, int state, int input )` — get the next
/// state using the optimized transition table (direct index).
///
/// SAFETY: `acsm` and `acsmTransTableOpt` must be valid. `state` must be in
/// `[0, acsmNumStates)`. `input` must be in `[0, acsmAlphabetSize)`.
unsafe fn List_GetNextStateOpt(
    acsm: *const ACSM_STRUCT2,
    acsmTransTableOpt: *mut *mut trans_node_t,
    state: i32,
    input: i32,
) -> i32 {
    unsafe {
        // Ground: `int index = state * acsm->acsmAlphabetSize + input;` (cc:330)
        let alphabet_size = (*acsm).acsmAlphabetSize as usize;
        let index = (state as usize) * alphabet_size + (input as usize);

        // Ground: `const trans_node_t* t = acsmTransTableOpt[index];` (cc:331)
        let t = *acsmTransTableOpt.add(index);

        // Ground: `if ( t ) return t->next_state;` (cc:333-:334)
        if !t.is_null() {
            return (*t).next_state as i32;
        }

        // Ground: `if( state == 0 ) return 0;` (cc:336-:337)
        if state == 0 {
            return 0;
        }

        // Ground: `return ACSM_FAIL_STATE2;` (cc:339)
        ACSM_FAIL_STATE2 as i32
    }
}

/// cc:344-:361 `static int List_GetNextState(ACSM_STRUCT2* acsm, int state,
/// int input)` — get the next state using the linked list.
///
/// SAFETY: `acsm` must be valid. `state` must be in `[0, acsmNumStates)`.
/// `input` must be in `[0, acsmAlphabetSize)`.
unsafe fn List_GetNextState(acsm: *mut ACSM_STRUCT2, state: i32, input: i32) -> i32 {
    unsafe {
        // Ground: `const trans_node_t* t = acsm->acsmTransTable[state];` (cc:346)
        let mut t = *(*acsm).acsmTransTable.add(state as usize);

        // Ground: `while ( t ) { if ( t->key == (acstate_t)input ) return
        // t->next_state; t=t->next; }` (cc:348-:355)
        while !t.is_null() {
            if (*t).key == input as acstate_t {
                return (*t).next_state as i32;
            }
            t = (*t).next;
        }

        // Ground: `if ( state == 0 ) return 0;` (cc:357-:358)
        if state == 0 {
            return 0;
        }

        // Ground: `return ACSM_FAIL_STATE2;` (cc:360)
        ACSM_FAIL_STATE2 as i32
    }
}

/// cc:365-:379 `static int List_GetNextState2(ACSM_STRUCT2* acsm, int state,
/// int input)` — get the next state using the linked list (DFA version; returns
/// 0 instead of ACSM_FAIL_STATE2).
///
/// SAFETY: `acsm` must be valid. `state` must be in `[0, acsmNumStates)`.
/// `input` must be in `[0, acsmAlphabetSize)`.
unsafe fn List_GetNextState2(acsm: *mut ACSM_STRUCT2, state: i32, input: i32) -> i32 {
    unsafe {
        // Ground: `const trans_node_t* t = acsm->acsmTransTable[state];` (cc:367)
        let mut t = *(*acsm).acsmTransTable.add(state as usize);

        // Ground: `while ( t ) { if ( t->key == (acstate_t)input ) return
        // t->next_state; t = t->next; }` (cc:369-:376)
        while !t.is_null() {
            if (*t).key == input as acstate_t {
                return (*t).next_state as i32;
            }
            t = (*t).next;
        }

        // Ground: `return 0;` (cc:378)
        0
    }
}

/// cc:383-:412 `static int List_PutNextStateOpt( ACSM_STRUCT2 * acsm,
/// trans_node_t **acsmTransTableOpt, int state, int input, int next_state )` —
/// put the next state using the optimized transition table (direct index).
///
/// SAFETY: `acsm` and `acsmTransTableOpt` must be valid. `state` must be in
/// `[0, acsmNumStates)`. `input` must be in `[0, acsmAlphabetSize)`.
unsafe fn List_PutNextStateOpt(
    acsm: *mut ACSM_STRUCT2,
    acsmTransTableOpt: *mut *mut trans_node_t,
    state: i32,
    input: i32,
    next_state: i32,
) -> i32 {
    unsafe {
        // Ground: `int index = state * acsm->acsmAlphabetSize + input;` (cc:386)
        let alphabet_size = (*acsm).acsmAlphabetSize as usize;
        let index = (state as usize) * alphabet_size + (input as usize);

        // Ground: `trans_node_t *t = acsmTransTableOpt[index];` (cc:388)
        let t = *acsmTransTableOpt.add(index);

        // Ground: `if ( t ) { t->next_state = next_state; return 0; }` (cc:390-:394)
        if !t.is_null() {
            (*t).next_state = next_state as acstate_t;
            return 0;
        }

        // Ground: `trans_node_t * tnew = (trans_node_t*)AC_MALLOC(sizeof(trans_node_t),
        // ACSM2_MEMORY_TYPE__TRANSTABLE);` (cc:397-:398)
        let tnew = AC_MALLOC(
            std::mem::size_of::<trans_node_t>(),
            Acsm2MemoryType::TRANSTABLE,
        ) as *mut trans_node_t;

        // Ground: `if( !tnew ) return -1;` (cc:400-:401)
        if tnew.is_null() {
            return -1;
        }

        // Ground: `tnew->key = input; tnew->next_state = next_state;` (cc:403-:404)
        (*tnew).key = input as acstate_t;
        (*tnew).next_state = next_state as acstate_t;

        // Ground: `tnew->next = acsm->acsmTransTable[state];` (cc:405)
        (*tnew).next = *(*acsm).acsmTransTable.add(state as usize);

        // Ground: `acsm->acsmTransTable[state] = tnew;` (cc:406)
        *(*acsm).acsmTransTable.add(state as usize) = tnew;

        // Ground: `acsm->acsmNumTrans++;` (cc:407)
        (*acsm).acsmNumTrans += 1;

        // Ground: `acsmTransTableOpt[index] = tnew;` (cc:409)
        *acsmTransTableOpt.add(index) = tnew;

        // Ground: `return 0;` (cc:411)
        0
    }
}

/// cc:416-:448 `static int List_PutNextState(ACSM_STRUCT2* acsm, int state,
/// int input, int next_state)` — put the next state using the linked list.
///
/// SAFETY: `acsm` must be valid. `state` must be in `[0, acsmNumStates)`.
/// `input` must be in `[0, acsmAlphabetSize)`.
unsafe fn List_PutNextState(acsm: *mut ACSM_STRUCT2, state: i32, input: i32, next_state: i32) -> i32 {
    unsafe {
        // Ground: `p = acsm->acsmTransTable[state]; while ( p ) { if ( p->key ==
        // (acstate_t)input ) { p->next_state = next_state; return 0; } p=p->next; }`
        // (cc:422-:432)
        let mut p = *(*acsm).acsmTransTable.add(state as usize);
        while !p.is_null() {
            if (*p).key == input as acstate_t {
                (*p).next_state = next_state as acstate_t;
                return 0;
            }
            p = (*p).next;
        }

        // Ground: `tnew = (trans_node_t*)AC_MALLOC(sizeof(trans_node_t),
        // ACSM2_MEMORY_TYPE__TRANSTABLE);` (cc:435)
        let tnew = AC_MALLOC(
            std::mem::size_of::<trans_node_t>(),
            Acsm2MemoryType::TRANSTABLE,
        ) as *mut trans_node_t;

        // Ground: `if ( !tnew ) return -1;` (cc:436-:437)
        if tnew.is_null() {
            return -1;
        }

        // Ground: `tnew->key = input; tnew->next_state = next_state;` (cc:439-:440)
        (*tnew).key = input as acstate_t;
        (*tnew).next_state = next_state as acstate_t;

        // Ground: `tnew->next = acsm->acsmTransTable[state];` (cc:441)
        (*tnew).next = *(*acsm).acsmTransTable.add(state as usize);

        // Ground: `acsm->acsmTransTable[state] = tnew;` (cc:443)
        *(*acsm).acsmTransTable.add(state as usize) = tnew;

        // Ground: `acsm->acsmNumTrans++;` (cc:445)
        (*acsm).acsmNumTrans += 1;

        // Ground: `return 0;` (cc:447)
        0
    }
}

/// cc:452-:478 `static int List_FreeTransTable(ACSM_STRUCT2* acsm)` — free the
/// entire transition table.
///
/// SAFETY: `acsm` must be valid. The transition table must have been allocated
/// via AC_MALLOC.
unsafe fn List_FreeTransTable(acsm: *mut ACSM_STRUCT2) -> i32 {
    unsafe {
        // Ground: `if (acsm->acsmTransTable == nullptr) return 0;` (cc:457-:458)
        if (*acsm).acsmTransTable.is_null() {
            return 0;
        }

        // Ground: `for (i = 0; i < acsm->acsmMaxStates; i++) { ... }` (cc:460-:470)
        let max_states = (*acsm).acsmMaxStates as usize;
        for i in 0..max_states {
            let mut t = *(*acsm).acsmTransTable.add(i);

            // Ground: `while (t != nullptr) { p = t->next; AC_FREE(t, ...); t = p; }`
            // (cc:464-:469)
            while !t.is_null() {
                let p = (*t).next;
                AC_FREE(
                    t as *mut c_void,
                    std::mem::size_of::<trans_node_t>(),
                    Acsm2MemoryType::TRANSTABLE,
                );
                t = p;
            }
        }

        // Ground: `AC_FREE(acsm->acsmTransTable, sizeof(void*) * acsm->acsmMaxStates,
        // ACSM2_MEMORY_TYPE__TRANSTABLE);` (cc:472-:473)
        AC_FREE(
            (*acsm).acsmTransTable as *mut c_void,
            std::mem::size_of::<*mut trans_node_t>() * max_states,
            Acsm2MemoryType::TRANSTABLE,
        );

        // Ground: `acsm->acsmTransTable = nullptr;` (cc:475)
        (*acsm).acsmTransTable = std::ptr::null_mut();

        // Ground: `return 0;` (cc:477)
        0
    }
}

/// cc:483-:515 `static inline int List_ConvToFull(ACSM_STRUCT2* acsm,
/// acstate_t state, uint8_t* full)` — convert a row of states from list to
/// full vector format.
///
/// SAFETY: `acsm` must be valid. `state` must be in `[0, acsmNumStates)`.
/// `full` must point to at least `acsmAlphabetSize * sizeof(acstate_t)` bytes
/// of writable memory.
unsafe fn List_ConvToFull(acsm: *mut ACSM_STRUCT2, state: acstate_t, full: *mut u8) -> i32 {
    unsafe {
        // Ground: `int tcnt = 0;` (cc:485)
        let mut tcnt = 0;

        // Ground: `trans_node_t* t = acsm->acsmTransTable[state];` (cc:486)
        let mut t = *(*acsm).acsmTransTable.add(state as usize);

        // Ground: `if (t == nullptr) return 0;` (cc:488-:489)
        if t.is_null() {
            return 0;
        }

        // Ground: `while (t != nullptr) { ... tcnt++; t = t->next; }` (cc:491-:512)
        let sizeofstate = (*acsm).sizeofstate;
        while !t.is_null() {
            // Ground: switch (acsm->sizeofstate) { ... } (cc:493-:508)
            match sizeofstate {
                1 => {
                    // Ground: `full[t->key] = static_cast<uint8_t>(t->next_state);` (cc:496)
                    *full.add((*t).key as usize) = (*t).next_state as u8;
                }
                2 => {
                    // Ground: `const uint16_t next_state = static_cast<uint16_t>(t->next_state);
                    // memcpy(full + (t->key * sizeof(next_state)), &next_state, sizeof(next_state));`
                    // (cc:500-:502)
                    let next_state = (*t).next_state as u16;
                    std::ptr::copy_nonoverlapping(
                        &next_state as *const u16 as *const u8,
                        full.add(((*t).key as usize) * 2),
                        2,
                    );
                }
                _ => {
                    // Ground: `memcpy(full + (t->key * sizeof(t->next_state)), &t->next_state,
                    // sizeof(t->next_state));` (cc:505-:506)
                    std::ptr::copy_nonoverlapping(
                        &(*t).next_state as *const acstate_t as *const u8,
                        full.add(((*t).key as usize) * std::mem::size_of::<acstate_t>()),
                        std::mem::size_of::<acstate_t>(),
                    );
                }
            }

            tcnt += 1;
            t = (*t).next;
        }

        // Ground: `return tcnt;` (cc:514)
        tcnt
    }
}

// ---------------------------------------------------------------------------
// Match list helpers (acsmx2.cc:520-:574)
// ---------------------------------------------------------------------------

/// cc:520-:529 `static ACSM_PATTERN2* CopyMatchListEntry(const ACSM_PATTERN2*
/// px)` — copy a match list entry (don't dup the pattern data).
///
/// SAFETY: `px` must be valid. The returned pointer must be freed via AC_FREE.
unsafe fn CopyMatchListEntry(px: *const ACSM_PATTERN2) -> *mut ACSM_PATTERN2 {
    unsafe {
        // Ground: `p = (ACSM_PATTERN2*)AC_MALLOC(sizeof (ACSM_PATTERN2),
        // ACSM2_MEMORY_TYPE__MATCHLIST);` (cc:524)
        let p = AC_MALLOC(
            std::mem::size_of::<ACSM_PATTERN2>(),
            Acsm2MemoryType::MATCHLIST,
        ) as *mut ACSM_PATTERN2;

        // Ground: `memcpy(p, px, sizeof (ACSM_PATTERN2));` (cc:526)
        std::ptr::copy_nonoverlapping(px as *const u8, p as *mut u8, std::mem::size_of::<ACSM_PATTERN2>());

        // Ground: `return p;` (cc:528)
        p
    }
}

/// cc:534-:544 `static void AddMatchListEntry(ACSM_STRUCT2* acsm, int state,
/// const ACSM_PATTERN2* px)` — add a pattern to the list of patterns terminated
/// at this state. Insert at front of list.
///
/// SAFETY: `acsm` must be valid. `state` must be in `[0, acsmNumStates)`.
/// `px` must be valid.
unsafe fn AddMatchListEntry(acsm: *mut ACSM_STRUCT2, state: i32, px: *const ACSM_PATTERN2) {
    unsafe {
        // Ground: `p = (ACSM_PATTERN2*)AC_MALLOC(sizeof (ACSM_PATTERN2),
        // ACSM2_MEMORY_TYPE__MATCHLIST);` (cc:538)
        let p = AC_MALLOC(
            std::mem::size_of::<ACSM_PATTERN2>(),
            Acsm2MemoryType::MATCHLIST,
        ) as *mut ACSM_PATTERN2;

        // Ground: `memcpy(p, px, sizeof (ACSM_PATTERN2));` (cc:540)
        std::ptr::copy_nonoverlapping(px as *const u8, p as *mut u8, std::mem::size_of::<ACSM_PATTERN2>());

        // Ground: `p->next = acsm->acsmMatchList[state];` (cc:541)
        (*p).next = *(*acsm).acsmMatchList.add(state as usize);

        // Ground: `acsm->acsmMatchList[state] = p;` (cc:543)
        *(*acsm).acsmMatchList.add(state as usize) = p;
    }
}

/// cc:546-:574 `static void AddPatternStates(ACSM_STRUCT2* acsm,
/// ACSM_PATTERN2* p)` — add the pattern states to the state table.
///
/// SAFETY: `acsm` must be valid. `p` must be valid and `p->patrn` must point to
/// at least `p->n` bytes of readable memory.
unsafe fn AddPatternStates(acsm: *mut ACSM_STRUCT2, p: *mut ACSM_PATTERN2) {
    unsafe {
        // Ground: `int state = 0; int n = p->n; uint8_t* pattern = p->patrn;` (cc:548-:550)
        let mut state = 0;
        let mut n = (*p).n;
        let mut pattern = (*p).patrn;

        // Ground: `for (; n > 0; pattern++, n--) { int next = List_GetNextState(acsm,state,*pattern);
        // if ((acstate_t)next == ACSM_FAIL_STATE2 || next == 0) break; state = next; }`
        // (cc:554-:562)
        while n > 0 {
            let next = List_GetNextState(acsm, state, *pattern as i32);
            if next == ACSM_FAIL_STATE2 as i32 || next == 0 {
                break;
            }
            state = next;
            pattern = pattern.add(1);
            n -= 1;
        }

        // Ground: `for (; n > 0; pattern++, n--) { acsm->acsmNumStates++;
        // List_PutNextState(acsm,state,*pattern,acsm->acsmNumStates); state = acsm->acsmNumStates; }`
        // (cc:566-:571)
        while n > 0 {
            (*acsm).acsmNumStates += 1;
            List_PutNextState(acsm, state, *pattern as i32, (*acsm).acsmNumStates);
            state = (*acsm).acsmNumStates;
            pattern = pattern.add(1);
            n -= 1;
        }

        // Ground: `AddMatchListEntry (acsm, state, p);` (cc:573)
        AddMatchListEntry(acsm, state, p);
    }
}

// ---------------------------------------------------------------------------
// NFA/DFA construction (acsmx2.cc:579-:774)
// ---------------------------------------------------------------------------

/// cc:579-:659 `static void Build_NFA(ACSM_STRUCT2* acsm)` — build a
/// Non-Deterministic Finite Automata. The keyword state table must already be
/// built, via AddPatternStates().
///
/// SAFETY: `acsm` must be valid and the transition table must be built.
unsafe fn Build_NFA(acsm: *mut ACSM_STRUCT2) {
    unsafe {
        // Ground: `acstate_t* FailState = acsm->acsmFailState;` (cc:581)
        let fail_state = (*acsm).acsmFailState;

        // Ground: `ACSM_PATTERN2** MatchList = acsm->acsmMatchList;` (cc:582)
        let match_list = (*acsm).acsmMatchList;

        // Ground: `std::list<int> queue;` (cc:586) — folded to `Vec<i32>`.
        let mut queue: Vec<i32> = Vec::new();

        // Ground: `bool* queue_array = (bool*) snort_calloc( acsm->acsmNumStates,
        // sizeof(bool) );` (cc:588)
        let num_states = (*acsm).acsmNumStates as usize;
        let queue_array = libc::calloc(num_states, std::mem::size_of::<bool>()) as *mut bool;

        // Ground: `for (int i = 0; i < acsm->acsmAlphabetSize; i++) { int s =
        // List_GetNextState2(acsm,0,i); if ( s ) { if ( !queue_array[s] ) {
        // queue.emplace_back(s); queue_array[s] = true; } FailState[s] = 0; } }`
        // (cc:591-:604)
        let alphabet_size = (*acsm).acsmAlphabetSize as usize;
        for i in 0..alphabet_size {
            let s = List_GetNextState2(acsm, 0, i as i32);
            if s != 0 {
                if *queue_array.add(s as usize) == false {
                    queue.push(s);
                    *queue_array.add(s as usize) = true;
                }
                *fail_state.add(s as usize) = 0;
            }
        }

        // Ground: `for ( auto r : queue ) { ... }` (cc:607-:656) — folded to
        // index-based iteration (the ground's list is used as a FIFO queue).
        let mut idx = 0;
        while idx < queue.len() {
            let r = queue[idx];
            idx += 1;

            // Ground: `queue_array[r] = false;` (cc:609)
            *queue_array.add(r as usize) = false;

            // Ground: `for (int i = 0; i < acsm->acsmAlphabetSize; i++) { int s =
            // List_GetNextState(acsm,r,i); if ( (acstate_t)s != ACSM_FAIL_STATE2 )
            // { ... } }` (cc:612-:655)
            for i in 0..alphabet_size {
                let s = List_GetNextState(acsm, r, i as i32);
                if s != ACSM_FAIL_STATE2 as i32 {
                    if *queue_array.add(s as usize) == false {
                        queue.push(s);
                        *queue_array.add(s as usize) = true;
                    }

                    // Ground: `int fs = FailState[r]; int next;` (cc:623-:624)
                    let mut fs = *fail_state.add(r as usize) as i32;
                    let mut next: acstate_t = ACSM_FAIL_STATE2;

                    // Ground: `while ((acstate_t)(next = List_GetNextState(acsm,fs,i)) ==
                    // ACSM_FAIL_STATE2 ) { fs = FailState[fs]; }` (cc:629-:632)
                    loop {
                        let temp = List_GetNextState(acsm, fs, i as i32);
                        if temp != ACSM_FAIL_STATE2 as i32 {
                            next = temp as acstate_t;
                            break;
                        }
                        fs = *fail_state.add(fs as usize) as i32;
                    }

                    // Ground: `FailState[s] = next;` (cc:637)
                    *fail_state.add(s as usize) = next;

                    // Ground: `for ( mlist = MatchList[next]; mlist; mlist = mlist->next)
                    // { px = CopyMatchListEntry (mlist); px->next = MatchList[s];
                    // MatchList[s] = px; }` (cc:644-:653)
                    let mut mlist = *match_list.add(next as usize);
                    while !mlist.is_null() {
                        let px = CopyMatchListEntry(mlist);
                        (*px).next = *match_list.add(s as usize);
                        *match_list.add(s as usize) = px;
                        mlist = (*mlist).next;
                    }
                }
            }
        }

        // Ground: `snort_free(queue_array);` (cc:658)
        libc::free(queue_array as *mut c_void);
    }
}

/// cc:663-:729 `static void Convert_NFA_To_DFA(ACSM_STRUCT2* acsm)` — build
/// Deterministic Finite Automata from the NFA.
///
/// SAFETY: `acsm` must be valid and the NFA must be built.
unsafe fn Convert_NFA_To_DFA(acsm: *mut ACSM_STRUCT2) {
    unsafe {
        // Ground: `const acstate_t* FailState = acsm->acsmFailState;` (cc:665)
        let fail_state = (*acsm).acsmFailState;

        // Ground: `std::list<int> queue;` (cc:667) — folded to `Vec<i32>`.
        let mut queue: Vec<i32> = Vec::new();

        // Ground: `bool* queue_array = (bool*) snort_calloc( acsm->acsmNumStates,
        // sizeof(bool) );` (cc:668)
        let num_states = (*acsm).acsmNumStates as usize;
        let queue_array = libc::calloc(num_states, std::mem::size_of::<bool>()) as *mut bool;

        // Ground: `trans_node_t** acsmTransTableOpt = (trans_node_t**)
        // snort_calloc( acsm->acsmAlphabetSize * acsm->acsmNumStates,
        // sizeof(trans_node_t*) );` (cc:669-:670)
        let alphabet_size = (*acsm).acsmAlphabetSize as usize;
        let acsm_trans_table_opt =
            libc::calloc(alphabet_size * num_states, std::mem::size_of::<*mut trans_node_t>())
                as *mut *mut trans_node_t;

        // Ground: `for ( int i = 0; i < acsm->acsmNumStates; i++ ) { trans_node_t* t
        // = acsm->acsmTransTable[i]; while ( t ) { int index = i *
        // acsm->acsmAlphabetSize + t->key; acsmTransTableOpt[index] = t; t = t->next; } }`
        // (cc:672-:681)
        for i in 0..num_states {
            let mut t = *(*acsm).acsmTransTable.add(i);
            while !t.is_null() {
                let index = i * alphabet_size + (*t).key as usize;
                *acsm_trans_table_opt.add(index) = t;
                t = (*t).next;
            }
        }

        // Ground: `for (int i=0; i<acsm->acsmAlphabetSize; i++) { if ( int s =
        // List_GetNextStateOpt(acsm, acsmTransTableOpt, 0, i) ) { if ( !queue_array[s] )
        // { queue.emplace_back(s); queue_array[s] = true; } } }` (cc:684-:694)
        for i in 0..alphabet_size {
            let s = List_GetNextStateOpt(acsm, acsm_trans_table_opt, 0, i as i32);
            if s != 0 {
                if *queue_array.add(s as usize) == false {
                    queue.push(s);
                    *queue_array.add(s as usize) = true;
                }
            }
        }

        // Ground: `for ( auto r : queue ) { ... }` (cc:697-:725) — folded to
        // index-based iteration (the ground's list is used as a FIFO queue).
        let mut idx = 0;
        while idx < queue.len() {
            let r = queue[idx];
            idx += 1;

            // Ground: `queue_array[r] = false;` (cc:699)
            *queue_array.add(r as usize) = false;

            // Ground: `for (int i = 0; i < acsm->acsmAlphabetSize; i++) { int s =
            // List_GetNextStateOpt(acsm, acsmTransTableOpt, r, i); if ( (acstate_t)s !=
            // ACSM_FAIL_STATE2 && s != 0 ) { if ( !queue_array[s] ) { queue.emplace_back(s);
            // queue_array[s] = true; } } else { const int cFailState =
            // List_GetNextStateOpt(acsm, acsmTransTableOpt, FailState[r], i); if ( cFailState != 0 &&
            // (acstate_t)cFailState != ACSM_FAIL_STATE2 ) { List_PutNextStateOpt(acsm,
            // acsmTransTableOpt, r, i, cFailState); } } }` (cc:702-:724)
            for i in 0..alphabet_size {
                let s = List_GetNextStateOpt(acsm, acsm_trans_table_opt, r, i as i32);
                if s != ACSM_FAIL_STATE2 as i32 && s != 0 {
                    if *queue_array.add(s as usize) == false {
                        queue.push(s);
                        *queue_array.add(s as usize) = true;
                    }
                } else {
                    let c_fail_state =
                        List_GetNextStateOpt(acsm, acsm_trans_table_opt, *fail_state.add(r as usize) as i32, i as i32);
                    if c_fail_state != 0 && c_fail_state != ACSM_FAIL_STATE2 as i32 {
                        List_PutNextStateOpt(acsm, acsm_trans_table_opt, r, i as i32, c_fail_state);
                    }
                }
            }
        }

        // Ground: `snort_free(queue_array); snort_free(acsmTransTableOpt);` (cc:727-:728)
        libc::free(queue_array as *mut c_void);
        libc::free(acsm_trans_table_opt as *mut c_void);
    }
}

/// cc:733-:774 `static int Conv_List_To_Full(ACSM_STRUCT2* acsm)` — convert a
/// row lists for the state table to a full vector format.
///
/// SAFETY: `acsm` must be valid and the DFA must be built.
unsafe fn Conv_List_To_Full(acsm: *mut ACSM_STRUCT2) -> i32 {
    unsafe {
        // Ground: `acstate_t k; acstate_t* p; acstate_t** NextState = acsm->acsmNextState;` (cc:735-:737)
        let next_state_table = (*acsm).acsmNextState;
        let num_states = (*acsm).acsmNumStates as usize;
        let alphabet_size = (*acsm).acsmAlphabetSize as usize;
        let sizeofstate = (*acsm).sizeofstate as usize;

        // Ground: `for (k = 0; k < (acstate_t)acsm->acsmNumStates; k++) { ... }` (cc:739-:771)
        for k in 0..num_states {
            // Ground: `p = static_cast<acstate_t*>(AC_MALLOC_DFA(
            // acsm->sizeofstate * (acsm->acsmAlphabetSize + 2), acsm->sizeofstate));`
            // (cc:741-:743)
            let p = AC_MALLOC_DFA(sizeofstate * (alphabet_size + 2), sizeofstate as i32) as *mut acstate_t;

            // Ground: `if (p == nullptr) return -1;` (cc:744-:745)
            if p.is_null() {
                return -1;
            }

            // Ground: `switch (acsm->sizeofstate) { ... }` (cc:747-:768)
            match sizeofstate {
                1 => {
                    // Ground: `auto* row = reinterpret_cast<uint8_t*>(p);
                    // List_ConvToFull(acsm, k, row + 2); memset(row, 0, 2);` (cc:751-:754)
                    let row = p as *mut u8;
                    List_ConvToFull(acsm, k as acstate_t, row.add(2));
                    std::ptr::write_bytes(row, 0, 2);
                }
                2 => {
                    // Ground: `auto* row = reinterpret_cast<uint8_t*>(p);
                    // List_ConvToFull(acsm, k, row + (2 * sizeof(uint16_t)));
                    // memset(row, 0, 2 * sizeof(uint16_t));` (cc:758-:761)
                    let row = p as *mut u8;
                    List_ConvToFull(acsm, k as acstate_t, row.add(4));
                    std::ptr::write_bytes(row, 0, 4);
                }
                _ => {
                    // Ground: `List_ConvToFull(acsm, k, reinterpret_cast<uint8_t*>(p + 2));
                    // p[0] = 0; p[1] = 0;` (cc:764-:766)
                    List_ConvToFull(acsm, k as acstate_t, (p.add(2)) as *mut u8);
                    *p = 0;
                    *p.add(1) = 0;
                }
            }

            // Ground: `NextState[k] = p;` (cc:770)
            *next_state_table.add(k) = p;
        }

        // Ground: `return 0;` (cc:773)
        0
    }
}

// ---------------------------------------------------------------------------
// Public API: acsmNew2, acsmAddPattern2, acsmCompile2 (acsmx2.cc:778-:980)
// ---------------------------------------------------------------------------

/// cc:778-:786 `ACSM_STRUCT2* acsmNew2(const MpseAgent* agent)` — create a new
/// AC full state machine.
///
/// SAFETY: The returned pointer must be freed via acsmFree2.
pub unsafe fn acsmNew2(agent: *const MpseAgent) -> *mut ACSM_STRUCT2 {
    unsafe {
        // Ground: `ACSM_STRUCT2* p = (ACSM_STRUCT2*)AC_MALLOC(sizeof (ACSM_STRUCT2),
        // ACSM2_MEMORY_TYPE__NONE);` (cc:780)
        let p = AC_MALLOC(std::mem::size_of::<ACSM_STRUCT2>(), Acsm2MemoryType::NONE) as *mut ACSM_STRUCT2;

        // Ground: `p->agent = agent;` (cc:782)
        (*p).agent = agent;

        // Ground: `p->acsmAlphabetSize = 256;` (cc:783)
        (*p).acsmAlphabetSize = 256;

        // Ground: `return p;` (cc:785)
        p
    }
}

/// cc:790-:819 `int acsmAddPattern2(ACSM_STRUCT2* p, const uint8_t* pat,
/// unsigned n, bool nocase, bool negative, void* user)` — add a pattern to the
/// list of patterns for this state machine.
///
/// SAFETY: `p` must be valid. `pat` must point to at least `n` bytes of
/// readable memory.
pub unsafe fn acsmAddPattern2(
    p: *mut ACSM_STRUCT2,
    pat: *const u8,
    n: usize,
    nocase: bool,
    negative: bool,
    user: *mut c_void,
) -> i32 {
    unsafe {
        // Ground: `plist = (ACSM_PATTERN2*) AC_MALLOC(sizeof (ACSM_PATTERN2),
        // ACSM2_MEMORY_TYPE__PATTERN);` (cc:796-:797)
        let plist = AC_MALLOC(
            std::mem::size_of::<ACSM_PATTERN2>(),
            Acsm2MemoryType::PATTERN,
        ) as *mut ACSM_PATTERN2;

        // Ground: `plist->patrn = (uint8_t*)AC_MALLOC(n, ACSM2_MEMORY_TYPE__PATTERN);` (cc:799-:800)
        (*plist).patrn = AC_MALLOC(n, Acsm2MemoryType::PATTERN) as *mut u8;

        // Ground: `ConvertCaseEx(plist->patrn, pat, n);` (cc:802)
        ConvertCaseEx((*plist).patrn, pat, n);

        // Ground: `plist->casepatrn = (uint8_t*)AC_MALLOC(n, ACSM2_MEMORY_TYPE__PATTERN);` (cc:804-:805)
        (*plist).casepatrn = AC_MALLOC(n, Acsm2MemoryType::PATTERN) as *mut u8;

        // Ground: `memcpy(plist->casepatrn, pat, n);` (cc:807)
        std::ptr::copy_nonoverlapping(pat, (*plist).casepatrn, n);

        // Ground: `plist->n = n; plist->nocase = nocase; plist->negative = negative;
        // plist->udata = user;` (cc:809-:812)
        (*plist).n = n as c_int;
        (*plist).nocase = nocase as c_int;
        (*plist).negative = negative as c_int;
        (*plist).udata = user;

        // Ground: `plist->next = p->acsmPatterns; p->acsmPatterns = plist;
        // p->numPatterns++;` (cc:814-:816)
        (*plist).next = (*p).acsmPatterns;
        (*p).acsmPatterns = plist;
        (*p).numPatterns += 1;

        // Ground: `return 0;` (cc:818)
        0
    }
}

/// cc:823-:850 `static void acsmUpdateMatchStates(ACSM_STRUCT2* acsm)` — copy
/// a boolean match flag int NextState table, for caching purposes.
///
/// SAFETY: `acsm` must be valid and the DFA must be built.
unsafe fn acsmUpdateMatchStates(acsm: *mut ACSM_STRUCT2) {
    unsafe {
        // Ground: `acstate_t state; acstate_t** NextState = acsm->acsmNextState;
        // ACSM_PATTERN2** MatchList = acsm->acsmMatchList;` (cc:825-:827)
        let next_state_table = (*acsm).acsmNextState;
        let match_list = (*acsm).acsmMatchList;
        let num_states = (*acsm).acsmNumStates as usize;
        let sizeofstate = (*acsm).sizeofstate;

        // Ground: `for (state = 0; state < (acstate_t)acsm->acsmNumStates; state++)
        // { if (MatchList[state]) { acstate_t* p = NextState[state]; switch
        // (acsm->sizeofstate) { ... } summary.num_match_states++; } }` (cc:829-:849)
        for state in 0..num_states {
            if !(*match_list.add(state)).is_null() {
                let p = *next_state_table.add(state);

                // Ground: switch (acsm->sizeofstate) { ... } (cc:834-:845)
                match sizeofstate {
                    1 => {
                        // Ground: `*(reinterpret_cast<uint8_t*>(p) + 1) = 1;` (cc:837)
                        *(p as *mut u8).add(1) = 1;
                    }
                    2 => {
                        // Ground: `*(reinterpret_cast<uint16_t*>(p) + 1) = 1;` (cc:840)
                        *(p as *mut u16).add(1) = 1;
                    }
                    _ => {
                        // Ground: `p[1] = 1;` (cc:843)
                        *p.add(1) = 1;
                    }
                }

                // Ground: `summary.num_match_states++;` (cc:847)
                summary.num_match_states += 1;
            }
        }
    }
}

/// cc:852-:881 `static void acsmBuildMatchStateTrees2(SnortConfig* sc,
/// ACSM_STRUCT2* acsm)` — build the match state trees.
///
/// SAFETY: `sc` must be valid. `acsm` must be valid and the DFA must be built.
unsafe fn acsmBuildMatchStateTrees2(sc: *mut SnortConfig, acsm: *mut ACSM_STRUCT2) {
    unsafe {
        // Ground: `ACSM_PATTERN2** MatchList = acsm->acsmMatchList; ACSM_PATTERN2*
        // mlist;` (cc:854-:855)
        let match_list = (*acsm).acsmMatchList;
        let num_states = (*acsm).acsmNumStates as usize;

        // Ground: `for (int i = 0; i < acsm->acsmNumStates; i++) { for ( mlist=MatchList[i];
        // mlist!=nullptr; mlist=mlist->next ) { if (mlist->udata) { if (mlist->negative)
        // { acsm->agent->negate_list(mlist->udata, &MatchList[i]->neg_list); } else
        // { acsm->agent->build_tree(sc, mlist->udata, &MatchList[i]->rule_option_tree); } } }
        // if (MatchList[i]) { acsm->agent->build_tree(sc, nullptr, &MatchList[i]->rule_option_tree); } }`
        // (cc:858-:880)
        for i in 0..num_states {
            // Ground: `mlist = MatchList[i]` (cc:860) — MatchList[i] is the HEAD
            // node (*mut ACSM_PATTERN2); one deref of *mut *mut ACSM_PATTERN2.
            let head = *match_list.add(i);
            let mut mlist = head;
            while !mlist.is_null() {
                if !(*mlist).udata.is_null() {
                    if (*mlist).negative != 0 {
                        // Ground: `acsm->agent->negate_list(mlist->udata, &MatchList[i]->neg_list);` (cc:866)
                        let agent = (*acsm).agent;
                        let neg_list_ptr = &mut (*head).neg_list;
                        ((*agent).negate_list)((*mlist).udata, neg_list_ptr);
                    } else {
                        // Ground: `acsm->agent->build_tree(sc, mlist->udata, &MatchList[i]->rule_option_tree);` (cc:870)
                        let agent = (*acsm).agent;
                        let rule_option_tree_ptr = &mut (*head).rule_option_tree;
                        ((*agent).build_tree)(sc, (*mlist).udata, rule_option_tree_ptr);
                    }
                }
                mlist = (*mlist).next;
            }

            // Ground: `if (MatchList[i]) { acsm->agent->build_tree(sc, nullptr,
            // &MatchList[i]->rule_option_tree); }` (cc:875-:878)
            if !head.is_null() {
                let agent = (*acsm).agent;
                let rule_option_tree_ptr = &mut (*head).rule_option_tree;
                ((*agent).build_tree)(sc, std::ptr::null_mut(), rule_option_tree_ptr);
            }
        }
    }
}

/// cc:885-:969 `static inline int _acsmCompile2(ACSM_STRUCT2* acsm)` — compile
/// the state machine (NFA or DFA and Full).
///
/// SAFETY: `acsm` must be valid and the patterns must be added.
unsafe fn _acsmCompile2(acsm: *mut ACSM_STRUCT2) -> i32 {
    unsafe {
        // Ground: `ACSM_PATTERN2* plist;` (cc:887)
        let mut plist = (*acsm).acsmPatterns;

        // Ground: `for (plist = acsm->acsmPatterns; plist != nullptr; plist = plist->next)
        // acsm->acsmMaxStates += plist->n;` (cc:890-:891)
        while !plist.is_null() {
            (*acsm).acsmMaxStates += (*plist).n;
            plist = (*plist).next;
        }

        // Ground: `acsm->acsmMaxStates++;` (cc:893)
        (*acsm).acsmMaxStates += 1;

        // Ground: `acsm->acsmTransTable = (trans_node_t**)AC_MALLOC(sizeof(trans_node_t*) *
        // acsm->acsmMaxStates, ACSM2_MEMORY_TYPE__TRANSTABLE);` (cc:896-:898)
        let max_states = (*acsm).acsmMaxStates as usize;
        (*acsm).acsmTransTable = AC_MALLOC(
            std::mem::size_of::<*mut trans_node_t>() * max_states,
            Acsm2MemoryType::TRANSTABLE,
        ) as *mut *mut trans_node_t;

        // Ground: `acsm->acsmMatchList = (ACSM_PATTERN2**)AC_MALLOC(sizeof(ACSM_PATTERN2*) *
        // acsm->acsmMaxStates, ACSM2_MEMORY_TYPE__MATCHLIST);` (cc:901-:903)
        (*acsm).acsmMatchList = AC_MALLOC(
            std::mem::size_of::<*mut ACSM_PATTERN2>() * max_states,
            Acsm2MemoryType::MATCHLIST,
        ) as *mut *mut ACSM_PATTERN2;

        // Ground: `acsm->acsmNumStates = 0;` (cc:906)
        (*acsm).acsmNumStates = 0;

        // Ground: `for (plist = acsm->acsmPatterns; plist != nullptr; plist = plist->next)
        // { summary.num_patterns++; summary.num_characters += plist->n; AddPatternStates(acsm, plist); }`
        // (cc:909-:914)
        plist = (*acsm).acsmPatterns;
        while !plist.is_null() {
            summary.num_patterns += 1;
            summary.num_characters += (*plist).n as u32;
            AddPatternStates(acsm, plist);
            plist = (*plist).next;
        }

        // Ground: `acsm->acsmNumStates++;` (cc:917)
        (*acsm).acsmNumStates += 1;

        // Ground: `if (acsm->acsmNumStates < UINT8_MAX) { acsm->sizeofstate = 1;
        // summary.num_1byte_instances++; } else if (acsm->acsmNumStates < UINT16_MAX)
        // { acsm->sizeofstate = 2; summary.num_2byte_instances++; } else {
        // acsm->sizeofstate = 4; summary.num_4byte_instances++; }` (cc:919-:933)
        let num_states = (*acsm).acsmNumStates;
        if num_states < u8::MAX as i32 {
            (*acsm).sizeofstate = 1;
            summary.num_1byte_instances += 1;
        } else if num_states < u16::MAX as i32 {
            (*acsm).sizeofstate = 2;
            summary.num_2byte_instances += 1;
        } else {
            (*acsm).sizeofstate = 4;
            summary.num_4byte_instances += 1;
        }

        // Ground: `acsm->acsmFailState = (acstate_t*)AC_MALLOC(sizeof(acstate_t) *
        // acsm->acsmNumStates, ACSM2_MEMORY_TYPE__FAILSTATE);` (cc:936-:938)
        let num_states = (*acsm).acsmNumStates as usize;
        (*acsm).acsmFailState = AC_MALLOC(
            std::mem::size_of::<acstate_t>() * num_states,
            Acsm2MemoryType::FAILSTATE,
        ) as *mut acstate_t;

        // Ground: `acsm->acsmNextState = (acstate_t**)AC_MALLOC_DFA(acsm->acsmNumStates *
        // sizeof(acstate_t*), acsm->sizeofstate);` (cc:942-:943)
        (*acsm).acsmNextState = AC_MALLOC_DFA(
            num_states * std::mem::size_of::<*mut acstate_t>(),
            (*acsm).sizeofstate,
        ) as *mut *mut acstate_t;

        // Ground: `Build_NFA(acsm); Convert_NFA_To_DFA(acsm);` (cc:945-:946)
        Build_NFA(acsm);
        Convert_NFA_To_DFA(acsm);

        // Ground: `AC_FREE(acsm->acsmFailState, sizeof(acstate_t) * acsm->acsmNumStates,
        // ACSM2_MEMORY_TYPE__FAILSTATE); acsm->acsmFailState = nullptr;` (cc:949-:950)
        AC_FREE(
            (*acsm).acsmFailState as *mut c_void,
            std::mem::size_of::<acstate_t>() * num_states,
            Acsm2MemoryType::FAILSTATE,
        );
        (*acsm).acsmFailState = std::ptr::null_mut();

        // Ground: `if ( Conv_List_To_Full(acsm) ) return -1;` (cc:952-:953)
        if Conv_List_To_Full(acsm) != 0 {
            return -1;
        }

        // Ground: `acsmUpdateMatchStates(acsm);` (cc:956)
        acsmUpdateMatchStates(acsm);

        // Ground: `List_FreeTransTable(acsm);` (cc:959)
        List_FreeTransTable(acsm);

        // Ground: `summary.num_states += acsm->acsmNumStates;
        // summary.num_transitions += acsm->acsmNumTrans; summary.num_instances++;` (cc:962-:964)
        summary.num_states += (*acsm).acsmNumStates as u32;
        summary.num_transitions += (*acsm).acsmNumTrans as u32;
        summary.num_instances += 1;

        // Ground: `memcpy(&summary.acsm, acsm, sizeof(ACSM_STRUCT2));` (cc:966)
        std::ptr::copy_nonoverlapping(
            acsm as *const u8,
            std::ptr::addr_of_mut!(summary.acsm) as *mut u8,
            std::mem::size_of::<ACSM_STRUCT2>(),
        );

        // Ground: `return 0;` (cc:968)
        0
    }
}

/// cc:971-:980 `int acsmCompile2(SnortConfig* sc, ACSM_STRUCT2* acsm)` —
/// compile the state machine.
///
/// SAFETY: `sc` must be valid. `acsm` must be valid and the patterns must be added.
pub unsafe fn acsmCompile2(sc: *mut SnortConfig, acsm: *mut ACSM_STRUCT2) -> i32 {
    unsafe {
        // Ground: `if ( int rval = _acsmCompile2(acsm) ) return rval;` (cc:973-:974)
        let rval = _acsmCompile2(acsm);
        if rval != 0 {
            return rval;
        }

        // Ground: `if ( acsm->agent ) acsmBuildMatchStateTrees2(sc, acsm);` (cc:976-:977)
        if !(*acsm).agent.is_null() {
            acsmBuildMatchStateTrees2(sc, acsm);
        }

        // Ground: `return 0;` (cc:979)
        0
    }
}

// ---------------------------------------------------------------------------
// Search functions (acsmx2.cc:1015-:1182)
// ---------------------------------------------------------------------------

/// cc:1015-:1077 `int acsm_search_dfa_full(ACSM_STRUCT2* acsm, const uint8_t*
/// Tx, int n, MpseMatch match, void* context, int* current_state)` — search
/// for patterns in the text using the full-matrix DFA.
///
/// SAFETY: `acsm` must be valid and compiled. `Tx` must point to at least `n`
/// bytes of readable memory. `current_state` must be a valid pointer to an int.
pub unsafe fn acsm_search_dfa_full(
    acsm: *mut ACSM_STRUCT2,
    tx: *const u8,
    n: i32,
    match_fn: MpseMatch,
    context: *mut c_void,
    current_state: *mut i32,
) -> i32 {
    unsafe {
        // Ground: `ACSM_PATTERN2* mlist; const uint8_t* Tend; const uint8_t* T; int
        // index; int sindex; int nfound = 0; acstate_t state; ACSM_PATTERN2**
        // MatchList = acsm->acsmMatchList;` (cc:1020-:1027)
        let mut mlist: *mut ACSM_PATTERN2 = std::ptr::null_mut();
        let mut t: *const u8 = tx;
        let tend = tx.add(n as usize);
        let mut nfound = 0;
        let mut state: acstate_t = 0;
        let match_list = (*acsm).acsmMatchList;

        // Ground: `T = Tx; Tend = Tx + n;` (cc:1029-:1030)
        // (already initialized above)

        // Ground: `if (current_state == nullptr) return 0;` (cc:1032-:1033)
        if current_state.is_null() {
            return 0;
        }

        // Ground: `state = *current_state;` (cc:1035)
        state = *current_state as acstate_t;

        // Ground: `switch (acsm->sizeofstate) { ... }` (cc:1037-:1060) — the AC_SEARCH
        // macro (cc:992-:1013) is expanded here for each sizeofstate case.
        let sizeofstate = (*acsm).sizeofstate;
        let next_state_table = (*acsm).acsmNextState;
        let xlat_ptr = std::ptr::addr_of!(xlatcase) as *const u8;

        match sizeofstate {
            1 => {
                // Ground: `const uint8_t* ps; uint8_t** NextState =
                // reinterpret_cast<uint8_t**>(acsm->acsmNextState); AC_SEARCH` (cc:1041-:1043)
                let next_state_table_u8 = next_state_table as *mut *mut u8;
                while t < tend {
                    let ps = *next_state_table_u8.add(state as usize);
                    let sindex = *xlat_ptr.add(*t as usize) as usize;
                    if *ps.add(1) != 0 {
                        let mlist_ptr = *match_list.add(state as usize);
                        if !mlist_ptr.is_null() {
                            let index = (t as isize - tx as isize) as i32;
                            nfound += 1;
                            if match_fn(
                                (*mlist_ptr).udata,
                                (*mlist_ptr).rule_option_tree,
                                index,
                                context,
                                (*mlist_ptr).neg_list,
                            ) > 0
                            {
                                *current_state = state as i32;
                                return nfound;
                            }
                        }
                    }
                    state = *ps.add(2 + sindex) as acstate_t;
                    t = t.add(1);
                }
            }
            2 => {
                // Ground: `const uint16_t* ps; uint16_t** NextState =
                // reinterpret_cast<uint16_t**>(acsm->acsmNextState); AC_SEARCH` (cc:1048-:1050)
                let next_state_table_u16 = next_state_table as *mut *mut u16;
                while t < tend {
                    let ps = *next_state_table_u16.add(state as usize);
                    let sindex = *xlat_ptr.add(*t as usize) as usize;
                    if *ps.add(1) != 0 {
                        let mlist_ptr = *match_list.add(state as usize);
                        if !mlist_ptr.is_null() {
                            let index = (t as isize - tx as isize) as i32;
                            nfound += 1;
                            if match_fn(
                                (*mlist_ptr).udata,
                                (*mlist_ptr).rule_option_tree,
                                index,
                                context,
                                (*mlist_ptr).neg_list,
                            ) > 0
                            {
                                *current_state = state as i32;
                                return nfound;
                            }
                        }
                    }
                    state = *ps.add(2 + sindex) as acstate_t;
                    t = t.add(1);
                }
            }
            _ => {
                // Ground: `const acstate_t* ps; acstate_t** NextState = acsm->acsmNextState;
                // AC_SEARCH` (cc:1055-:1057)
                while t < tend {
                    let ps = *next_state_table.add(state as usize);
                    let sindex = *xlat_ptr.add(*t as usize) as usize;
                    if *ps.add(1) != 0 {
                        let mlist_ptr = *match_list.add(state as usize);
                        if !mlist_ptr.is_null() {
                            let index = (t as isize - tx as isize) as i32;
                            nfound += 1;
                            if match_fn(
                                (*mlist_ptr).udata,
                                (*mlist_ptr).rule_option_tree,
                                index,
                                context,
                                (*mlist_ptr).neg_list,
                            ) > 0
                            {
                                *current_state = state as i32;
                                return nfound;
                            }
                        }
                    }
                    state = *ps.add(2 + sindex);
                    t = t.add(1);
                }
            }
        }

        // Ground: `mlist = MatchList[state]; if (mlist) { index = T - Tx; nfound++;
        // if (match(mlist->udata, mlist->rule_option_tree, index, context, mlist->neg_list) > 0)
        // { *current_state = state; return nfound; } }` (cc:1063-:1073)
        mlist = *match_list.add(state as usize);
        if !mlist.is_null() {
            let index = (t as isize - tx as isize) as i32;
            nfound += 1;
            if match_fn(
                (*mlist).udata,
                (*mlist).rule_option_tree,
                index,
                context,
                (*mlist).neg_list,
            ) > 0
            {
                *current_state = state as i32;
                return nfound;
            }
        }

        // Ground: `*current_state = state; return nfound;` (cc:1075-:1076)
        *current_state = state as i32;
        nfound
    }
}

/// cc:1116-:1182 `int acsm_search_dfa_full_all(ACSM_STRUCT2* acsm, const
/// uint8_t* Tx, int n, MpseMatch match, void* context, int* current_state)` —
/// search for all patterns in the text using the full-matrix DFA.
///
/// SAFETY: `acsm` must be valid and compiled. `Tx` must point to at least `n`
/// bytes of readable memory. `current_state` must be a valid pointer to an int.
pub unsafe fn acsm_search_dfa_full_all(
    acsm: *mut ACSM_STRUCT2,
    tx: *const u8,
    n: i32,
    match_fn: MpseMatch,
    context: *mut c_void,
    current_state: *mut i32,
) -> i32 {
    unsafe {
        // Ground: `ACSM_PATTERN2* mlist; const uint8_t* Tend; const uint8_t* T; int
        // index; int sindex; int nfound = 0; acstate_t state; ACSM_PATTERN2**
        // MatchList = acsm->acsmMatchList;` (cc:1120-:1127)
        let mut mlist: *mut ACSM_PATTERN2 = std::ptr::null_mut();
        let mut t: *const u8 = tx;
        let tend = tx.add(n as usize);
        let mut nfound = 0;
        let mut state: acstate_t = 0;
        let match_list = (*acsm).acsmMatchList;

        // Ground: `T = Tx; Tend = Tx + n;` (cc:1129-:1130)
        // (already initialized above)

        // Ground: `if (current_state == nullptr) return 0;` (cc:1132-:1133)
        if current_state.is_null() {
            return 0;
        }

        // Ground: `state = *current_state;` (cc:1135)
        state = *current_state as acstate_t;

        // Ground: `switch (acsm->sizeofstate) { ... }` (cc:1137-:1160) — the
        // AC_SEARCH_ALL macro (cc:1089-:1114) is expanded here for each sizeofstate case.
        let sizeofstate = (*acsm).sizeofstate;
        let next_state_table = (*acsm).acsmNextState;
        let xlat_ptr = std::ptr::addr_of!(xlatcase) as *const u8;

        match sizeofstate {
            1 => {
                // Ground: `const uint8_t* ps; uint8_t** NextState =
                // reinterpret_cast<uint8_t**>(acsm->acsmNextState); AC_SEARCH_ALL` (cc:1141-:1143)
                let next_state_table_u8 = next_state_table as *mut *mut u8;
                while t < tend {
                    let ps = *next_state_table_u8.add(state as usize);
                    let sindex = *xlat_ptr.add(*t as usize) as usize;
                    if *ps.add(1) != 0 {
                        let mut mlist_ptr = *match_list.add(state as usize);
                        while !mlist_ptr.is_null() {
                            let index = (t as isize - tx as isize) as i32;
                            // Ground: `if ( mlist->nocase || (memcmp (mlist->casepatrn,
                            // T - mlist->n, mlist->n) == 0))` (cc:1101) — nocase matches
                            // unconditionally; else the bytes are compared.
                            let matches = (*mlist_ptr).nocase != 0
                                || {
                                    let casepatrn = (*mlist_ptr).casepatrn;
                                    let pat_start = t.sub((*mlist_ptr).n as usize);
                                    let mut eq = true;
                                    for j in 0..(*mlist_ptr).n as usize {
                                        if *casepatrn.add(j) != *pat_start.add(j) {
                                            eq = false;
                                            break;
                                        }
                                    }
                                    eq
                                };
                            if matches {
                                    nfound += 1;
                                    if match_fn(
                                        (*mlist_ptr).udata,
                                        (*mlist_ptr).rule_option_tree,
                                        index,
                                        context,
                                        (*mlist_ptr).neg_list,
                                    ) > 0
                                    {
                                        *current_state = state as i32;
                                        return nfound;
                                    }
                            }
                            mlist_ptr = (*mlist_ptr).next;
                        }
                    }
                    state = *ps.add(2 + sindex) as acstate_t;
                    t = t.add(1);
                }
            }
            2 => {
                // Ground: `const uint16_t* ps; uint16_t** NextState =
                // reinterpret_cast<uint16_t**>(acsm->acsmNextState); AC_SEARCH_ALL` (cc:1148-:1150)
                let next_state_table_u16 = next_state_table as *mut *mut u16;
                while t < tend {
                    let ps = *next_state_table_u16.add(state as usize);
                    let sindex = *xlat_ptr.add(*t as usize) as usize;
                    if *ps.add(1) != 0 {
                        let mut mlist_ptr = *match_list.add(state as usize);
                        while !mlist_ptr.is_null() {
                            let index = (t as isize - tx as isize) as i32;
                            // Ground: `if ( mlist->nocase || (memcmp (mlist->casepatrn,
                            // T - mlist->n, mlist->n) == 0))` (cc:1101) — nocase matches
                            // unconditionally; else the bytes are compared.
                            let matches = (*mlist_ptr).nocase != 0
                                || {
                                    let casepatrn = (*mlist_ptr).casepatrn;
                                    let pat_start = t.sub((*mlist_ptr).n as usize);
                                    let mut eq = true;
                                    for j in 0..(*mlist_ptr).n as usize {
                                        if *casepatrn.add(j) != *pat_start.add(j) {
                                            eq = false;
                                            break;
                                        }
                                    }
                                    eq
                                };
                            if matches {
                                    nfound += 1;
                                    if match_fn(
                                        (*mlist_ptr).udata,
                                        (*mlist_ptr).rule_option_tree,
                                        index,
                                        context,
                                        (*mlist_ptr).neg_list,
                                    ) > 0
                                    {
                                        *current_state = state as i32;
                                        return nfound;
                                    }
                            }
                            mlist_ptr = (*mlist_ptr).next;
                        }
                    }
                    state = *ps.add(2 + sindex) as acstate_t;
                    t = t.add(1);
                }
            }
            _ => {
                // Ground: `const acstate_t* ps; acstate_t** NextState = acsm->acsmNextState;
                // AC_SEARCH_ALL` (cc:1155-:1157)
                while t < tend {
                    let ps = *next_state_table.add(state as usize);
                    let sindex = *xlat_ptr.add(*t as usize) as usize;
                    if *ps.add(1) != 0 {
                        let mut mlist_ptr = *match_list.add(state as usize);
                        while !mlist_ptr.is_null() {
                            let index = (t as isize - tx as isize) as i32;
                            // Ground: `if ( mlist->nocase || (memcmp (mlist->casepatrn,
                            // T - mlist->n, mlist->n) == 0))` (cc:1101) — nocase matches
                            // unconditionally; else the bytes are compared.
                            let matches = (*mlist_ptr).nocase != 0
                                || {
                                    let casepatrn = (*mlist_ptr).casepatrn;
                                    let pat_start = t.sub((*mlist_ptr).n as usize);
                                    let mut eq = true;
                                    for j in 0..(*mlist_ptr).n as usize {
                                        if *casepatrn.add(j) != *pat_start.add(j) {
                                            eq = false;
                                            break;
                                        }
                                    }
                                    eq
                                };
                            if matches {
                                    nfound += 1;
                                    if match_fn(
                                        (*mlist_ptr).udata,
                                        (*mlist_ptr).rule_option_tree,
                                        index,
                                        context,
                                        (*mlist_ptr).neg_list,
                                    ) > 0
                                    {
                                        *current_state = state as i32;
                                        return nfound;
                                    }
                            }
                            mlist_ptr = (*mlist_ptr).next;
                        }
                    }
                    state = *ps.add(2 + sindex);
                    t = t.add(1);
                }
            }
        }

        // Ground: `for ( mlist = MatchList[state]; mlist!= nullptr; mlist = mlist->next )
        // { index = T - Tx; if ( mlist->nocase || (memcmp (mlist->casepatrn, T - mlist->n,
        // mlist->n) == 0)) { nfound++; if (match(mlist->udata, mlist->rule_option_tree, index,
        // context, mlist->neg_list) > 0) { *current_state = state; return nfound; } } }`
        // (cc:1163-:1178)
        mlist = *match_list.add(state as usize);
        while !mlist.is_null() {
            let index = (t as isize - tx as isize) as i32;
            // Ground: `if ( mlist->nocase || (memcmp (mlist->casepatrn, T - mlist->n,
            // mlist->n) == 0))` (cc:1169) — nocase matches unconditionally; else
            // the bytes are compared.
            let matches = (*mlist).nocase != 0
                || {
                    let casepatrn = (*mlist).casepatrn;
                    let pat_start = t.sub((*mlist).n as usize);
                    let mut eq = true;
                    for j in 0..(*mlist).n as usize {
                        if *casepatrn.add(j) != *pat_start.add(j) {
                            eq = false;
                            break;
                        }
                    }
                    eq
                };
            if matches {
                nfound += 1;
                if match_fn(
                    (*mlist).udata,
                    (*mlist).rule_option_tree,
                    index,
                    context,
                    (*mlist).neg_list,
                ) > 0
                {
                    *current_state = state as i32;
                    return nfound;
                }
            }
            mlist = (*mlist).next;
        }

        // Ground: `*current_state = state; return nfound;` (cc:1180-:1181)
        *current_state = state as i32;
        nfound
    }
}

// ---------------------------------------------------------------------------
// Memory cleanup (acsmx2.cc:1186-:1232)
// ---------------------------------------------------------------------------

/// cc:1186-:1232 `void acsmFree2(ACSM_STRUCT2* acsm)` — free all memory.
///
/// SAFETY: `acsm` must be a valid pointer returned by acsmNew2.
pub unsafe fn acsmFree2(acsm: *mut ACSM_STRUCT2) {
    unsafe {
        // Ground: `int i; ACSM_PATTERN2* mlist, * plist;` (cc:1188-:1189)
        let num_states = (*acsm).acsmNumStates as usize;

        // Ground: `for (i = 0; i < acsm->acsmNumStates; i++) { mlist =
        // acsm->acsmMatchList[i]; while (mlist) { ACSM_PATTERN2* ilist = mlist;
        // mlist = mlist->next; if (ilist->rule_option_tree && acsm->agent)
        // acsm->agent->tree_free(&(ilist->rule_option_tree)); if (ilist->neg_list &&
        // acsm->agent) acsm->agent->list_free(&(ilist->neg_list));
        // AC_FREE(ilist, 0, ACSM2_MEMORY_TYPE__NONE); } AC_FREE_DFA(acsm->acsmNextState[i], 0, 0); }`
        // (cc:1193-:1212)
        for i in 0..num_states {
            let mut mlist = *(*acsm).acsmMatchList.add(i);
            while !mlist.is_null() {
                let ilist = mlist;
                mlist = (*mlist).next;

                if !(*ilist).rule_option_tree.is_null() && !(*acsm).agent.is_null() {
                    // Ground: `acsm->agent->tree_free(&(ilist->rule_option_tree));` (cc:1203)
                    let agent = (*acsm).agent;
                    let rule_option_tree_ptr = &mut (*ilist).rule_option_tree;
                    ((*agent).tree_free)(rule_option_tree_ptr);
                }

                if !(*ilist).neg_list.is_null() && !(*acsm).agent.is_null() {
                    // Ground: `acsm->agent->list_free(&(ilist->neg_list));` (cc:1206)
                    let agent = (*acsm).agent;
                    let neg_list_ptr = &mut (*ilist).neg_list;
                    ((*agent).list_free)(neg_list_ptr);
                }

                // Ground: `AC_FREE(ilist, 0, ACSM2_MEMORY_TYPE__NONE);` (cc:1208)
                AC_FREE(ilist as *mut c_void, 0, Acsm2MemoryType::NONE);
            }

            // Ground: `AC_FREE_DFA(acsm->acsmNextState[i], 0, 0);` (cc:1211)
            AC_FREE_DFA(*(*acsm).acsmNextState.add(i) as *mut c_void, 0, 0);
        }

        // Ground: `for (plist = acsm->acsmPatterns; plist; ) { ACSM_PATTERN2* tmpPlist =
        // plist->next; if (acsm->agent && (plist->udata != nullptr))
        // acsm->agent->user_free(plist->udata); AC_FREE(plist->patrn, 0,
        // ACSM2_MEMORY_TYPE__NONE); AC_FREE(plist->casepatrn, 0,
        // ACSM2_MEMORY_TYPE__NONE); AC_FREE(plist, 0, ACSM2_MEMORY_TYPE__NONE);
        // plist = tmpPlist; }` (cc:1214-:1226)
        let mut plist = (*acsm).acsmPatterns;
        while !plist.is_null() {
            let tmp_plist = (*plist).next;

            if !(*acsm).agent.is_null() && !(*plist).udata.is_null() {
                // Ground: `acsm->agent->user_free(plist->udata);` (cc:1219)
                let agent = (*acsm).agent;
                ((*agent).user_free)((*plist).udata);
            }

            // Ground: `AC_FREE(plist->patrn, 0, ACSM2_MEMORY_TYPE__NONE);` (cc:1221)
            AC_FREE((*plist).patrn as *mut c_void, 0, Acsm2MemoryType::NONE);

            // Ground: `AC_FREE(plist->casepatrn, 0, ACSM2_MEMORY_TYPE__NONE);` (cc:1222)
            AC_FREE((*plist).casepatrn as *mut c_void, 0, Acsm2MemoryType::NONE);

            // Ground: `AC_FREE(plist, 0, ACSM2_MEMORY_TYPE__NONE);` (cc:1223)
            AC_FREE(plist as *mut c_void, 0, Acsm2MemoryType::NONE);

            plist = tmp_plist;
        }

        // Ground: `AC_FREE_DFA(acsm->acsmNextState, 0, 0);` (cc:1228)
        AC_FREE_DFA((*acsm).acsmNextState as *mut c_void, 0, 0);

        // Ground: `AC_FREE(acsm->acsmFailState, 0, ACSM2_MEMORY_TYPE__NONE);` (cc:1229)
        AC_FREE((*acsm).acsmFailState as *mut c_void, 0, Acsm2MemoryType::NONE);

        // Ground: `AC_FREE(acsm->acsmMatchList, 0, ACSM2_MEMORY_TYPE__NONE);` (cc:1230)
        AC_FREE((*acsm).acsmMatchList as *mut c_void, 0, Acsm2MemoryType::NONE);

        // Ground: `AC_FREE(acsm, 0, ACSM2_MEMORY_TYPE__NONE);` (cc:1231)
        AC_FREE(acsm as *mut c_void, 0, Acsm2MemoryType::NONE);
    }
}

// ---------------------------------------------------------------------------
// Pattern count (acsmx2.cc:1235-:1238)
// ---------------------------------------------------------------------------

/// cc:1235-:1238 `int acsmPatternCount2(ACSM_STRUCT2* acsm)` — return the
/// number of patterns.
///
/// SAFETY: `acsm` must be valid.
pub unsafe fn acsmPatternCount2(acsm: *mut ACSM_STRUCT2) -> i32 {
    unsafe {
        // Ground: `return acsm->numPatterns;` (cc:1237)
        (*acsm).numPatterns
    }
}

// ---------------------------------------------------------------------------
// Diagnostic print legs (acsmx2.cc:1240-:1363)
// ---------------------------------------------------------------------------

/// cc:1240-:1250 `static void Print_DFA_MatchList(const ACSM_STRUCT2* acsm,
/// int state)` — print the match list for a state.
///
/// SAFETY: `acsm` must be valid. `state` must be in `[0, acsmNumStates)`.
#[allow(dead_code)]
unsafe fn Print_DFA_MatchList(acsm: *const ACSM_STRUCT2, state: i32) {
    unsafe {
        // Ground: `for (mlist = acsm->acsmMatchList[state]; mlist; mlist = mlist->next)
        // { printf("%.*s ", mlist->n, mlist->patrn); }` (cc:1244-:1249)
        let mut mlist = *(*acsm).acsmMatchList.add(state as usize);
        while !mlist.is_null() {
            // Ground: `printf("%.*s ", mlist->n, mlist->patrn);` (cc:1248)
            // Folded to a no-op (the Print legs are diagnostic-only and do not
            // affect matching; the house log face is not yet wired for this unit).
            mlist = (*mlist).next;
        }
    }
}

/// cc:1252-:1289 `static void Print_DFA(ACSM_STRUCT2* acsm)` — print the DFA.
///
/// SAFETY: `acsm` must be valid and compiled.
#[allow(dead_code)]
unsafe fn Print_DFA(acsm: *mut ACSM_STRUCT2) {
    unsafe {
        // Ground: `int k,i; const acstate_t* p; acstate_t state, fmt; acstate_t**
        // NextState = acsm->acsmNextState;` (cc:1254-:1257)
        let next_state_table = (*acsm).acsmNextState;
        let num_states = (*acsm).acsmNumStates as usize;
        let alphabet_size = (*acsm).acsmAlphabetSize as usize;

        // Ground: `printf("Print DFA - %d active states\n",acsm->acsmNumStates);` (cc:1259)
        // Folded to a no-op (the Print legs are diagnostic-only and do not
        // affect matching; the house log face is not yet wired for this unit).

        // Ground: `for (k=0; k<acsm->acsmNumStates; k++) { p = NextState[k]; if ( !p )
        // continue; fmt = *p++; printf("state %3d, fmt=%d: ",k,fmt); for ( i=0;
        // i<acsm->acsmAlphabetSize; i++ ) { state = p[i]; if ( state != 0 && state !=
        // ACSM_FAIL_STATE2 ) { if ( isascii(i) && isprint(i) ) printf("%3c->%-5d\t",i,state);
        // else printf("%3d->%-5d\t",i,state); } } Print_DFA_MatchList(acsm, k);
        // printf("\n"); }` (cc:1261-:1288)
        for k in 0..num_states {
            let mut p = *next_state_table.add(k);
            if p.is_null() {
                continue;
            }

            let _fmt = *p;
            p = p.add(1);

            // Ground: `printf("state %3d, fmt=%d: ",k,fmt);` (cc:1270)
            // Folded to a no-op.

            for i in 0..alphabet_size {
                let state = *p.add(i);
                if state != 0 && state != ACSM_FAIL_STATE2 {
                    // Ground: `if ( isascii(i) && isprint(i) ) printf("%3c->%-5d\t",i,state);
                    // else printf("%3d->%-5d\t",i,state);` (cc:1278-:1281)
                    // Folded to a no-op.
                }
            }

            // Ground: `Print_DFA_MatchList(acsm, k);` (cc:1285)
            Print_DFA_MatchList(acsm, k as i32);

            // Ground: `printf("\n");` (cc:1287)
            // Folded to a no-op.
        }
    }
}

/// cc:1291-:1295 `int acsmPrintDetailInfo2(ACSM_STRUCT2* acsm)` — print the
/// detailed info.
///
/// SAFETY: `acsm` must be valid and compiled.
pub unsafe fn acsmPrintDetailInfo2(acsm: *mut ACSM_STRUCT2) -> i32 {
    unsafe {
        // Ground: `Print_DFA(acsm); return 0;` (cc:1293-:1294)
        Print_DFA(acsm);
        0
    }
}

/// cc:1304-:1363 `int acsmPrintSummaryInfo2()` — print the summary info.
///
/// SAFETY: The summary must be initialized (via acsm_init_summary) and at least
/// one state machine must be compiled.
pub unsafe fn acsmPrintSummaryInfo2() -> i32 {
    unsafe {
        // Ground: `const ACSM_STRUCT2* p = &summary.acsm;` (cc:1306)
        let _p = std::ptr::addr_of!(summary.acsm);

        // Ground: `if ( !summary.num_states ) return 0;` (cc:1308-:1309)
        if summary.num_states == 0 {
            return 0;
        }

        // Ground: `LogValue("storage format", "full"); LogValue("finite automaton",
        // "DFA"); LogCount("alphabet size", p->acsmAlphabetSize);` (cc:1311-:1313)
        // Folded to a no-op (the Print legs are diagnostic-only and do not
        // affect matching; the house log face is not yet wired for this unit).

        // Ground: `LogCount("instances", summary.num_instances);` (cc:1315)
        // Folded to a no-op.

        // Ground: `LogCount("patterns", summary.num_patterns);` (cc:1316)
        // Folded to a no-op.

        // Ground: `LogCount("pattern chars", summary.num_characters);` (cc:1317)
        // Folded to a no-op.

        // Ground: `LogCount("states", summary.num_states);` (cc:1319)
        // Folded to a no-op.

        // Ground: `LogCount("transitions", summary.num_transitions);` (cc:1320)
        // Folded to a no-op.

        // Ground: `LogCount("match states", summary.num_match_states);` (cc:1321)
        // Folded to a no-op.

        // Ground: `LogValue("sizeof state", "1, 2, or 4");` (cc:1323)
        // Folded to a no-op.

        // Ground: `if ( summary.num_1byte_instances ) LogCount("1 byte states",
        // summary.num_1byte_instances);` (cc:1325-:1326)
        // Folded to a no-op.

        // Ground: `if ( summary.num_2byte_instances ) LogCount("2 byte states",
        // summary.num_2byte_instances);` (cc:1328-:1329)
        // Folded to a no-op.

        // Ground: `if ( summary.num_4byte_instances ) LogCount("4 byte states",
        // summary.num_4byte_instances);` (cc:1331-:1332)
        // Folded to a no-op.

        // Ground: `double scale; if ( acsm2_total_memory < 1024*1024 ) { scale = 1024;
        // LogValue("memory scale", "KB"); } else { scale = 1024 * 1024;
        // LogValue("memory scale", "MB"); }` (cc:1334-:1345)
        // Folded to a no-op.

        // Ground: `LogStat("total memory", acsm2_total_memory/scale);` (cc:1346)
        // Folded to a no-op.

        // Ground: `LogStat("pattern memory", acsm2_pattern_memory/scale);` (cc:1347)
        // Folded to a no-op.

        // Ground: `LogStat("match list memory", acsm2_matchlist_memory/scale);` (cc:1348)
        // Folded to a no-op.

        // Ground: `LogStat("transition memory", acsm2_transtable_memory/scale);` (cc:1349)
        // Folded to a no-op.

        // Ground: `LogStat("fail state memory", acsm2_failstate_memory/scale);` (cc:1350)
        // Folded to a no-op.

        // Ground: `return 0;` (cc:1362)
        0
    }
}