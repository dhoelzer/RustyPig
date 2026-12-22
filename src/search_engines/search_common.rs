//! `search_engines/search_common.h` (42 L, 1467 B, md5
//! `410237affca2a7c7a43c4726bbcdfbb9`) -> the MpseAgent function-pointer
//! vtable + the MpseMatch typedef.
//!
//! GROUND: `/opt/data/snort3-src/src/search_engines/search_common.h`
//!   - :27-:35  `struct MpseAgent { int (*build_tree)(SnortConfig*, void*,
//!              void**); int (*negate_list)(void*, void**); void
//!              (*user_free)(void*); void (*tree_free)(void**); void
//!              (*list_free)(void**); }` — the five fn-pointer slots.
//!   - :39      `typedef int (*MpseMatch)(void* user, void* tree, int
//!              index, void* context, void* list);` — the Mpse/SearchTool
//!              match callback (:37 comment: "interface to Mpse and
//!              SearchTool").
//!
//! LAWS RIDDEN (house):
//! - RAW C FACE. The ground vtable is a plain C fn-pointer aggregate
//!   (`int (*)(...)`), NOT a Rust trait object. It lands as a plain
//!   `struct` of `fn(...)` pointers — the `fp_create.rs:352-371`
//!   `MpseAgentFace` fn-record precedent — with the EXACT C arity/order.
//! - `void*` -> `*mut std::os::raw::c_void` (the house C-void convention,
//!   91 import sites repo-wide; `c_int` for the two `int` returns and the
//!   MpseMatch `index`). `SnortConfig*` -> `*mut SnortConfig` (the ground
//!   forward-declares `snort::SnortConfig` at :24; the landed home is
//!   `crate::main::snort_configp::SnortConfig`, the fp_create.rs:147 cite).
//! - ONE-HOME. `fp_detect.rs:1172 MpseMatchFn` is a DIFFERENT signature
//!   (the handle-threaded D13 fold, cited :1168-:1177) — NOT the raw C
//!   `MpseMatch`. The raw typedef is genuinely un-landed (the
//!   `mpse_batch.rs:13` `// struct MpseMatch; // un-landed` seam), so THIS
//!   module is its home; the two never fork each other.
//! - The stub's fabricated `SearchCommon` name has ZERO ground basis
//!   (measured: no `.rs` reference outside this file/mod.rs) and is
//!   REPLACED by the ground names `MpseAgent` + `MpseMatch`.
//!
//! DEVIATION (cited, never silently weakened): the C aggregate is a
//! STRUCT OF FUNCTION POINTERS, which in Rust is a plain `struct` of
//! `fn` items. Calling a `fn` field is `(self.field)(args...)` — no
//! `self`, no deref — because a bare fn pointer carries no receiver. The
//! C call `agent->build_tree(sc, id, &tree)` (acsmx2.cc:870/:878,
//! hyperscan.cc:327/:329, bnfa_search.cc:379/:387) maps to
//! `(agent.build_tree)(sc, id, tree)`. The five slots keep the EXACT C
//! arity and order; nothing is folded or re-typed.

use std::os::raw::{c_int, c_void};

use crate::main::snort_configp::SnortConfig;

/// search_common.h :29 — `int (*build_tree)(snort::SnortConfig*, void* id,
/// void** tree)`. The C call sites pass `sc` (a `SnortConfig*`), a
/// `void* id` (the pattern userdata), and a `void** tree` out-param
/// (acsmx2.cc:870/:878, hyperscan.cc:327/:329, bnfa_search.cc:379/:387).
/// `SnortConfig*` -> `*mut SnortConfig` (the ground :24 forward-declares
/// `snort::SnortConfig`; the landed home is snort_configp::SnortConfig).
pub type BuildTreeFn = unsafe extern "C" fn(*mut SnortConfig, *mut c_void, *mut *mut c_void) -> c_int;

/// search_common.h :30 — `int (*negate_list)(void* id, void** list)`.
/// The call sites pass the pattern userdata + a `void**` out-param
/// (acsmx2.cc:866, hyperscan.cc:325, bnfa_search.cc:375).
pub type NegateListFn = unsafe extern "C" fn(*mut c_void, *mut *mut c_void) -> c_int;

/// search_common.h :32 — `void (*user_free)(void*)`. The call sites pass
/// the pattern userdata to release (acsmx2.cc:1219, bnfa_search.cc:1261,
/// hyperscan.cc user_dtor).
pub type UserFreeFn = unsafe extern "C" fn(*mut c_void);

/// search_common.h :33 — `void (*tree_free)(void**)`. Takes the address of
/// the tree slot so the callee can null it (acsmx2.cc:1203,
/// bnfa_search.cc:1228).
pub type TreeFreeFn = unsafe extern "C" fn(*mut *mut c_void);

/// search_common.h :34 — `void (*list_free)(void**)`. Takes the address of
/// the list slot so the callee can null it (acsmx2.cc:1206,
/// bnfa_search.cc:1233).
pub type ListFreeFn = unsafe extern "C" fn(*mut *mut c_void);

/// search_common.h :27-:35 — `struct MpseAgent`: the five fn-pointer slots,
/// in the EXACT C declaration order. A plain C fn-pointer aggregate lands
/// as a plain `struct` of `fn` items (the fp_create.rs:366-371
/// `MpseAgentFace` fn-record precedent). NOT a trait object: the ground
/// face is `int (*)(...)`, so a field is invoked `(agent.field)(args...)`.
#[derive(Clone, Copy, Debug)]
pub struct MpseAgent {
    /// :29 `int (*build_tree)(snort::SnortConfig*, void* id, void** tree)`
    pub build_tree: BuildTreeFn,
    /// :30 `int (*negate_list)(void* id, void** list)`
    pub negate_list: NegateListFn,
    /// :32 `void (*user_free)(void*)`
    pub user_free: UserFreeFn,
    /// :33 `void (*tree_free)(void**)`
    pub tree_free: TreeFreeFn,
    /// :34 `void (*list_free)(void**)`
    pub list_free: ListFreeFn,
}

/// search_common.h :39 — `typedef int (*MpseMatch)(void* user, void* tree,
/// int index, void* context, void* list)`. The Mpse/SearchTool match
/// callback (:37 comment: "interface to Mpse and SearchTool"). The raw C
/// signature — the handle-threaded D13 fold at `fp_detect.rs:1172
/// MpseMatchFn` is a DIFFERENT signature (cited fp_detect.rs:1168-:1177),
/// never a fork of this raw face (the mpse_batch.rs:13 un-landed seam).
pub type MpseMatch =
    unsafe extern "C" fn(*mut c_void, *mut c_void, c_int, *mut c_void, *mut c_void) -> c_int;