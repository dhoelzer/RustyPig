//! U89-item-1 — port of snort3 `sfrt/sfrt.h` (87 L / 2,256 B / md5
//! `07ab472440aefac9cf14685e3119b664`).
//!
//! Ground: `/opt/data/snort3-src/src/sfrt/sfrt.h` (READ-ONLY).
//!
//! The header is pure type/enum data: `word`, `GENERIC`, `MEM_OFFSET`,
//! `struct tuple_t`, `enum types`, `enum return_codes`, and the anonymous
//! `RT_FAVOR_*` enum. The ground header carries ZERO CppUTest TEST_CASEs
//! (grep -c over the ground file returns 0); the behavioral spec lives in
//! sfrt_flat.cc (ported in sfrt_flat.rs) and the twin
//! tests/sfrt_flat_parity_test.rs MECHANICALLY RE-PARSES every enum's
//! discriminants out of the ground text (TWIN-FROM-GROUND law; the js_enum
//! parse_enum_discriminants precedent) — never hand-computed.
//!
//! Deviations (ALL structurally forced):
//! (a) h:33 `typedef unsigned long word;` — machine-dependent by the
//!     ground's own comment ("A word must be 32 bits long!" is the ground's
//!     aspiration text; the typedef is `unsigned long`). On the LP64 Linux
//!     target `unsigned long` is 64 bits, so the port rides `pub type Word =
//!     u64;` (the host-true reading). The ground comment's "32 bits" is
//!     cited in the twin's mechanical re-parse of the typedef line.
//! (b) h:35 `typedef void* GENERIC;` — "To be replaced with a pointer to a
//!     policy". The Rust landing models GENERIC as a segment OFFSET seat
//!     (`pub type Generic = MemOffset;`, 0 = null) instead of a raw void*:
//!     the flat segment memory is offset-based by design (sfrt_flat.h:27-30),
//!     and a raw `*mut c_void` would be un-Miri-able through the offset
//!     model. Cite-only deviation; sfrt_flat_lookup returns
//!     `Option<MemOffset>` (None = nullptr).
//! (c) h:36 `using MEM_OFFSET = uint32_t;` — rides `pub type MemOffset =
//!     u32;` verbatim.
//! (d) h:38-42 `struct tuple_t { word index; word length; }` — rides
//!     `pub struct TupleT` with the C field names verbatim.
//! (e) h:44-64 `enum types` — the h:46-60 `#if 0` block (DIR_24_8 ...
//!     DIR_16x8) is DISABLED ground code (the ground's own comment:
//!     "supporting code for these types ... is disabled since it is not
//!     used"). The port rides only the live enumerators DIR_8x16 = 0,
//!     IPv4 = 1, IPv6 = 2 (the C sequential-ordinal semantics resolved to
//!     pinned ordinals — the house enum-ordinal law). C variant names
//!     VERBATIM (the naming-landmine law, the js_enum precedent).
//! (f) h:66-75 `enum return_codes` — RT_SUCCESS = 0 .. RT_REMOVE_FAILURE = 6,
//!     C sequential ordinals pinned verbatim.
//! (g) h:77-84 ANONYMOUS `enum { RT_FAVOR_ALL }` with the h:79-82 `#if 0`
//!     block (RT_FAVOR_TIME, RT_FAVOR_SPECIFIC) disabled — rides
//!     `pub const RT_FAVOR_ALL: i32 = 0;` (the house enum-constant
//!     convention for anonymous enums, the js_enum TRACE_* precedent).

#![allow(non_camel_case_types)] // ground-faithful C enum variant names preserved

/// h:33 `typedef unsigned long word;` — "A 32-bit word is used to hold the
/// bit patterns of the addresses." LP64 host-true width (deviation (a)).
pub type Word = u64;

/// h:35 `typedef void* GENERIC;` — modeled as a segment offset seat
/// (deviation (b)); 0 = null.
pub type Generic = MemOffset;

/// h:36 `using MEM_OFFSET = uint32_t;`
pub type MemOffset = u32;

/// h:38-42 `struct tuple_t { word index; word length; };`
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct tuple_t {
    pub index: Word,
    pub length: Word,
}

/// h:44-64 `enum types` — live enumerators only; the `#if 0` block
/// (DIR_24_8 .. DIR_16x8, h:46-60) is disabled ground code (deviation (e)).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum types {
    DIR_8x16 = 0,
    IPv4 = 1,
    IPv6 = 2,
}

/// h:66-75 `enum return_codes` — C sequential ordinals pinned verbatim
/// (deviation (f)).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum return_codes {
    RT_SUCCESS = 0,
    RT_INSERT_FAILURE = 1,
    RT_POLICY_TABLE_EXCEEDED = 2,
    DIR_INSERT_FAILURE = 3,
    DIR_LOOKUP_FAILURE = 4,
    MEM_ALLOC_FAILURE = 5,
    RT_REMOVE_FAILURE = 6,
}

/// h:77-84 anonymous `enum { RT_FAVOR_ALL };` — the h:79-82 `#if 0` block
/// (RT_FAVOR_TIME, RT_FAVOR_SPECIFIC) is disabled ground code; RT_FAVOR_ALL
/// is the first (only) live enumerator, ordinal 0 (deviation (g)).
pub const RT_FAVOR_ALL: i32 = 0;