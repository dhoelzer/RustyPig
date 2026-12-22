#![allow(non_camel_case_types)]  // ground-faithful C enum variant names preserved
//! Row 86 — port of snort3 `js_norm/js_enum.h` (67 L / 2,033 B, md5
//! `8c1ad144b0d07ca0220a8afea4eb1eca`) — the JS-normalizer enum-constants
//! foundation header. C names VERBATIM (the naming-landmine law, the
//! http_enum.rs precedent): every enumerator of every enum rides its C
//! name + C ordinal value exactly; the C implicit enumeration (no explicit
//! `=`) is resolved to the pinned ordinal (the house enum-ordinal law).
//!
//! Ground test: NONE dedicated for js_enum.h itself. The behavioral spec
//! lives in `js_norm/test/jsn_test.cc`: `REQUIRE(EventSid::EVENT__MAX_VALUE
//! == 10)` (:301) + the event-sid drive legs (`require(ievent->sid ==
//! EventSid::EVENT_*)` :89/:98/:110/:119/:133/:150/:178/:201/:256/:273).
//! The twin tests/js_enum_parity_test.rs MECHANICALLY RE-PARSES every
//! enum's discriminants out of the ground text (never hand-computed) and
//! DRIVES the ported faces through the ground REQUIRE legs.
//!
//! Deviations (ALL structurally forced):
//! - The h:30-:36 ANONYMOUS `enum { TRACE_PROC = 0, TRACE_DUMP,
//!   TRACE_PDF_PROC, TRACE_PDF_DUMP };` rides `pub const TRACE_*: i32`
//!   seats (the house enum-constant convention for anonymous enums, the
//!   http_common.rs:50-:51 TRACE_COMPRESS precedent). The C enumerators
//!   are namespace-scope (`jsn::TRACE_PROC`); the Rust consts ride the
//!   js_enum module namespace.
//! - The h:39-:45 `enum PEG_COUNT` + h:48-:61 `enum EventSid` ride
//!   `#[repr(i32)]`-typed Rust enums with explicit C ordinal values (the
//!   house enum-ordinal law, the http_enum.rs PEG_COUNT/EventSid
//!   precedent). The C `enum EventSid` first enumerator is `EVENT__NONE
//!   = -1` (a NEGATIVE ordinal) — i32 is the house width and carries it.
//! - The h:28 `static constexpr unsigned js_gid = 154;` rides
//!   `pub const JS_GID: u32 = 154;` (the `unsigned` width; the house
//!   enum-constant convention). NOTE: js_norm_module.rs ALSO declares a
//!   `JS_GID`/`PEG_COUNT_MAX` const (its pre-existing module-local copies);
//!   THIS module is the canonical js_enum.h home — the module's copies are
//!   now RE-EXPORTED from here (single source of truth; no duplicate value).
//! - The h:65 `using JSEvents = EventGen<jsn::EVENT__MAX_VALUE,
//!   jsn::EVENT__NONE, jsn::js_gid>;` rides `pub type JSEvents =
//!   EventGen<10, -1, 154>;` over the landed `helpers/event_gen.rs` seat
//!   (the const-generic EventGen; the EVENT_MAX/EVENT_NONE/GID template
//!   params ride the js_enum faces as const args).

use crate::helpers::event_gen::EventGen;

// ---------------------------------------------------------------------------
// h:28 namespace-scope constant
// ---------------------------------------------------------------------------

/// h:28 `static constexpr unsigned js_gid = 154;` — the JS-normalizer GID.
/// The `unsigned` width rides `u32` (the house width law).
pub const JS_GID: u32 = 154;

// ---------------------------------------------------------------------------
// h:30-:36 anonymous enum { TRACE_* }
// ---------------------------------------------------------------------------

/// h:30-:36 ANONYMOUS `enum { TRACE_PROC = 0, ... }`. The C enumerators
/// are namespace-scope (`jsn::TRACE_PROC`). The trace-option faces ride
/// the module's `get_trace_options()` table (js_norm_module.cc:105-:110,
/// which indexes these constants). Anonymous enums ride `pub const` seats
/// (the house enum-constant convention, the http_common.rs:50-:51
/// TRACE_COMPRESS precedent).
/// h:32 `TRACE_PROC = 0` (anchor)
pub const TRACE_PROC: i32 = 0;
/// h:33 `TRACE_DUMP` (C ordinal 1)
pub const TRACE_DUMP: i32 = 1;
/// h:34 `TRACE_PDF_PROC` (C ordinal 2)
pub const TRACE_PDF_PROC: i32 = 2;
/// h:35 `TRACE_PDF_DUMP` (C ordinal 3)
pub const TRACE_PDF_DUMP: i32 = 3;

// ---------------------------------------------------------------------------
// h:39-:45 enum PEG_COUNT
// ---------------------------------------------------------------------------

/// h:39-:45 C `enum PEG_COUNT`. Peg counts; must remain synchronized with
/// JSNormModule::peg_names[] in js_norm_module.cc (the h:38 comment). C
/// names VERBATIM; C ordinals ride i32 seats (the house enum-ordinal law,
/// the http_enum.rs PEG_COUNT precedent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum PegCount {
    /// h:41 `PEG_BYTES = 0` (anchor)
    PEG_BYTES = 0,
    /// h:42 `PEG_IDENTIFIERS` (C ordinal 1)
    PEG_IDENTIFIERS = 1,
    /// h:43 `PEG_IDENTIFIER_OVERFLOWS` (C ordinal 2)
    PEG_IDENTIFIER_OVERFLOWS = 2,
    /// h:44 `PEG_COUNT_MAX` (C ordinal 3; the table-bound sentinel)
    PEG_COUNT_MAX = 3,
}

// ---------------------------------------------------------------------------
// h:48-:61 enum EventSid
// ---------------------------------------------------------------------------

/// h:48-:61 C `enum EventSid`. JS-normalizer detection event sids; must
/// remain synchronized with JSNormModule::events[] in js_norm_module.cc
/// (the h:47 comment). C names VERBATIM; C ordinals ride i32 seats. NOTE
/// the FIRST enumerator `EVENT__NONE = -1` is a NEGATIVE ordinal (the C
/// "no event" sentinel); i32 carries it (the house width law).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum EventSid {
    /// h:50 `EVENT__NONE = -1` (the "no event" sentinel; anchor, negative)
    EVENT__NONE = -1,
    /// h:51 `EVENT_NEST_UNESCAPE_FUNC = 1` (explicit; 0 is SKIPPED — the
    /// C law does NOT reuse the 0 ordinal)
    EVENT_NEST_UNESCAPE_FUNC = 1,
    /// h:52 `EVENT_MIXED_UNESCAPE_SEQUENCE = 2` (explicit)
    EVENT_MIXED_UNESCAPE_SEQUENCE = 2,
    /// h:53 `EVENT_BAD_TOKEN = 3` (explicit)
    EVENT_BAD_TOKEN = 3,
    /// h:54 `EVENT_OPENING_TAG = 4` (explicit)
    EVENT_OPENING_TAG = 4,
    /// h:55 `EVENT_CLOSING_TAG = 5` (explicit)
    EVENT_CLOSING_TAG = 5,
    /// h:56 `EVENT_IDENTIFIER_OVERFLOW = 6` (explicit)
    EVENT_IDENTIFIER_OVERFLOW = 6,
    /// h:57 `EVENT_BRACKET_NEST_OVERFLOW = 7` (explicit)
    EVENT_BRACKET_NEST_OVERFLOW = 7,
    /// h:58 `EVENT_DATA_LOST = 8` (explicit)
    EVENT_DATA_LOST = 8,
    /// h:59 `EVENT_SCOPE_NEST_OVERFLOW = 9` (explicit)
    EVENT_SCOPE_NEST_OVERFLOW = 9,
    /// h:60 `EVENT__MAX_VALUE` (C ordinal 10; the table-bound sentinel —
    /// the jsn_test.cc:301 `REQUIRE(EventSid::EVENT__MAX_VALUE == 10)` leg)
    EVENT__MAX_VALUE = 10,
}

// ---------------------------------------------------------------------------
// h:65 JSEvents alias
// ---------------------------------------------------------------------------

/// h:65 `using JSEvents = EventGen<jsn::EVENT__MAX_VALUE, jsn::EVENT__NONE,
/// jsn::js_gid>;` — the JS-normalizer event generator over the landed
/// `helpers/event_gen.rs` const-generic seat. The template params ride the
/// js_enum faces as const args: EVENT_MAX = EVENT__MAX_VALUE (10),
/// EVENT_NONE = EVENT__NONE (-1), GID = js_gid (154).
pub type JSEvents = EventGen<10, -1, 154>;
