#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! Row 892 — port of snort3
//! `service_inspectors/http_inspect/http_common.h` (57 L / 2221 B,
//! md5 `a3179a3a0af6213e385dda9e633cb380` @ fe29cbe7403a) — the
//! HTTP common-constants foundation header; C names VERBATIM (the
//! misc9 :461 naming-landmine law): `HttpCommon`, `StatusCode`,
//! `SourceId`, `SectionType`, `is_body`, `HXBodyState`, `TRACE_COMPRESS`.
//! The header is ZERO-dependency (h:23 `#include <cstdint>` only) — the
//! FIRST of the two foundation headers of the `http_inspect/` .cc
//! campaign (the second is row 893 http_enum.h; both ride the row-113
//! perf_pegs.h / row-121 extractor_enums.h / row-125 http_event_ids.h
//! header-only precedents).
//!
//! Ground test: NONE dedicated (the ground http_inspect/test/ carries
//! no http_common test). The twin
//! tests/http_common_parity_test.rs rides the ground-header md5
//! identity + line counts + the enum faces + the is_body face.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 892):
//! - The h:27-:30 `enum StatusCode`, h:33 `enum SourceId`, h:36-:39
//!   `enum SectionType` and h:46-:47 `enum HXBodyState` ride
//!   `#[repr(i32)]`/`#[repr(u8)]`-typed Rust enums with the C ordinal
//!   values pinned (the house enum-ordinal law, the row-121
//!   extractor_enums.rs precedent); the C negative enumerators
//!   (STAT_NO_SOURCE=-16, SEC_DISCARD=-19, ...) ride i32 seats (the C
//!   enum underlying type is implementation-defined int; i32 is the
//!   house width law).
//! - The h:41-:44 `inline bool is_body(SectionType st)` rides
//!   `pub fn is_body(st: SectionType) -> bool` (the C inline face; the
//!   house free-function law).
//! - The h:50-:51 anonymous `enum { TRACE_COMPRESS };` rides
//!   `pub const TRACE_COMPRESS: i32 = 0;` (the house enum-constant
//!   convention, the row-125 http_event_ids.rs precedent).
//! - The row-121 extractor_enums.rs consolidation law: the local
//!   SectionType/VersionId/MethodId seats inside http_inspect_impl.rs
//!   are the SIMPLIFIED placeholders of that row; the canonical
//!   HttpCommon::SectionType / HttpEnums::VersionId / HttpEnums::MethodId
//!   faces land HERE and in row 893 (the canonical home; the
//!   UNLANDED-HOME SEAT LAW cite is discharged for the canonical
//!   SectionType face).

/// C `enum StatusCode` (h:27-:30). Field status codes for when no valid
/// value is present in length or integer value. C names VERBATIM; the
/// C negative/positive ordinals ride i32 seats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum StatusCode {
    /// h:28 `STAT_NO_SOURCE=-16`
    STAT_NO_SOURCE = -16,
    /// h:28 `STAT_NOT_CONFIGURED=-15`
    STAT_NOT_CONFIGURED = -15,
    /// h:28-:29 `STAT_NOT_COMPUTE=-14`
    STAT_NOT_COMPUTE = -14,
    /// h:29 `STAT_PROBLEMATIC=-12`
    STAT_PROBLEMATIC = -12,
    /// h:29 `STAT_NOT_PRESENT=-11`
    STAT_NOT_PRESENT = -11,
    /// h:29 `STAT_EMPTY_STRING=0`
    STAT_EMPTY_STRING = 0,
    /// h:30 `STAT_OTHER=1`
    STAT_OTHER = 1,
}

/// C `enum SourceId` (h:33). Message originator--client or server. C
/// names VERBATIM; the C negative ordinal rides an i32 seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum SourceId {
    /// h:33 `SRC__NOT_COMPUTE=-14`
    SRC__NOT_COMPUTE = -14,
    /// h:33 `SRC_CLIENT=0`
    SRC_CLIENT = 0,
    /// h:33 `SRC_SERVER=1`
    SRC_SERVER = 1,
}

/// C `enum SectionType` (h:36-:39). Type of message section. C names
/// VERBATIM; the C negative ordinals ride i32 seats; the C implicit
/// enumeration (SEC_STATUS following SEC_REQUEST=2) rides the pinned
/// ordinals (SEC_REQUEST=2, SEC_STATUS=3, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum SectionType {
    /// h:36 `SEC_DISCARD = -19`
    SEC_DISCARD = -19,
    /// h:36 `SEC_ABORT = -18`
    SEC_ABORT = -18,
    /// h:36-:37 `SEC__NOT_COMPUTE=-14`
    SEC__NOT_COMPUTE = -14,
    /// h:37 `SEC__NOT_PRESENT=-11`
    SEC__NOT_PRESENT = -11,
    /// h:37 `SEC_REQUEST = 2` (the C implicit-enum anchor)
    SEC_REQUEST = 2,
    /// h:37-:38 `SEC_STATUS` (C ordinal 3)
    SEC_STATUS = 3,
    /// h:38 `SEC_HEADER` (C ordinal 4)
    SEC_HEADER = 4,
    /// h:38 `SEC_BODY_CL` (C ordinal 5)
    SEC_BODY_CL = 5,
    /// h:38 `SEC_BODY_CHUNK` (C ordinal 6)
    SEC_BODY_CHUNK = 6,
    /// h:38-:39 `SEC_TRAILER` (C ordinal 7)
    SEC_TRAILER = 7,
    /// h:39 `SEC_BODY_OLD` (C ordinal 8)
    SEC_BODY_OLD = 8,
    /// h:39 `SEC_BODY_HX` (C ordinal 9)
    SEC_BODY_HX = 9,
}

/// h:41-:44 `inline bool is_body(SectionType st) { return (st ==
/// SEC_BODY_CL || st == SEC_BODY_CHUNK || st == SEC_BODY_OLD || st ==
/// SEC_BODY_HX); }` — the C inline face rides a free function.
pub fn is_body(st: SectionType) -> bool {
    matches!(
        st,
        SectionType::SEC_BODY_CL
            | SectionType::SEC_BODY_CHUNK
            | SectionType::SEC_BODY_OLD
            | SectionType::SEC_BODY_HX
    )
}

/// C `enum HXBodyState` (h:46-:47). Caters to all extended versions of
/// HTTP, i.e. HTTP/2, HTTP/3. C names VERBATIM; the C implicit
/// ordinals ride u8 seats (the C enum underlying type is
/// implementation-defined; u8 is the house narrow-enum width, the
/// row-121 extractor_enums.rs precedent).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum HXBodyState {
    /// h:46 `HX_BODY_NOT_COMPLETE` (C ordinal 0)
    #[default]
    HX_BODY_NOT_COMPLETE = 0,
    /// h:46 `HX_BODY_LAST_SEG` (C ordinal 1)
    HX_BODY_LAST_SEG = 1,
    /// h:46-:47 `HX_BODY_COMPLETE` (C ordinal 2)
    HX_BODY_COMPLETE = 2,
    /// h:47 `HX_BODY_COMPLETE_EXPECT_TRAILERS` (C ordinal 3)
    HX_BODY_COMPLETE_EXPECT_TRAILERS = 3,
    /// h:47 `HX_BODY_NO_BODY` (C ordinal 4)
    HX_BODY_NO_BODY = 4,
}

/// h:50-:51 anonymous `enum { TRACE_COMPRESS, };` rides
/// `pub const TRACE_COMPRESS: i32 = 0;` (the house enum-constant
/// convention).
pub const TRACE_COMPRESS: i32 = 0;
