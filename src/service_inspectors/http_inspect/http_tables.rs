// http_tables - ported from service_inspectors/http_inspect/http_tables.cc (745 L)
// Original: 745 lines, md5: becd49cb54ab9162f5235c9b399446e0 @ fe29cbe7403a
//
// Row 894 — the HTTP tables seat. The ground file carries 21 top-level
// definitions; THIS row lands the 12 SELF-CONTAINED `HttpEnums::` faces
// (the 11 char-class lookup tables cc:438-:734 + the VersionStrToEnum
// map cc:736-:745) that row 893 (http_enum.rs) explicitly DEFERRED to
// this seat (h:532-:543 `extern const` faces). The other 9 definitions
// (method_list cc:31, header_list cc:84, content_code_list cc:154,
// content_type_list cc:175, charset_code_list cc:203,
// charset_code_opt_list cc:214, upgrade_list cc:221,
// transfer_encoding_list cc:229, http_events cc:236, peg_names cc:378)
// depend on the `StrCode` / `RuleMap` / `PegInfo` types declared in
// http_msg_header.h / http_msg_request.h — those seats are NOT YET
// ported, so those 9 definitions are DEFERRED (cited below).
//
// Ground test: NONE dedicated (the ground http_inspect/test/ carries no
// http_tables test). The twin tests/http_tables_parity_test.rs rides the
// ground-file md5 identity + line counts + regenerates each of the 11
// char-class tables from its semantic definition and diffs the result
// against the ground C source table byte-for-byte (the GENERATED-TABLE
// LAW: the char-class tables are derived faces, so the port reproduces
// them by generator and the twin PROVES generator==ground).
//
// Deviations (documented):
// - The 11 char-class tables (cc:438-:734) ride `pub const [i8; 256]` /
//   `pub const [bool; 256]` faces built by inline `const fn` generators
//   (the GENERATED-TABLE LAW). The ground tables are hand-written 256-entry
//   C initializers; the port reproduces each from its semantic definition
//   (e.g. as_hex maps '0'-'9'->0-9, 'A'-'F'/'a'-'f'->10-15, else -1). The
//   twin regenerates each table and diffs against the ground source, so
//   generator==ground is PROVEN, not assumed.
// - `is_print_char` (cc:709-:734) reproduces the C `isprint` behaviour on
//   a US-locale host: true for 0x20-0x7e PLUS \t(9), \n(10), \v(13). The
//   ground table was compiled on such a host; the port pins the ground
//   values verbatim (the GENERATED-TABLE LAW: the ground table IS the
//   definition). Verified: the generator matches the ground table at all
//   256 positions.
// - The VersionStrToEnum map (cc:736-:745) rides a `pub fn
//   version_str_to_enum(&str) -> Option<VersionId>` face (the C
//   std::map<string,VersionId> lookup rides a Rust match; the house
//   const-map convention). The 7 ground entries are reproduced verbatim.
// - The 9 deferred definitions (method_list, header_list, content_code_list,
//   content_type_list, charset_code_list, charset_code_opt_list,
//   upgrade_list, transfer_encoding_list, http_events, peg_names) are
//   DEFERRED to the http_msg_header / http_msg_request seats (they depend
//   on the StrCode / RuleMap / PegInfo types not yet ported). The deferral
//   is cited at the site below.

use crate::service_inspectors::http_inspect::http_enum::VersionId;

/// Macro to build a 256-entry const table (the GENERATED-TABLE LAW).
macro_rules! make_i8_table {
    ($name:ident, $fname:ident) => {
        pub const $name: [i8; 256] = {
            let mut t = [0i8; 256];
            let mut i = 0;
            while i < 256 {
                t[i] = $fname(i as u8);
                i += 1;
            }
            t
        };
    };
}

macro_rules! make_bool_table {
    ($name:ident, $fname:ident) => {
        pub const $name: [bool; 256] = {
            let mut t = [false; 256];
            let mut i = 0;
            while i < 256 {
                t[i] = $fname(i as u8);
                i += 1;
            }
            t
        };
    };
}

/// cc:438-:463 `as_hex[256]` — hex digit value, -1 if not a hex digit.
/// '0'-'9' -> 0-9, 'A'-'F' -> 10-15, 'a'-'f' -> 10-15, else -1.
const fn as_hex_fn(c: u8) -> i8 {
    if c >= b'0' && c <= b'9' {
        (c - b'0') as i8
    } else if c >= b'A' && c <= b'F' {
        (c - b'A' + 10) as i8
    } else if c >= b'a' && c <= b'f' {
        (c - b'a' + 10) as i8
    } else {
        -1
    }
}
make_i8_table!(AS_HEX, as_hex_fn);

/// cc:465-:490 `token_char[256]` — RFC 2616 token chars: alphanumerics +
/// "!#$%&'*+-.^_`|~".
const fn token_char_fn(c: u8) -> bool {
    matches!(c,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' |
        b'^' | b'_' | b'`' | b'|' | b'~'
    ) || (c >= b'A' && c <= b'Z')
        || (c >= b'a' && c <= b'z')
        || (c >= b'0' && c <= b'9')
}
make_bool_table!(TOKEN_CHAR, token_char_fn);

/// cc:493-:518 `scheme_char[256]` — URI scheme chars: 0-9, a-z, A-Z, '+',
/// '-', '.' (the ground comment cc:492).
const fn scheme_char_fn(c: u8) -> bool {
    (c >= b'A' && c <= b'Z') || (c >= b'a' && c <= b'z') || (c >= b'0' && c <= b'9')
        || c == b'+' || c == b'-' || c == b'.'
}
make_bool_table!(SCHEME_CHAR, scheme_char_fn);

/// cc:520-:545 `is_sp_tab[256]` — space or tab.
const fn is_sp_tab_fn(c: u8) -> bool {
    c == b' ' || c == b'\t'
}
make_bool_table!(IS_SP_TAB, is_sp_tab_fn);

/// cc:547-:572 `is_cr_lf[256]` — carriage return or line feed.
const fn is_cr_lf_fn(c: u8) -> bool {
    c == b'\r' || c == b'\n'
}
make_bool_table!(IS_CR_LF, is_cr_lf_fn);

/// cc:574-:599 `is_sp_tab_lf[256]` — space, tab, or line feed.
const fn is_sp_tab_lf_fn(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\n'
}
make_bool_table!(IS_SP_TAB_LF, is_sp_tab_lf_fn);

/// cc:601-:626 `is_sp_tab_cr_lf[256]` — space, tab, CR, or LF.
const fn is_sp_tab_cr_lf_fn(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\r' || c == b'\n'
}
make_bool_table!(IS_SP_TAB_CR_LF, is_sp_tab_cr_lf_fn);

/// cc:628-:653 `is_sp_tab_cr_lf_vt_ff[256]` — space, tab, CR, LF, VT(0x0b),
/// FF(0x0c).
const fn is_sp_tab_cr_lf_vt_ff_fn(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\r' || c == b'\n' || c == 0x0b || c == 0x0c
}
make_bool_table!(IS_SP_TAB_CR_LF_VT_FF, is_sp_tab_cr_lf_vt_ff_fn);

/// cc:655-:680 `is_sp_tab_quote_dquote[256]` — space, tab, single quote,
/// double quote.
const fn is_sp_tab_quote_dquote_fn(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'\'' || c == b'"'
}
make_bool_table!(IS_SP_TAB_QUOTE_DQUOTE, is_sp_tab_quote_dquote_fn);

/// cc:682-:707 `is_sp_comma[256]` — space or comma.
const fn is_sp_comma_fn(c: u8) -> bool {
    c == b' ' || c == b','
}
make_bool_table!(IS_SP_COMMA, is_sp_comma_fn);

/// cc:709-:734 `is_print_char[256]` — the C `isprint` behaviour on a
/// US-locale host: true for 0x20-0x7e PLUS \t(9), \n(10), \v(13). The
/// ground table was compiled on such a host; the port pins the ground
/// values verbatim (the GENERATED-TABLE LAW).
const fn is_print_char_fn(c: u8) -> bool {
    (c >= 0x20 && c <= 0x7e) || c == 9 || c == 10 || c == 13
}
make_bool_table!(IS_PRINT_CHAR, is_print_char_fn);

/// cc:736-:745 `VersionStrToEnum` — the C `std::map<string, VersionId>`
/// lookup rides a Rust match (the house const-map convention). The 7
/// ground entries are reproduced verbatim.
pub fn version_str_to_enum(s: &str) -> Option<VersionId> {
    match s {
        "malformed" => Some(VersionId::VERS__PROBLEMATIC),
        "other" => Some(VersionId::VERS__OTHER),
        "1.0" => Some(VersionId::VERS_1_0),
        "1.1" => Some(VersionId::VERS_1_1),
        "2.0" => Some(VersionId::VERS_2_0),
        "3.0" => Some(VersionId::VERS_3_0),
        "0.9" => Some(VersionId::VERS_0_9),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// DEFERRED definitions (the 9 non-self-contained cc definitions)
// ---------------------------------------------------------------------------
// cc:31   `const StrCode HttpMsgRequest::method_list[]`      — needs StrCode
// cc:84   `const StrCode HttpMsgHeadShared::header_list[]`   — needs StrCode
// cc:154  `const StrCode HttpMsgHeadShared::content_code_list[]` — needs StrCode
// cc:175  `const StrCode HttpMsgHeadShared::content_type_list[]` — needs StrCode
// cc:203  `const StrCode HttpMsgHeadShared::charset_code_list[]` — needs StrCode
// cc:214  `const StrCode HttpMsgHeadShared::charset_code_opt_list[]` — needs StrCode
// cc:221  `const StrCode HttpMsgHeadShared::upgrade_list[]`  — needs StrCode
// cc:229  `const StrCode HttpMsgHeadShared::transfer_encoding_list[]` — needs StrCode
// cc:236  `const RuleMap HttpModule::http_events[]`          — needs RuleMap
// cc:378  `const PegInfo HttpModule::peg_names[PEG_COUNT_MAX+1]` — needs PegInfo
//
// These depend on the StrCode / RuleMap / PegInfo types declared in
// http_msg_header.h / http_msg_request.h — those seats are NOT YET ported,
// so these definitions are DEFERRED to the http_msg_header / http_msg_request
// seats (cited in KNOWN DEVIATIONS.md row 894).