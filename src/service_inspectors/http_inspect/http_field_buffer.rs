// http_field_buffer - ported from service_inspectors/http_inspect/http_field_buffer.h (49 L)
//                     +           service_inspectors/http_inspect/http_field_buffer.cc (865 L)
// Original header: 49 lines, md5: 242e3030e7ed6fd8c18d9513ef945c3c @ fe29cbe7403a
// Original source: 865 lines, md5: 72669ea9beca773f48ae576eded16220 @ fe29cbe7403a
//
// Row 896 — the HTTP field-buffer wire-detail seat. The ground header
// (h:29-:49) declares six faces:
//   - get_http_tmp_buffer (2 overloads, h:32-:36) — DEFERRED (the
//     materialize face depends on HttpMsgSection / HttpTransaction /
//     HttpContextData, none yet ported; cited at the site below).
//   - is_wire_reportable_buffer (h:38) — DEFERRED (rides the
//     tmp_buffer_desc descriptor table at cc:798-:818, which depends on
//     the materialize chain; cited at the site below).
//   - append_escaped (h:40, cc:42-:73) — LANDED (self-contained; needs
//     only std).
//   - append_header_detail (h:43, cc:120-:152) — LANDED (needs
//     token_char / is_cr_lf / is_sp_tab tables + REDACTED +
//     append_escaped).
//   - append_content_type_detail (h:46-:47, cc:154-:177) — LANDED (needs
//     is_cr_lf / is_sp_tab tables + REDACTED + append_escaped).
//
// Ground test: NONE dedicated (the ground http_inspect/test/ carries no
// http_field_buffer test). The twin tests/http_field_buffer_parity_test.rs
// rides the ground-pair md5 identity + line counts + the three landed
// string faces (diffed against the ground C source semantics).
//
// Deviations (documented):
// - The C++ `append_escaped(std::string&, const uint8_t*, int32_t,
//   int32_t)` (h:40) rides `pub fn append_escaped(out: &mut String,
//   data: &[u8], max_append: i32)` — the C++ len parameter rides the
//   Rust slice length (the Rust no-length-parameter law; the slice IS
//   the length). The C++ hex_chars[16] table (cc:44-:47) rides a Rust
//   const face.
// - The C++ `static constexpr char REDACTED[] = "<redacted>"` (cc:75)
//   rides a Rust const face. The C++ sizeof(REDACTED) includes the NUL
//   terminator (cc:149, cc:161, cc:176); the Rust face reproduces this
//   (10 bytes).
// - The C++ `is_token_name` (cc:79-:87) and `is_credential_header`
//   (cc:90-:118) are file-static helpers; the Rust faces ride
//   `is_token_name` / `is_credential_header` (the house naming law).
// - The C++ `append_header_detail` (cc:120-:152) rides the Rust face
//   verbatim (the name/colon scan, the fold scan, the credential
//   redaction). The cc:150 call passes the FULL data buffer with
//   prefix_len as the byte-count cap and max(prefix_budget, 0) as the
//   budget; the Rust face reproduces this as append_escaped(out, data,
//   prefix_len, max(prefix_budget, 0)) — the C++ len rides the slice
//   length, so the slice is the full buffer and prefix_len caps the
//   escape loop via the budget.
// - The C++ `append_content_type_detail` (cc:154-:177) rides the Rust
//   face verbatim (the obs-fold cut, the sp_tab trim, the redacted_len).
// - The C++ `get_http_tmp_buffer` / `is_wire_reportable_buffer` faces
//   are DEFERRED (the materialize chain depends on HttpMsgSection /
//   HttpTransaction / HttpContextData, none yet ported; cited).

use crate::service_inspectors::http_inspect::http_tables::{IS_CR_LF, IS_SP_TAB, TOKEN_CHAR};

/// cc:44-:47 `static constexpr char hex_chars[16]` — the hex digits for
/// the escape encoding. The Rust face reproduces this.
const HEX_CHARS: [u8; 16] = *b"0123456789abcdef";

/// cc:75 `static constexpr char REDACTED[] = "<redacted>"` — the
/// credential-redaction placeholder. The C++ sizeof(REDACTED) includes
/// the NUL terminator (10 bytes).
const REDACTED: &str = "<redacted>";
/// The C++ sizeof(REDACTED) (cc:149, cc:161, cc:176) — 10 bytes
/// including the NUL terminator.
const REDACTED_LEN_WITH_NUL: i32 = 10;

/// cc:79-:87 `static bool is_token_name(const uint8_t* name, int32_t len)`
/// — "A name carrying non-token bytes cannot be matched against the list
/// below, so the value it introduces is never trusted." The Rust face
/// reproduces this (every byte must be a token char).
fn is_token_name(name: &[u8]) -> bool {
    for &c in name {
        if !TOKEN_CHAR[c as usize] {
            return false;
        }
    }
    true
}

/// cc:90-:118 `static bool is_credential_header(const uint8_t* name,
/// int32_t len)` — "Non-token bytes are dropped so a mangled name cannot
/// evade the match." The Rust face reproduces this (lowercase the
/// token-byte name, compare against the credential list).
fn is_credential_header(name: &[u8]) -> bool {
    const CREDENTIAL_NAMES: [&str; 6] = [
        "authorization",
        "cookie",
        "proxy-authorization",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
    ];
    const LONGEST_NAME: usize = 19;

    if name.is_empty() {
        return false;
    }

    let mut lower = String::new();
    for &c in name {
        if !TOKEN_CHAR[c as usize] {
            continue;
        }
        let ch = if c >= b'A' && c <= b'Z' { c + (b'a' - b'A') } else { c };
        lower.push(ch as char);
        if lower.len() > LONGEST_NAME {
            return false;
        }
    }

    CREDENTIAL_NAMES.contains(&lower.as_str())
}

/// h:40 / cc:42-:73 `void append_escaped(std::string& out, const
/// uint8_t* data, int32_t len, int32_t max_append)` — the escape-encoding
/// face. The Rust face takes `data: &[u8]` (the C++ len rides the slice
/// length). The C++ hex_chars[16] table rides HEX_CHARS.
pub fn append_escaped(out: &mut String, data: &[u8], max_append: i32) {
    let limit = out.len() as i32 + max_append;
    for &c in data {
        let remaining = limit - out.len() as i32;
        if remaining <= 0 {
            break;
        }
        if c == b'\\' {
            if remaining < 4 {
                break;
            }
            out.push_str("\\x5c");
        } else if c < 0x20 || c > 0x7E {
            if remaining < 4 {
                break;
            }
            out.push_str("\\x");
            out.push(HEX_CHARS[((c >> 4) & 0x0F) as usize] as char);
            out.push(HEX_CHARS[(c & 0x0F) as usize] as char);
        } else {
            out.push(c as char);
        }
    }
}

/// h:43 / cc:120-:152 `void append_header_detail(std::string& out, const
/// uint8_t* data, int32_t len, int32_t max_append)` — "Appends a header
/// line, replacing the value of a credential-bearing header with a
/// placeholder." The Rust face reproduces this (the name/colon scan, the
/// fold scan, the credential redaction).
pub fn append_header_detail(out: &mut String, data: &[u8], max_append: i32) {
    let len = data.len() as i32;
    let mut name_len = 0;
    while name_len < len && data[name_len as usize] != b':' {
        name_len += 1;
    }

    // A line keeps CR/LF only when obs-fold spliced continuations into
    // it, so the bytes past the first colon may hold further name/value
    // pairs.
    let mut fold_pos = 0;
    while fold_pos < len && !IS_CR_LF[data[fold_pos as usize] as usize] {
        fold_pos += 1;
    }

    if name_len == len || fold_pos < name_len {
        out.push_str(REDACTED);
        return;
    }

    if fold_pos == len && is_token_name(&data[..name_len as usize]) && !is_credential_header(&data[..name_len as usize]) {
        append_escaped(out, data, max_append);
        return;
    }

    let mut prefix_len = name_len + 1;
    while prefix_len < len && IS_SP_TAB[data[prefix_len as usize] as usize] {
        prefix_len += 1;
    }

    let prefix_budget = max_append - (REDACTED_LEN_WITH_NUL - 1);
    // cc:150: append_escaped(out, data, prefix_len, std::max(prefix_budget, 0))
    // — the C++ len IS prefix_len, so the Rust slice is &data[..prefix_len].
    append_escaped(out, &data[..prefix_len as usize], std::cmp::max(prefix_budget, 0));
    out.push_str(REDACTED);
}

/// h:46-:47 / cc:154-:177 `void append_content_type_detail(std::string&
/// out, const uint8_t* value, int32_t len, int32_t max_len)` — "Appends
/// the trimmed header value, cut off at an obs-fold." The Rust face
/// reproduces this (the obs-fold cut, the sp_tab trim, the redacted_len).
pub fn append_content_type_detail(out: &mut String, value: &[u8], max_len: i32) {
    let len = value.len() as i32;
    // Bytes past an obs-fold belong to another header and may be a
    // credential, so cut them off.
    let mut end = 0;
    while end < len && !IS_CR_LF[value[end as usize] as usize] {
        end += 1;
    }
    let redacted_len = if end < len { REDACTED_LEN_WITH_NUL - 1 } else { 0 };

    let mut start = 0;
    while start < end && IS_SP_TAB[value[start as usize] as usize] {
        start += 1;
    }
    while end > start && IS_SP_TAB[value[(end - 1) as usize] as usize] {
        end -= 1;
    }

    if start == end {
        out.push_str("<no value>");
    } else {
        let budget = max_len - out.len() as i32 - redacted_len;
        // cc:174: append_escaped(out, value + start, end - start, std::max(budget, 0))
        append_escaped(out, &value[start as usize..end as usize], std::cmp::max(budget, 0));
    }
    if redacted_len > 0 {
        out.push_str(&REDACTED[..redacted_len as usize]);
    }
}

// ---------------------------------------------------------------------------
// DEFERRED faces
// ---------------------------------------------------------------------------
// h:32-:36 `get_http_tmp_buffer` (2 overloads) + h:38
// `is_wire_reportable_buffer` — the materialize face depends on
// HttpMsgSection / HttpTransaction / HttpContextData, none yet ported.
// The tmp_buffer_desc descriptor table (cc:798-:818) + the 18 compute_*
// functions (cc:482-:781) + the WireSnapshotView / HttpBufferSource
// structs (cc:282-:464) all ride the materialize chain. DEFERRED (cited
// here).