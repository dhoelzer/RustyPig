//! `service_inspectors/http_inspect/http_str_to_code` — the HTTP inspector's
//! string-to-code lookup seats (row 73).
//!
//! Ground pair: `service_inspectors/http_inspect/http_str_to_code.cc` 73 L /
//! 2541 B, md5 `a9fe11297a7c9c3f75b0ad869e012718`;
//! `service_inspectors/http_inspect/http_str_to_code.h` 41 L / 1751 B, md5
//! `b8fbb43423afd27bd7e14b21461d7141`. ONE module for the `.cc`+`.h` pair;
//! C names VERBATIM (misc9 :461 law).
//!
//! The four free functions are PURE: no Packet/Flow/session state, no
//! member dispatch. They translate a byte string into a table code by
//! scanning a NUL-terminated `StrCode` table, falling through to
//! `HttpCommon::STAT_OTHER` when nothing matches.
//!
//! Faces (all four are ground free functions, not methods):
//! - `struct StrCode { int32_t code; const char* name; }` (h:25-:29) ->
//!   `pub struct StrCode { pub code: i32, pub name: Option<&'static str> }`.
//!   The C table is NUL-sentinel-terminated (`table[k].name != nullptr`,
//!   cc:38); the landed `name: Option<&'static str>` rides `None` for the
//!   C `nullptr` sentinel (the parameter.rs:37 / module.rs:102 house
//!   convention), and the scan stops at `None`.
//! - `int32_t str_to_code(const char* text, const StrCode table[])` (h:31,
//!   cc:30-:33) -> `str_to_code_cstr(text: &[u8], table: &[StrCode]) -> i32`.
//!   C++ overload split: the `const char*` form is named `str_to_code_cstr`
//!   because Rust has no overloading (KD:142 put()/KD:1311 file_process
//!   precedent). It computes `strlen(text)` then delegates to the byte form.
//! - `int32_t str_to_code(const uint8_t*, int32_t text_len, const StrCode[])`
//!   (h:32, cc:35-:47) -> `str_to_code(text: &[u8], text_len: i32, table:
//!   &[StrCode]) -> i32`. The byte-length form.
//! - `int32_t substr_to_code(const uint8_t*, int32_t, const StrCode[])`
//!   (h:33, cc:49-:62) -> `substr_to_code(text: &[u8], text_len: i32, table:
//!   &[StrCode]) -> i32`. Prefix match (shorter of the two lengths).
//! - `int32_t get_code_from_token_list(const uint8_t*, int32_t, int32_t&
//!   bytes_consumed, const StrCode[])` (h:37-:38, cc:64-:72) ->
//!   `get_code_from_token_list(token_list: &[u8], text_len: i32, consumed:
//!   &mut i32, table: &[StrCode]) -> i32`. The C `int32_t&` out-parameter
//!   rides `&mut i32`.
//!
//! `HttpCommon::STAT_OTHER` (http_common.h:29-:30, value 1) is the fall-through
//! code. `http_common.h` is NOT landed; the single constant the pair needs
//! rides the module-level `pub const STAT_OTHER: i32 = 1;` (the house
//! `pub const NAME: i32 = N;` convention, ips_pcre.rs:74 / port_table.rs:29).

/// `HttpCommon::STAT_OTHER` (http_common.h:30) — the fall-through code when
/// no table entry matches. Value 1.
pub const STAT_OTHER: i32 = 1;

/// `struct StrCode { int32_t code; const char* name; }` (http_str_to_code.h:
/// 25-:29). The C table is NUL-sentinel-terminated: `name` is `None` for the
/// C `nullptr` sentinel row that ends the table (cc:38).
#[derive(Debug, Clone, Copy)]
pub struct StrCode
{
    /// `int32_t code` (h:27).
    pub code: i32,
    /// `const char* name` (h:28); `None` is the C `nullptr` table sentinel.
    pub name: Option<&'static str>,
}

/// `int32_t str_to_code(const char* text, const StrCode table[])`
/// (http_str_to_code.cc:30-:33, http_str_to_code.h:31).
///
/// The C++ `const char*` overload, named `str_to_code_cstr` because Rust has
/// no overloading (KD:142 / KD:1311 precedent). It computes `strlen(text)` —
/// the byte length up to the first NUL — then delegates to the byte-length
/// form. `text` is the NUL-terminated C string as a byte slice.
pub fn str_to_code_cstr(text: &[u8], table: &[StrCode]) -> i32
{
    let text_len = cstrlen(text);
    str_to_code(text, text_len, table)
}

/// `int32_t str_to_code(const uint8_t* text, const int32_t text_len, const
/// StrCode table[])` (http_str_to_code.cc:35-:47, http_str_to_code.h:32).
///
/// Exact-match lookup: for each table row up to the `nullptr` sentinel, the
/// ground requires `text_len == strlen(name)` AND `memcmp(text, name,
/// text_len) == 0` (cc:40-:41). The landed `name: Option<&'static str>` rides
/// `None` for the sentinel, so the scan stops at `None`. Returns the row's
/// `code`, else `STAT_OTHER`.
///
/// The ground's comment "Need to replace this simple algorithm for better
/// performance FIXIT-P" (cc:35) is preserved in spirit: this is the literal
/// linear scan.
pub fn str_to_code(text: &[u8], text_len: i32, table: &[StrCode]) -> i32
{
    for row in table
    {
        let name = match row.name
        {
            Some(n) => n,
            None => break, // table[k].name == nullptr sentinel (cc:38)
        };
        // (text_len == strlen(name)) && (memcmp(text, name, text_len) == 0)
        if text_len == name.len() as i32 && cmemeq(text, name.as_bytes(), text_len)
        {
            return row.code;
        }
    }
    STAT_OTHER
}

/// `int32_t substr_to_code(const uint8_t* text, const int32_t text_len, const
/// StrCode table[])` (http_str_to_code.cc:49-:62, http_str_to_code.h:33).
///
/// Prefix match: `len = min(text_len, strlen(name))`, then `memcmp(text,
/// name, len) == 0` (cc:53-:56). Returns the row's `code` on the first
/// prefix hit, else `STAT_OTHER`.
pub fn substr_to_code(text: &[u8], text_len: i32, table: &[StrCode]) -> i32
{
    for row in table
    {
        let name = match row.name
        {
            Some(n) => n,
            None => break, // table[k].name == nullptr sentinel (cc:51)
        };
        let name_len = name.len() as i32;
        // len = (text_len <= strlen(name)) ? text_len : strlen(name)
        let len = if text_len <= name_len { text_len } else { name_len };
        if cmemeq(text, name.as_bytes(), len)
        {
            return row.code;
        }
    }
    STAT_OTHER
}

/// `int32_t get_code_from_token_list(const uint8_t* token_list, const int32_t
/// text_len, int32_t& bytes_consumed, const StrCode table[])`
/// (http_str_to_code.cc:64-:72, http_str_to_code.h:37-:38).
///
/// Converts the first comma-separated token into a code. `consumed` is the
/// C `int32_t&` out-parameter (rides `&mut i32`): on entry it is the byte
/// offset of the token start; on exit it is either `k + 1` (the offset just
/// past the comma) or `-1` when the list is exhausted (cc:70). The ground's
/// header comment (h:35-:36) is preserved verbatim in the doc above.
pub fn get_code_from_token_list(
    token_list: &[u8],
    text_len: i32,
    consumed: &mut i32,
    table: &[StrCode],
) -> i32
{
    // for (k = consumed; (k < text_len) and (token_list[k] != ','); k++);
    let mut k = *consumed;
    while (k < text_len) && (token_list[k as usize] != b',')
    {
        k += 1;
    }
    // str_to_code(token_list + consumed, k - consumed, table)
    let code = str_to_code(
        &token_list[*consumed as usize..],
        k - *consumed,
        table,
    );
    // consumed = (k < text_len) ? k + 1 : -1;
    *consumed = if k < text_len { k + 1 } else { -1 };
    code
}

// --------------------------------------------------------------------------
// C string/memory primitives the ground pulls from <cstring> (cc:26). The
// crate links WITHOUT a C++ runtime and binds libc natives directly (the
// memory_allocator.rs:24 / ips_pcre.rs:1052 house precedent), but these three
// are trivially expressible over byte slices, so they ride pure-Rust helpers
// that mirror the C semantics exactly:
//   strlen  -> length up to the first NUL byte
//   memcmp  -> first-len-bytes equality
// (A NUL byte inside `text` is just another byte value, per the util_cstring
// buffer+length model.)
// --------------------------------------------------------------------------

/// C `strlen(text)` over a NUL-terminated byte slice: the length up to (but
/// not including) the first NUL byte.
fn cstrlen(text: &[u8]) -> i32
{
    let mut n = 0i32;
    for &b in text
    {
        if b == 0
        {
            break;
        }
        n += 1;
    }
    n
}

/// C `memcmp(a, b, len) == 0` over byte slices: true iff the first `len`
/// bytes of `a` and `b` are equal. Mirrors the ground's `memcmp(...) == 0`
/// (cc:41, cc:56).
fn cmemeq(a: &[u8], b: &[u8], len: i32) -> bool
{
    let n = len as usize;
    a.len() >= n && b.len() >= n && a[..n] == b[..n]
}