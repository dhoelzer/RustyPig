// http_normalizers — ported from service_inspectors/http_inspect/http_normalizers.h (44 L / 1954 B, md5 5808ee3313bb60197f2192947660572e)
//                                                      + service_inspectors/http_inspect/http_normalizers.cc (116 L / 4117 B, md5 4e74592e0fdaf108a081c4bfe0746683)
//
// FACES LANDED (row 954):
//   HttpNormalizers (h :31-:44 — the HTTP normalizers)
//     The C face has norm_to_lower(), norm_remove_lws(), norm_remove_quotes_lws() functions, plus
//     get_last_token(), norm_decimal_integer(), has_consecutive_commas() utilities. The Rust face is
//     a placeholder struct with static method placeholders.
//
// DEVIATIONS (row 954):
//   - NormFunc typedef (h :33) not landed — the C face has a function pointer typedef; the Rust face
//     uses *mut c_void placeholders.
//   - HttpInfractions (h :33; cc :39, :57, :70) not fully landed — the C face has HttpInfractions
//     pointers; the Rust face uses *mut c_void placeholders.
//   - HttpEventGen (h :33; cc :39, :57, :70) not fully landed — the C face has HttpEventGen pointers;
//     the Rust face uses *mut c_void placeholders.
//   - is_sp_tab (cc :59) not landed — the C face has an is_sp_tab lookup table; the Rust face is a
//     placeholder.

use std::os::raw::c_void;

/// The HTTP normalizers (h :31-:44)
/// cc :27-:116 — the implementation
/// The C face has norm_to_lower(), norm_remove_lws(), norm_remove_quotes_lws() functions, plus
/// get_last_token(), norm_decimal_integer(), has_consecutive_commas() utilities; the Rust face is
/// a placeholder struct with static method placeholders.
pub struct HttpNormalizers;

impl HttpNormalizers {
    /// Normalize to lower (cc :39-:50 `int32_t norm_to_lower(const uint8_t* in_buf, int32_t in_length, uint8_t* out_buf, HttpInfractions*, HttpEventGen*)`)
    pub fn norm_to_lower() -> i32 {
        // placeholder: the input/output buffers are not yet ported
        0
    }

    /// Remove LWS (cc :57-:65 `int32_t norm_remove_lws(const uint8_t* in_buf, int32_t in_length, uint8_t* out_buf, HttpInfractions*, HttpEventGen*)`)
    pub fn norm_remove_lws() -> i32 {
        // placeholder: the input/output buffers are not yet ported
        0
    }

    /// Remove quotes LWS (cc :70-:83 `int32_t norm_remove_quotes_lws(const uint8_t* in_buf, int32_t in_length, uint8_t* out_buf, HttpInfractions*, HttpEventGen*)`)
    pub fn norm_remove_quotes_lws() -> i32 {
        // placeholder: the input/output buffers are not yet ported
        0
    }

    /// Get last token (h :37 `void get_last_token(const Field& input, Field& last_token, char ichar);`)
    pub fn get_last_token() {
        // placeholder: the Field is not yet ported
    }

    /// Norm decimal integer (h :38 `int64_t norm_decimal_integer(const Field& input);`)
    pub fn norm_decimal_integer() -> i64 {
        // placeholder: the Field is not yet ported
        0
    }

    /// Has consecutive commas (h :39 `bool has_consecutive_commas(const Field& input);`)
    pub fn has_consecutive_commas() -> bool {
        // placeholder: the Field is not yet ported
        false
    }
}