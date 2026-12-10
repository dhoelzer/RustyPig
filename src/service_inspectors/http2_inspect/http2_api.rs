// http2_api — ported from service_inspectors/http2_inspect/http2_api.h (48 L / 1802 B, md5 a7932acff9484f3aef5ce410a6b9f19f)
//                                          + service_inspectors/http2_inspect/http2_api.cc (98 L / 2691 B, md5 739bf882fc03939caeb0bc1a8e5ce24a)
//
// FACES LANDED (row 948):
//   Http2Api class (h :31-:48 — the HTTP/2 inspector API)
//     The C face has static members http2_api, classic_buffer_names, http2_mod_ctor, http2_mod_dtor,
//     http2_my_name, http2_help, http2_init, http2_term, http2_ctor, http2_dtor. The Rust face is a
//     placeholder struct with static method placeholders.
//
// DEVIATIONS (row 948):
//   - InspectApi (h :27; cc :27-:30, :71-:97) not landed — the C face uses InspectApi struct; the Rust
//     face uses *mut c_void placeholders.
//   - Http2FlowData (h :42; cc :42) not landed — the C face calls Http2FlowData::init; the Rust face
//     is a placeholder.
//   - Http2Module (h :38; cc :38, :33-:35) not fully landed — the C face has Http2Module constructors;
//     the Rust face uses *mut c_void placeholders.
//   - Inspector (h :45; cc :33-:35, :45-:46) not landed — the C face has Inspector constructors; the
//     Rust face uses *mut c_void placeholders.
//   - Http2Inspect (h :45; cc :33-:35) not fully landed — the C face has Http2Inspect constructors; the
//     Rust face uses *mut c_void placeholders.

use std::os::raw::c_void;

/// The HTTP/2 inspector API (h :31-:48 `class Http2Api`)
/// cc :29-:97 — the implementation
/// The C face has static members http2_api, classic_buffer_names, http2_mod_ctor, http2_mod_dtor,
/// http2_my_name, http2_help, http2_init, http2_term, http2_ctor, http2_dtor; the Rust face is a
/// placeholder struct with static method placeholders.
pub struct Http2Api;

impl Http2Api {
    /// Get the HTTP/2 name (h :43; cc :29)
    pub fn get_name() -> &'static str {
        "http2"
    }

    /// Get the HTTP/2 help text (h :44; cc :30)
    pub fn get_help() -> &'static str {
        "the HTTP/2 inspector"
    }

    /// Initialize the HTTP/2 flow data (h :42; cc :42)
    pub fn init() {
        // placeholder: the Http2FlowData is not yet ported
    }

    /// Terminate the HTTP/2 flow data (h :43; cc :43)
    pub fn term() {
        // placeholder: no cleanup needed
    }
}