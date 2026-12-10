// http2_start_line — ported from service_inspectors/http2_inspect/http2_start_line.h (66 L / 2338 B, md5 5da30b93e7261ef5c8dc37f0ac59f02f)
//                                + service_inspectors/http2_inspect/http2_start_line.cc (42 L / 1569 B, md5 f8218858186035c85a9e323a865dfee2)
//
// FACES LANDED (row 920):
//   Http2StartLine struct — the HTTP/2 start line base
//     events: *mut c_void (h :55 — Http2EventGen* folded to raw pointer)
//     infractions: *mut c_void (h :56 — Http2Infractions* folded to raw pointer)
//     start_line_length: u32 (h :57 — default 0)
//     start_line_buffer: *mut u8 (h :58 — default nullptr)
//   Http2StartLineVirtual trait — the virtual methods
//     generate_start_line(&mut self, start_line, pseudo_headers_complete, hi, flow) -> bool  (h :47 pure virtual)
//     process_pseudo_header(&self, name, value)  (h :48 pure virtual)
//   impl Http2StartLine:
//     new(events, infractions) -> Self  (h :52-:53 protected ctor)
//     http_version_string() -> &'static str  (cc :34 — "HTTP/1.1")
//     http_version_length() -> u8  (h :61 — 8)
//
// DEVIATIONS (row 920):
//   - Http2EventGen* (h :55) folded to *mut c_void — the event generator is not yet ported;
//     the C class uses it to create events on invalid start lines.
//   - Http2Infractions* (h :56) folded to *mut c_void — the infractions are not yet ported;
//     the C class uses them to record infractions on invalid start lines.
//   - Field& (h :47) folded to *mut c_void — the field is not yet ported.
//   - HttpInspect* (h :47) folded to *mut c_void — the HTTP inspector is not yet ported.
//   - snort::Flow* (h :47) folded to *mut c_void — the flow is not yet ported.
//   - The C class uses virtual dispatch (generate_start_line and process_pseudo_header are pure virtual);
//     the Rust struct implements the trait Http2StartLineVirtual.
//   - The C dtor (cc :36-:39) deletes[] start_line_buffer; the Rust Drop face is a no-op
//     (the buffer is a raw pointer; the caller owns the allocation).

use std::os::raw::c_void;

/// h :45-:63 — the HTTP/2 start line base
pub struct Http2StartLine {
    /// h :55 `Http2EventGen* const events;` — folded to raw pointer
    pub events: *mut c_void,
    /// h :56 `Http2Infractions* const infractions;` — folded to raw pointer
    pub infractions: *mut c_void,
    /// h :57 `uint32_t start_line_length = 0;`
    pub start_line_length: u32,
    /// h :58 `uint8_t *start_line_buffer = nullptr;`
    pub start_line_buffer: *mut u8,
}

/// h :47-:48 — the virtual methods
pub trait Http2StartLineVirtual {
    /// h :47 `virtual bool generate_start_line(Field& start_line, bool pseudo_headers_complete, HttpInspect* hi, snort::Flow* flow) = 0;`
    fn generate_start_line(&mut self, start_line: *mut c_void, pseudo_headers_complete: bool, hi: *mut c_void, flow: *mut c_void) -> bool;

    /// h :48 `virtual void process_pseudo_header(const Field& name, const Field& value) = 0;`
    fn process_pseudo_header(&self, name: *const c_void, value: *const c_void);
}

impl Http2StartLine {
    /// h :52-:53 `Http2StartLine(Http2EventGen* const events, Http2Infractions* const infractions) : events(events), infractions(infractions) { }`
    pub fn new(events: *mut c_void, infractions: *mut c_void) -> Self {
        Http2StartLine {
            events,
            infractions,
            start_line_length: 0, // h :57
            start_line_buffer: std::ptr::null_mut(), // h :58
        }
    }

    /// cc :34 `const char* Http2StartLine::http_version_string = "HTTP/1.1";`
    pub fn http_version_string() -> &'static str {
        "HTTP/1.1"
    }

    /// h :61 `static const uint8_t http_version_length = 8;`
    pub fn http_version_length() -> u8 {
        8
    }
}

impl Drop for Http2StartLine {
    /// cc :36-:39 `Http2StartLine::~Http2StartLine() { delete[] start_line_buffer; }`
    /// The Rust Drop face is a no-op (the buffer is a raw pointer; the caller owns the allocation).
    fn drop(&mut self) {
        // cc :38 `delete[] start_line_buffer;` — no-op (caller owns the allocation)
    }
}