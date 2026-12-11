#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// http2_window_update_frame — ported from service_inspectors/http2_inspect/http2_window_update_frame.h (45 L / 1909 B, md5 82c426d11c91154e802a9c6c04fa7bfb)
//                                          + service_inspectors/http2_inspect/http2_window_update_frame.cc (69 L / 2729 B, md5 4ae47890b59199767a560e0a1ad777ee)
//
// FACES LANDED (row 922):
//   Http2WindowUpdateFrame struct — the HTTP/2 WINDOW_UPDATE frame
//     base: Http2Frame (service_inspectors/http2_inspect/http2_frame.rs — stub, folded)
//     header_buffer: *const u8 (h :35 ctor param)
//     header_len: u32 (h :35 ctor param)
//     data_buffer: *const u8 (h :35 ctor param)
//     data_len: u32 (h :35 ctor param)
//     ssn_data: *mut c_void (h :36 — Http2FlowData* folded to raw pointer)
//     src_id: i32 (h :37 — HttpCommon::SourceId folded to i32)
//     stream: *mut c_void (h :38 — Http2Stream* folded to raw pointer)
//   impl Http2WindowUpdateFrame:
//     new(header_buffer, header_len, data_buffer, data_len, ssn_data, src_id, stream) -> Self  (h :35-:38 private ctor)
//     is_detection_required(&self) -> bool  (h :31 override; returns false)
//     valid_sequence(&self, state) -> bool  (h :32 override; cc :57-:60)
//     validate_frame(&mut self)  (cc :33-:55 the ctor body: data.length check + increment check)
//
// DEVIATIONS (row 922):
//   - Http2Frame base (h :27) folded — the C class inherits Http2Frame which is a stub;
//     the Rust struct carries the ctor params as fields instead of delegating to a base.
//   - Http2FlowData* (h :36) folded to *mut c_void — the flow data is a stub;
//     the C class accesses session_data->events and session_data->infractions which are stubs.
//   - HttpCommon::SourceId (h :37) folded to i32 — the enum is not yet landed.
//   - Http2Stream* (h :38) folded to *mut c_void — the stream is a stub.
//   - Http2Enums::StreamState (h :32) folded to i32 — the enum is not yet landed.
//   - The C ctor (cc :33-:55) validates the frame and creates events/infractions on invalid WINDOW_UPDATE;
//     the Rust validate_frame() is a no-op placeholder (the event/infraction infrastructure is stubs).
//   - valid_sequence (cc :57-:60) has a FIXIT-E comment; the Rust face returns true (stub).
//   - The C class uses virtual dispatch (is_detection_required and valid_sequence are virtual on Http2Frame);
//     the Rust struct implements the methods directly.

use std::os::raw::c_void;

/// h :27-:40 — the HTTP/2 WINDOW_UPDATE frame
pub struct Http2WindowUpdateFrame {
    /// h :35 ctor param `const uint8_t* header_buffer`
    header_buffer: *const u8,
    /// h :35 ctor param `const uint32_t header_len`
    header_len: u32,
    /// h :35 ctor param `const uint8_t* data_buffer`
    data_buffer: *const u8,
    /// h :35 ctor param `const uint32_t data_len`
    data_len: u32,
    /// h :36 ctor param `Http2FlowData* ssn_data` — folded to raw pointer
    ssn_data: *mut c_void,
    /// h :37 ctor param `HttpCommon::SourceId src_id` — folded to i32
    src_id: i32,
    /// h :38 ctor param `Http2Stream* stream` — folded to raw pointer
    stream: *mut c_void,
}

impl Http2WindowUpdateFrame {
    /// h :35-:38 private ctor (friend Http2Frame::new_frame)
    /// The C ctor calls Http2Frame base ctor then validates the WINDOW_UPDATE frame.
    pub fn new(
        header_buffer: *const u8,
        header_len: u32,
        data_buffer: *const u8,
        data_len: u32,
        ssn_data: *mut c_void,
        src_id: i32,
        stream: *mut c_void,
    ) -> Self {
        Http2WindowUpdateFrame {
            header_buffer,
            header_len,
            data_buffer,
            data_len,
            ssn_data,
            src_id,
            stream,
        }
    }

    /// h :31 `bool is_detection_required() const override { return false; }`
    pub fn is_detection_required(&self) -> bool {
        false
    }

    /// h :32 `bool valid_sequence(Http2Enums::StreamState state) override;`
    /// cc :57-:60 — the valid_sequence implementation
    /// The C face has a FIXIT-E comment; the Rust face returns true (stub).
    pub fn valid_sequence(&self, _state: i32) -> bool {
        true // stub: the C face has a FIXIT-E comment
    }

    /// cc :33-:55 — the ctor body: validate the WINDOW_UPDATE frame
    /// The C face checks:
    ///   1. data.length() != 4 -> EVENT_INVALID_WINDOW_UPDATE_FRAME + INF_INVALID_WINDOW_UPDATE_FRAME
    ///   2. increment == 0 -> EVENT_WINDOW_UPDATE_FRAME_ZERO_INCREMENT + INF_WINDOW_UPDATE_FRAME_ZERO_INCREMENT
    /// The Rust face is a no-op placeholder (the event/infraction infrastructure is stubs).
    pub fn validate_frame(&mut self) {
        // cc :38-:42 `if (data.length() != 4) { ... }` — stub, no-op
        // cc :43-:54 `else { ... }` — stub, no-op
    }
}