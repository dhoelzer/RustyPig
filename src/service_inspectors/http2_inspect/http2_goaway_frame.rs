#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// http2_goaway_frame — ported from service_inspectors/http2_inspect/http2_goaway_frame.h (40 L / 1748 B, md5 3dda882d1d61ff16b1a60733c080f421)
//                                    + service_inspectors/http2_inspect/http2_goaway_frame.cc (52 L / 2175 B, md5 fa692043d88b60b1c4d6025bfa9931f5)
//
// FACES LANDED (row 917):
//   Http2GoAwayFrame struct — the HTTP/2 GOAWAY frame
//     base: Http2Frame (service_inspectors/http2_inspect/http2_frame.rs — stub, folded)
//     header_buffer: *const u8 (h :33 ctor param)
//     header_len: u32 (h :33 ctor param)
//     data_buffer: *const u8 (h :33 ctor param)
//     data_len: u32 (h :33 ctor param)
//     ssn_data: *mut c_void (h :34 — Http2FlowData* folded to raw pointer)
//     src_id: i32 (h :35 — HttpCommon::SourceId folded to i32)
//     stream: *mut c_void (h :36 — Http2Stream* folded to raw pointer)
//   impl Http2GoAwayFrame:
//     new(header_buffer, header_len, data_buffer, data_len, ssn_data, src_id, stream) -> Self  (h :33-:36 private ctor)
//     is_detection_required(&self) -> bool  (h :31 override; returns false)
//     validate_frame(&mut self)  (cc :30-:50 the ctor body: stream_id + data.length + R-bit checks)
//
// DEVIATIONS (row 917):
//   - Http2Frame base (h :27) folded — the C class inherits Http2Frame which is a stub;
//     the Rust struct carries the ctor params as fields instead of delegating to a base.
//   - Http2FlowData* (h :34) folded to *mut c_void — the flow data is a stub;
//     the C class accesses session_data->events and session_data->infractions which are stubs.
//   - HttpCommon::SourceId (h :35) folded to i32 — the enum is not yet landed.
//   - Http2Stream* (h :36) folded to *mut c_void — the stream is a stub.
//   - The C ctor (cc :30-:50) validates the frame and creates events/infractions on invalid GOAWAY;
//     the Rust validate_frame() is a no-op placeholder (the event/infraction infrastructure is stubs).
//   - The C class uses virtual dispatch (is_detection_required is virtual on Http2Frame);
//     the Rust struct implements the method directly.

use std::os::raw::c_void;

/// h :27-:38 — the HTTP/2 GOAWAY frame
pub struct Http2GoAwayFrame {
    /// h :33 ctor param `const uint8_t* header_buffer`
    header_buffer: *const u8,
    /// h :33 ctor param `const uint32_t header_len`
    header_len: u32,
    /// h :33 ctor param `const uint8_t* data_buffer`
    data_buffer: *const u8,
    /// h :33 ctor param `const uint32_t data_len`
    data_len: u32,
    /// h :34 ctor param `Http2FlowData* ssn_data` — folded to raw pointer
    ssn_data: *mut c_void,
    /// h :35 ctor param `HttpCommon::SourceId src_id` — folded to i32
    src_id: i32,
    /// h :36 ctor param `Http2Stream* _stream` — folded to raw pointer
    stream: *mut c_void,
}

impl Http2GoAwayFrame {
    /// h :33-:36 private ctor (friend Http2Frame::new_frame)
    /// The C ctor calls Http2Frame base ctor then validates the GOAWAY frame.
    pub fn new(
        header_buffer: *const u8,
        header_len: u32,
        data_buffer: *const u8,
        data_len: u32,
        ssn_data: *mut c_void,
        src_id: i32,
        stream: *mut c_void,
    ) -> Self {
        Http2GoAwayFrame {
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

    /// cc :30-:50 — the ctor body: validate the GOAWAY frame
    /// The C face checks:
    ///   1. stream_id != 0 -> EVENT_INVALID_GOAWAY_FRAME + INF_BAD_GOAWAY_FRAME_STREAM_ID
    ///   2. data.length() < 8 -> EVENT_INVALID_GOAWAY_FRAME + INF_BAD_GOAWAY_FRAME_LENGTH
    ///   3. data.start()[0] & 0x80 -> EVENT_INVALID_GOAWAY_FRAME + INF_BAD_GOAWAY_FRAME_R_BIT
    /// The Rust face is a no-op placeholder (the event/infraction infrastructure is stubs).
    pub fn validate_frame(&mut self) {
        // cc :37-:41 `if (get_stream_id() != 0) { ... }` — stub, no-op
        // cc :42-:46 `if (data.length() < 8) { ... }` — stub, no-op
        // cc :47-:49 `else if (data.start()[0] & 0x80) { ... }` — stub, no-op
    }
}