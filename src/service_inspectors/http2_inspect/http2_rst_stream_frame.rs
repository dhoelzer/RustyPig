// http2_rst_stream_frame — ported from service_inspectors/http2_inspect/http2_rst_stream_frame.h (46 L / 1959 B, md5 3584a81541316cce14baa87a836030c2)
//                                                       + service_inspectors/http2_inspect/http2_rst_stream_frame.cc (80 L / 3020 B, md5 2b2696c36343666c12b7167c54b614a0)
//
// FACES LANDED (row 928):
//   Http2RstStreamFrame struct (h :27-:45 — the HTTP/2 RST_STREAM frame)
//     inherits Http2Frame base (h :27 public Http2Frame)
//     header_buffer, header_len, data_buffer, data_len, ssn_data, src_id, stream fields (cc :31-:37)
//     new(header_buffer, header_len, data_buffer, data_len, ssn_data, src_id, stream) -> Self (h :41-:44 private ctor; cc :31-:51)
//     is_detection_required() -> bool (h :32 override — returns false)
//     valid_sequence(state) -> bool (h :33 override; cc :53-:68)
//     update_stream_state() (h :34 override; cc :70-:79)
//
// DEVIATIONS (row 928):
//   - Http2Frame base folded — the C class inherits from Http2Frame; the Rust struct includes the
//     base fields directly.
//   - Http2FlowData* (cc :32-:51) folded to *mut c_void — the flow data is not yet landed.
//   - HttpCommon::SourceId (cc :33-:37) folded to i32 — the enum is landed but the C face uses
//     SourceId which is not yet fully integrated.
//   - Http2Stream* (cc :35) folded to *mut c_void — the stream is landed but the C face uses
//     Http2Stream which is not yet fully integrated.
//   - Http2ParaList* (h :44) not landed — the C face uses Http2ParaList which is not yet ported.
//   - The C ctor validates stream_id and data.length() and creates events/infractions;
//     the Rust face is a no-op placeholder (the event/infrastructure system is not yet landed).
//   - valid_sequence returns true (stub); the C face has a FIXIT-E comment and the logic is
//     not yet complete.
//   - update_stream_state is a no-op placeholder (the C face checks stream state and creates
//     events/infractions).

use std::os::raw::c_void;

/// h :27-:45 — the HTTP/2 RST_STREAM frame
pub struct Http2RstStreamFrame {
    /// Base frame fields (stub: Http2Frame is not yet landed with fields)
    // placeholder: C integration point
    _placeholder: *mut c_void,
    /// cc :32 `Http2FlowData* ssn_data` — folded to *mut c_void
    pub ssn_data: *mut c_void,
    /// cc :33 `HttpCommon::SourceId src_id` — folded to i32
    pub src_id: i32,
    /// cc :35 `Http2Stream* stream` — folded to *mut c_void
    pub stream: *mut c_void,
}

impl Http2RstStreamFrame {
    /// h :41-:44 `Http2RstStreamFrame(const uint8_t*, const uint32_t, const uint8_t*, const uint32_t, Http2FlowData*, HttpCommon::SourceId, Http2Stream*, const Http2ParaList*)`
    /// cc :31-:51 — the RST_STREAM frame constructor
    /// The C face:
    ///   1. Calls the Http2Frame base ctor
    ///   2. Increments rst_stream_count[source_id]
    ///   3. Validates stream_id and data.length() and creates events/infractions
    ///   4. Checks rst_stream_limit and creates events/infractions
    /// The Rust face is a no-op placeholder (the event/infrastructure system is not yet landed).
    pub fn new(
        _header_buffer: *const u8,
        _header_len: u32,
        _data_buffer: *const u8,
        _data_len: u32,
        ssn_data: *mut c_void,
        src_id: i32,
        stream: *mut c_void,
    ) -> Self {
        Http2RstStreamFrame {
            _placeholder: std::ptr::null_mut(), // stub: Http2Frame is not yet landed with fields
            ssn_data: ssn_data,
            src_id: src_id,
            stream: stream,
        }
    }

    /// h :32 `bool is_detection_required() const override { return false; }`
    /// The C face returns false; the Rust face matches.
    pub fn is_detection_required(&self) -> bool {
        false
    }

    /// h :33 `bool valid_sequence(Http2Enums::StreamState state) override;`
    /// cc :53-:68 — the valid_sequence implementation
    /// The C face has a FIXIT-E comment and the logic is not yet complete; it returns true.
    /// The Rust face matches.
    pub fn valid_sequence(&self, _state: i32) -> bool {
        true // stub: the C face has a FIXIT-E comment and the logic is not yet complete
    }

    /// h :34 `void update_stream_state() override;`
    /// cc :70-:79 — the update_stream_state implementation
    /// The C face checks stream state and creates events/infractions; the Rust face is a no-op
    /// placeholder (the event/infrastructure system is not yet landed).
    pub fn update_stream_state(&mut self) {
        // stub: the event/infrastructure system is not yet landed
    }
}