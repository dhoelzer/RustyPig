// http2_headers_frame_header — ported from service_inspectors/http2_inspect/http2_headers_frame_header.h
//                                                  (47 L / 2010 B, md5 4776634224676bb7b4edb81114850748)
//                                          + service_inspectors/http2_inspect/http2_headers_frame_header.cc
//                                            (98 L / 3597 B, md5 dd394a780166f76abe4bde5fd4a71c03)
//
// FACES LANDED (row 946):
//   Http2HeadersFrameHeader class (h :30-:50 — the HTTP/2 headers frame header)
//     The C face has a private constructor and overrides valid_sequence(), analyze_http1(),
//     update_stream_state(). The Rust face is a placeholder struct with static method placeholders.
//
// DEVIATIONS (row 946):
//   - Http2Frame (h :24; cc :27-:38) not fully landed — the C face inherits Http2Frame; the Rust face
//     uses *mut c_void placeholders.
//   - Http2HeadersFrameWithStartline (h :27; cc :30-:38) not fully landed — the C face inherits
//     Http2HeadersFrameWithStartline; the Rust face uses *mut c_void placeholders.
//   - Http2StartLine (h :28; cc :46-:50, :52-:56) not fully landed — the C face uses Http2StartLine
//     pointers with generate_start_line() method; the Rust face uses *mut c_void placeholders.
//   - Http2Enums::StreamState (h :37) not landed — the C face uses Http2Enums::StreamState enum; the
//     Rust face uses *mut c_void placeholders.
//   - Http2FlowData (cc :34-:35, :38, :46-:50, :52-:56) not landed — the C face uses Http2FlowData
//     pointers with events and infractions fields; the Rust face uses *mut c_void placeholders.
//   - Http2Stream (h :30, :33; cc :35) not fully landed — the C face uses Http2Stream pointers; the
//     Rust face uses *mut c_void placeholders.

use std::os::raw::c_void;

/// The HTTP/2 headers frame header (h :30-:50 `class Http2HeadersFrameHeader`)
/// cc :30-:98 — the implementation
/// The C face has a private constructor and overrides valid_sequence(), analyze_http1(),
/// update_stream_state(); the Rust face is a placeholder struct with static method placeholders.
pub struct Http2HeadersFrameHeader;

impl Http2HeadersFrameHeader {
    /// Check if the sequence is valid (h :37 `bool valid_sequence(Http2Enums::StreamState state) override;`)
    pub fn valid_sequence(_state: *mut c_void) -> bool {
        // placeholder: the Http2Enums::StreamState is not yet ported
        true
    }

    /// Analyze HTTP/1 (h :38 `void analyze_http1(snort::Packet*) override;`)
    pub fn analyze_http1(_packet: *mut c_void) {
        // placeholder: the snort::Packet is not yet ported
    }

    /// Update the stream state (h :39 `void update_stream_state() override;`)
    pub fn update_stream_state() {
        // placeholder: the stream state is not yet ported
    }
}