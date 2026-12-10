// http2_flow_data.rs — Phase 1, Step 35 (row 1061).
// Ground: service_inspectors/http2_inspect/http2_flow_data.h 233 L / 9769 B / md5 b95aec52025a9d55e4b6178b05790fc2.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::ffi::c_void;

// Constants
pub const NO_STREAM_ID: u32 = 0xFFFFFFFF;
pub const STREAM_MEMORY_TRACKING_INCREMENT: u32 = 25;

/// Http2FlowData (ground: Http2FlowData).
pub struct Http2FlowData {
    pub inspector_id: u32,
    pub flow: *mut c_void,  // snort::Flow*
    pub hi: *mut c_void,     // HttpInspect*
    pub hi_ss: [*mut c_void; 2],  // HttpStreamSplitter*
    pub current_stream: [u32; 2],
    pub processing_stream_id: u32,
    pub stream_in_hi: u32,
    pub hi_msg_section: *mut c_void,  // HttpMsgSection*
    pub server_settings_frame_received: bool,
    pub tcp_close: [bool; 2],
    pub preface: [bool; 2],
    pub preface_octets_seen: u32,
    pub continuation_expected: [bool; 2],
    pub scan_remaining_frame_octets: [u32; 2],
    pub header_octets_seen: [u32; 2],
    pub padding_length: [u8; 2],
    pub remaining_data_padding: [u8; 2],
    pub scan_state: [u8; 2],  // Http2Enums::ScanState
    pub bytes_scanned: [u32; 2],
    pub payload_discard: [bool; 2],
    pub frame_type: [u8; 2],
    pub abort_flow: [bool; 2],
    pub processing_partial_header: bool,
    pub accumulated_frame_length: [u32; 2],
    pub frame_header_offset: [u32; 2],
    pub frame_data_offset: [u32; 2],
    pub remaining_frame_octets: [u32; 2],
    pub running_total: [u32; 2],
    pub remaining_padding_reassemble: [u8; 2],
    pub read_frame_header: [bool; 2],
    pub continuation_frame: [bool; 2],
    pub read_padding_len: [bool; 2],
    pub concurrent_files: u32,
    pub concurrent_streams: u32,
    pub rst_stream_count: [u16; 2],
    pub stream_memory_allocations_tracked: u32,
    pub max_stream_id: [u32; 2],
    pub frame_in_detection: bool,
    pub delete_stream: bool,
}

impl Http2FlowData {
    pub fn new() -> Self {
        Self {
            inspector_id: 0,
            flow: std::ptr::null_mut(),
            hi: std::ptr::null_mut(),
            hi_ss: [std::ptr::null_mut(), std::ptr::null_mut()],
            current_stream: [NO_STREAM_ID, NO_STREAM_ID],
            processing_stream_id: NO_STREAM_ID,
            stream_in_hi: NO_STREAM_ID,
            hi_msg_section: std::ptr::null_mut(),
            server_settings_frame_received: false,
            tcp_close: [false, false],
            preface: [true, false],
            preface_octets_seen: 0,
            continuation_expected: [false, false],
            scan_remaining_frame_octets: [0, 0],
            header_octets_seen: [0, 0],
            padding_length: [0, 0],
            remaining_data_padding: [0, 0],
            scan_state: [0, 0],  // SCAN_FRAME_HEADER = 0
            bytes_scanned: [0, 0],
            payload_discard: [false, false],
            frame_type: [255, 255],  // FT__NONE = 255
            abort_flow: [false, false],
            processing_partial_header: false,
            accumulated_frame_length: [0, 0],
            frame_header_offset: [0, 0],
            frame_data_offset: [0, 0],
            remaining_frame_octets: [0, 0],
            running_total: [0, 0],
            remaining_padding_reassemble: [0, 0],
            read_frame_header: [false, false],
            continuation_frame: [false, false],
            read_padding_len: [false, false],
            concurrent_files: 0,
            concurrent_streams: 0,
            rst_stream_count: [0, 0],
            stream_memory_allocations_tracked: STREAM_MEMORY_TRACKING_INCREMENT,
            max_stream_id: [0, 0],
            frame_in_detection: false,
            delete_stream: false,
        }
    }

    pub fn init() {
        // inspector_id = snort::FlowData::create_flow_data_id();
        // Stub for now
    }

    pub fn is_mid_frame(&self) -> bool {
        // Stub for now
        false
    }

    pub fn was_server_settings_received(&self) -> bool {
        self.server_settings_frame_received
    }

    pub fn set_server_settings_received(&mut self) {
        self.server_settings_frame_received = true;
    }

    pub fn is_processing_partial_header(&self) -> bool {
        self.processing_partial_header
    }
}

/// Http2FlowStreamIntf (ground: Http2FlowStreamIntf).
pub struct Http2FlowStreamIntf {
    // Stub for now
}

impl Http2FlowStreamIntf {
    pub fn new() -> Self {
        Self {}
    }
}
