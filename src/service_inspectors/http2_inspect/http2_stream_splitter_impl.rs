#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! http2_stream_splitter_impl — ported from service_inspectors/http2_inspect/http2_stream_splitter_impl.cc (597 L)
//! Original: 597 lines @ fe29cbe7403a
//!
//! HTTP/2 stream splitter implementation.
//!
//! Deviations (documented):
//! - Simplified frame parsing (simplified state machine)
//! - Stream reassembly simplified
//! - Injection status simplified

/// HTTP/2 frame header length (ground http2_stream_splitter_impl.cc:181)
pub const FRAME_HEADER_LENGTH: usize = 9;

/// HTTP/2 maximum octets (ground http2_stream_splitter_impl.cc:320)
pub const MAX_OCTETS: u32 = 16384;

/// HTTP/2 maximum stream injection status (ground http2_stream_splitter_impl.cc:45)
pub const MAX_STREAM_INJECTION_STATUS: usize = 100;

/// HTTP/2 preface (ground http2_stream_splitter_impl.cc:56-57)
pub const HTTP2_CONNECTION_PREFIX: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// HTTP/2 frame type (simplified)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http2FrameType {
    Data,
    Headers,
    PushPromise,
    Continuation,
    Other,
}

/// HTTP/2 frame flags (simplified)
#[derive(Debug, Clone, Copy, Default)]
pub struct Http2FrameFlags {
    pub end_stream: bool,
    pub end_headers: bool,
    pub padded: bool,
    pub priority: bool,
}

/// HTTP/2 stream state (simplified)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http2StreamState {
    Idle,
    Open,
    ExpectHeaders,
    Error,
}

/// HTTP/2 source ID (ground http2_stream_splitter_impl.cc:84)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceId {
    Client,
    Server,
}

/// HTTP/2 injection status (ground http2_stream_splitter_impl.cc:73-91)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectionStatus {
    Blocked,
    Allowed,
}

/// HTTP/2 scan state (ground http2_stream_splitter_impl.cc:172)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanState {
    FrameHeader,
    PaddingLength,
    Data,
    EmptyData,
}

/// HTTP/2 validation result (ground http2_stream_splitter_impl.cc:49)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationResult {
    Good,
    Bad,
    TBD,
}

/// HTTP/2 stream (simplified)
#[derive(Debug)]
pub struct Http2Stream {
    pub state: [Http2StreamState; 2],
}

impl Http2Stream {
    pub fn new() -> Self {
        Self {
            state: [Http2StreamState::Idle, Http2StreamState::Idle],
        }
    }

    pub fn get_state(&self, source_id: SourceId) -> Http2StreamState {
        self.state[source_id as usize]
    }

    pub fn set_state(&mut self, source_id: SourceId, state: Http2StreamState) {
        self.state[source_id as usize] = state;
    }

    pub fn is_open(&self, source_id: SourceId) -> bool {
        self.get_state(source_id) == Http2StreamState::Open
    }
}

impl Default for Http2Stream {
    fn default() -> Self {
        Self::new()
    }
}

/// HTTP/2 flow data (simplified)
#[derive(Debug)]
pub struct Http2FlowData {
    pub current_stream: [u32; 2],
    pub preface: [bool; 2],
    pub preface_octets_seen: [u32; 2],
    pub header_octets_seen: [u32; 2],
    pub scan_remaining_frame_octets: [u32; 2],
    pub continuation_expected: [bool; 2],
    pub scan_state: [ScanState; 2],
    pub frame_type: [Http2FrameType; 2],
    pub scan_frame_header: [[u8; FRAME_HEADER_LENGTH]; 2],
    pub streams: Vec<Option<Http2Stream>>,
    pub abort_flow: [bool; 2],
    pub running_total: [u32; 2],
    pub bytes_scanned: [u32; 2],
}

impl Http2FlowData {
    pub fn new() -> Self {
        Self {
            current_stream: [0, 0],
            preface: [true, true],
            preface_octets_seen: [0, 0],
            header_octets_seen: [0, 0],
            scan_remaining_frame_octets: [0, 0],
            continuation_expected: [false, false],
            scan_state: [ScanState::FrameHeader, ScanState::FrameHeader],
            frame_type: [Http2FrameType::Other, Http2FrameType::Other],
            scan_frame_header: [[0; FRAME_HEADER_LENGTH]; 2],
            streams: Vec::new(),
            abort_flow: [false, false],
            running_total: [0, 0],
            bytes_scanned: [0, 0],
        }
    }

    pub fn find_stream(&self, stream_id: u32) -> Option<&Http2Stream> {
        self.streams.get(stream_id as usize).and_then(|s| s.as_ref())
    }
}

impl Default for Http2FlowData {
    fn default() -> Self {
        Self::new()
    }
}

/// HTTP/2 stream splitter (simplified)
#[derive(Debug)]
pub struct Http2StreamSplitter {
    stream_injection_status: Vec<(u32, InjectionStatus)>,
}

impl Http2StreamSplitter {
    pub fn new() -> Self {
        Self {
            stream_injection_status: Vec::new(),
        }
    }

    /// Validate preface (ground http2_stream_splitter_impl.cc:51-71)
    pub fn validate_preface(&self, data: &[u8], octets_seen: u32) -> ValidationResult {
        if octets_seen >= 24 {
            return ValidationResult::Bad;
        }

        let count = std::cmp::min(data.len(), (24 - octets_seen) as usize);
        
        for i in 0..count {
            if data[i] != HTTP2_CONNECTION_PREFIX[(octets_seen + i as u32) as usize] {
                return ValidationResult::Bad;
            }
        }

        if (octets_seen + count as u32) < 24 {
            return ValidationResult::TBD;
        }

        ValidationResult::Good
    }

    /// Determine injection status (ground http2_stream_splitter_impl.cc:73-91)
    pub fn determine_injection_status(&self, session_data: &Http2FlowData, frame_type: Http2FrameType, stream_id: u32) -> InjectionStatus {
        if frame_type != Http2FrameType::Headers {
            return InjectionStatus::Blocked;
        }

        if let Some(stream) = session_data.find_stream(stream_id) {
            if stream.get_state(SourceId::Server) == Http2StreamState::ExpectHeaders {
                return InjectionStatus::Allowed;
            }
        } else {
            // Check if we have some unflushed data from client
            let client_stream_id = session_data.current_stream[SourceId::Client as usize];
            if client_stream_id == stream_id {
                return InjectionStatus::Allowed;
            }
        }

        InjectionStatus::Blocked
    }

    /// Get frame type from header (simplified)
    pub fn get_frame_type(&self, header: &[u8; FRAME_HEADER_LENGTH]) -> Http2FrameType {
        if header.len() < 3 {
            return Http2FrameType::Other;
        }

        match header[2] {
            0 => Http2FrameType::Data,
            1 => Http2FrameType::Headers,
            5 => Http2FrameType::PushPromise,
            9 => Http2FrameType::Continuation,
            _ => Http2FrameType::Other,
        }
    }

    /// Get frame length from header (simplified)
    pub fn get_frame_length(&self, header: &[u8; FRAME_HEADER_LENGTH]) -> u32 {
        if header.len() < 3 {
            return 0;
        }

        ((header[0] as u32) << 16) | ((header[1] as u32) << 8) | header[2] as u32
    }

    /// Get frame flags from header (simplified)
    pub fn get_frame_flags(&self, header: &[u8; FRAME_HEADER_LENGTH]) -> Http2FrameFlags {
        if header.len() < 9 {
            return Http2FrameFlags::default();
        }

        Http2FrameFlags {
            end_stream: (header[3] & 0x1) != 0,
            end_headers: (header[3] & 0x4) != 0,
            padded: (header[3] & 0x8) != 0,
            priority: (header[3] & 0x20) != 0,
        }
    }

    /// Get stream ID from header (simplified)
    pub fn get_stream_id_from_header(&self, header: &[u8; FRAME_HEADER_LENGTH]) -> u32 {
        if header.len() < 9 {
            return 0;
        }

        ((header[4] as u32) << 24) | ((header[5] as u32) << 16) | 
        ((header[6] as u32) << 8) | header[7] as u32
    }
}

impl Default for Http2StreamSplitter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http2_flow_data_new() {
        let flow_data = Http2FlowData::new();
        assert_eq!(flow_data.current_stream, [0, 0]);
        assert!(flow_data.preface[0]);
        assert!(flow_data.preface[1]);
    }

    #[test]
    fn test_validate_preface_good() {
        let splitter = Http2StreamSplitter::new();
        let result = splitter.validate_preface(HTTP2_CONNECTION_PREFIX, 0);
        assert_eq!(result, ValidationResult::Good);
    }

    #[test]
    fn test_validate_preface_bad() {
        let splitter = Http2StreamSplitter::new();
        let data = b"INVALID";
        let result = splitter.validate_preface(data, 0);
        assert_eq!(result, ValidationResult::Bad);
    }

    #[test]
    fn test_validate_preface_tbd() {
        let splitter = Http2StreamSplitter::new();
        let data = b"PRI";
        let result = splitter.validate_preface(data, 0);
        assert_eq!(result, ValidationResult::TBD);
    }

    #[test]
    fn test_get_frame_type() {
        let splitter = Http2StreamSplitter::new();
        let mut header = [0u8; FRAME_HEADER_LENGTH];
        
        header[2] = 0; // Data
        assert_eq!(splitter.get_frame_type(&header), Http2FrameType::Data);
        
        header[2] = 1; // Headers
        assert_eq!(splitter.get_frame_type(&header), Http2FrameType::Headers);
        
        header[2] = 9; // Continuation
        assert_eq!(splitter.get_frame_type(&header), Http2FrameType::Continuation);
    }

    #[test]
    fn test_get_frame_length() {
        let splitter = Http2StreamSplitter::new();
        let mut header = [0u8; FRAME_HEADER_LENGTH];
        
        header[0] = 0;
        header[1] = 0;
        header[2] = 100;
        assert_eq!(splitter.get_frame_length(&header), 100);
        
        header[0] = 1;
        header[1] = 0;
        header[2] = 0;
        assert_eq!(splitter.get_frame_length(&header), 65536);
    }

    #[test]
    fn test_get_stream_id_from_header() {
        let splitter = Http2StreamSplitter::new();
        let mut header = [0u8; FRAME_HEADER_LENGTH];
        
        header[4] = 0;
        header[5] = 0;
        header[6] = 1;
        header[7] = 0;
        assert_eq!(splitter.get_stream_id_from_header(&header), 256);
    }

    #[test]
    fn test_http2_stream() {
        let mut stream = Http2Stream::new();
        
        assert_eq!(stream.get_state(SourceId::Client), Http2StreamState::Idle);
        
        stream.set_state(SourceId::Client, Http2StreamState::Open);
        assert_eq!(stream.get_state(SourceId::Client), Http2StreamState::Open);
        assert!(stream.is_open(SourceId::Client));
    }

    #[test]
    fn test_constants() {
        assert_eq!(FRAME_HEADER_LENGTH, 9);
        assert_eq!(MAX_OCTETS, 16384);
        assert_eq!(HTTP2_CONNECTION_PREFIX, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    }
}