//! http_stream_splitter_scan — ported from service_inspectors/http_inspect/http_stream_splitter_scan.cc (740 L)
//! Original: 740 lines @ fe29cbe7403a
//!
//! HTTP stream splitter scan implementation.
//!
//! Deviations (documented):
//! - Simplified cutter management (simplified state machine)
//! - Partial flush logic simplified
//! - Request size/line length computation simplified

/// HTTP section type (ground http_stream_splitter_scan.cc:93-123)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionType {
    Request,
    Status,
    Header,
    Trailer,
    BodyCl,
    BodyChunk,
    BodyOld,
    BodyHx,
    Discard,
    Abort,
}

/// HTTP source ID (ground http_stream_splitter_scan.cc:84)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceId {
    Client,
    Server,
}

/// HTTP scan result (ground http_stream_splitter_scan.cc:211-222)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanResult {
    NotFound,
    NotFoundAccelerate,
    NotFoundPartialPublish,
    Found,
    FoundPiece,
    FoundPending,
    Discard,
    DiscardPiece,
    Abort,
}

/// HTTP stream splitter status (ground http_stream_splitter_scan.cc:128-146)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamSplitterStatus {
    Search,
    Flush,
    Abort,
}

/// HTTP version ID (ground http_stream_splitter_scan.cc:200-206)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionId {
    NotPresent,
    V2_0,
    V3_0,
}

/// HTTP cutter (simplified)
pub trait HttpCutter {
    fn get_octets_seen(&self) -> u32;
    fn get_num_flush(&self) -> u32;
    fn get_num_excess(&self) -> u32;
    fn get_num_head_lines(&self) -> i32;
    fn get_is_broken_chunk(&self) -> bool;
    fn get_num_good_chunks(&self) -> u32;
    fn cut(&mut self, data: &[u8], length: u32) -> ScanResult;
}

/// HTTP flow data (simplified)
#[derive(Debug)]
pub struct HttpFlowData {
    pub section_type: [SectionType; 2],
    pub type_expected: [SectionType; 2],
    pub tcp_close: [bool; 2],
    pub num_excess: [u32; 2],
    pub num_head_lines: [i32; 2],
    pub is_broken_chunk: [bool; 2],
    pub num_good_chunks: [u32; 2],
    pub octets_expected: [u32; 2],
    pub octets_seen: [u32; 2],
    pub partial_flush_counter: u32,
    pub for_httpx: bool,
}

impl HttpFlowData {
    pub fn new() -> Self {
        Self {
            section_type: [SectionType::Request, SectionType::Status],
            type_expected: [SectionType::Request, SectionType::Status],
            tcp_close: [false, false],
            num_excess: [0, 0],
            num_head_lines: [0, 0],
            is_broken_chunk: [false, false],
            num_good_chunks: [0, 0],
            octets_expected: [0, 0],
            octets_seen: [0, 0],
            partial_flush_counter: 0,
            for_httpx: false,
        }
    }
}

impl Default for HttpFlowData {
    fn default() -> Self {
        Self::new()
    }
}

/// HTTP stream splitter (simplified)
#[derive(Debug)]
pub struct HttpStreamSplitter {
    max_octets: u32,
}

impl HttpStreamSplitter {
    pub fn new() -> Self {
        Self {
            max_octets: 65536,
        }
    }

    /// Check if section is body (ground http_stream_splitter_scan.cc:442)
    pub fn is_body(&self, section_type: SectionType) -> bool {
        matches!(section_type, SectionType::BodyCl | SectionType::BodyChunk | SectionType::BodyOld | SectionType::BodyHx)
    }

    /// Scan to terminator (ground http_stream_splitter_scan.cc:542-552)
    pub fn scan_to_terminator(&self, data: &[u8], limit: u32) -> u32 {
        let mut len = 0;
        while len < limit && data[len as usize] != b'\r' && data[len as usize] != b'\n' {
            len += 1;
        }
        len
    }

    /// Compute request line length (ground http_stream_splitter_scan.cc:521-540)
    pub fn compute_request_line_length(&self, cutter: &dyn HttpCutter, session_data: &HttpFlowData, section_size: u32, data: &[u8], cut_length: u32) -> u32 {
        if session_data.for_httpx {
            let suffix_len = 9u32; // " HTTP/1.1" length
            let line_len = self.scan_to_terminator(data, cut_length);

            if !data.is_empty() && line_len >= suffix_len + 1 &&
                &data[(line_len - suffix_len) as usize..line_len as usize] == b" HTTP/1.1" {
                return line_len - suffix_len - 1;
            }

            return line_len;
        }

        if cutter.get_num_excess() > section_size {
            return 0;
        }
        section_size - cutter.get_num_excess()
    }

    /// Compute request size (ground http_stream_splitter_scan.cc:554-570)
    pub fn compute_request_size(&self, _session_data: &HttpFlowData, _section_type: SectionType, current_size: u32) -> u32 {
        let base_size = 0u64; // Simplified: no transaction tracking

        let total_size = current_size as u64 + base_size;
        if total_size > u32::MAX as u64 {
            u32::MAX
        } else {
            total_size as u32
        }
    }

    /// Call cutter (ground http_stream_splitter_scan.cc:380-519)
    pub fn call_cutter(&self, session_data: &mut HttpFlowData, data: &[u8], length: u32, cutter: &mut dyn HttpCutter, source_id: SourceId) -> StreamSplitterStatus {
        let max_length = self.max_octets - cutter.get_octets_seen();
        let cut_length = std::cmp::min(length, max_length);
        let cut_result = cutter.cut(data, cut_length);

        match cut_result {
            ScanResult::NotFound | ScanResult::NotFoundAccelerate | ScanResult::NotFoundPartialPublish => {
                // Check if section is exhausted
                if cutter.get_octets_seen() == self.max_octets {
                    session_data.type_expected[source_id as usize] = SectionType::Abort;
                    return StreamSplitterStatus::Abort;
                }

                // Partial flush logic
                if cut_result == ScanResult::NotFoundAccelerate || cut_result == ScanResult::NotFoundPartialPublish {
                    return StreamSplitterStatus::Flush;
                }

                // Wait for more data
                StreamSplitterStatus::Search
            }
            ScanResult::Abort => {
                session_data.type_expected[source_id as usize] = SectionType::Abort;
                StreamSplitterStatus::Abort
            }
            ScanResult::Discard | ScanResult::DiscardPiece => {
                StreamSplitterStatus::Flush
            }
            ScanResult::Found | ScanResult::FoundPiece | ScanResult::FoundPending => {
                session_data.partial_flush_counter = 0;
                StreamSplitterStatus::Flush
            }
        }
    }

    /// Prepare flush (ground http_stream_splitter_scan.cc:56-86)
    pub fn prepare_flush(&self, session_data: &mut HttpFlowData, source_id: SourceId, section_type: SectionType, num_flushed: u32, num_excess: u32, num_head_lines: i32, is_broken_chunk: bool, num_good_chunks: u32, octets_seen: u32) {
        session_data.section_type[source_id as usize] = section_type;
        session_data.num_excess[source_id as usize] = num_excess;
        session_data.num_head_lines[source_id as usize] = num_head_lines;
        session_data.is_broken_chunk[source_id as usize] = is_broken_chunk;
        session_data.num_good_chunks[source_id as usize] = num_good_chunks;
        session_data.octets_expected[source_id as usize] = octets_seen + num_flushed;
    }
}

impl Default for HttpStreamSplitter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_flow_data_new() {
        let flow_data = HttpFlowData::new();
        assert_eq!(flow_data.section_type, [SectionType::Request, SectionType::Status]);
        assert!(!flow_data.tcp_close[0]);
        assert!(!flow_data.tcp_close[1]);
    }

    #[test]
    fn test_is_body() {
        let splitter = HttpStreamSplitter::new();
        
        assert!(splitter.is_body(SectionType::BodyCl));
        assert!(splitter.is_body(SectionType::BodyChunk));
        assert!(!splitter.is_body(SectionType::Request));
        assert!(!splitter.is_body(SectionType::Header));
    }

    #[test]
    fn test_scan_to_terminator() {
        let splitter = HttpStreamSplitter::new();
        let data = b"GET / HTTP/1.1\r\n";
        
        let len = splitter.scan_to_terminator(data, 100);
        assert_eq!(len, 14); // "GET / HTTP/1.1" length
    }

    #[test]
    fn test_scan_to_terminator_null() {
        let splitter = HttpStreamSplitter::new();
        let data: &[u8] = &[];
        
        // With empty data, limit should be 0
        let len = splitter.scan_to_terminator(data, 0);
        assert_eq!(len, 0);
    }

    #[test]
    fn test_compute_request_size() {
        let splitter = HttpStreamSplitter::new();
        let flow_data = HttpFlowData::new();
        
        let size = splitter.compute_request_size(&flow_data, SectionType::Request, 1000);
        assert_eq!(size, 1000);
    }

    #[test]
    fn test_prepare_flush() {
        let splitter = HttpStreamSplitter::new();
        let mut flow_data = HttpFlowData::new();
        
        splitter.prepare_flush(&mut flow_data, SourceId::Client, SectionType::Header, 100, 0, 0, false, 0, 50);
        
        assert_eq!(flow_data.section_type[SourceId::Client as usize], SectionType::Header);
        assert_eq!(flow_data.num_excess[SourceId::Client as usize], 0);
        assert_eq!(flow_data.octets_expected[SourceId::Client as usize], 150);
    }

    #[test]
    fn test_max_octets() {
        let splitter = HttpStreamSplitter::new();
        assert_eq!(splitter.max_octets, 65536);
    }
}