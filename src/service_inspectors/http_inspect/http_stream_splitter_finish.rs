#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! http_stream_splitter_finish — ported from service_inspectors/http_inspect/http_stream_splitter_finish.cc (265 L)
//! Original: 265 lines @ fe29cbe7403a
//!
//! HTTP stream splitter finish processing.
//!
//! Deviations (documented):
//! - Simplified flow data access (direct fields instead of C++ FlowData hierarchy)
//! - File processing and MIME finalization stubbed for Rust integration
//! - Event publishing simplified

/// Section type (ground http_stream_splitter_finish.cc uses SEC_* constants)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionType {
    Abort,
    NotCompute,
    BodyCl,
    BodyChunk,
    Request,
    Status,
    Header,
}

/// Source ID
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceId {
    Client,
    Server,
}

/// Partial flush type (ground http_stream_splitter_finish.cc:240)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartialFlushType {
    Normal,
    Excess,
    HeadLines,
    BrokenChunk,
}

/// Stream splitter finish state (simplified)
#[derive(Debug)]
pub struct StreamSplitterFinish {
    tcp_close: [bool; 2],
    type_expected: [SectionType; 2],
    section_type: [SectionType; 2],
    partial_raw_bytes: [u32; 2],
    octets_seen: [u32; 2],
    file_depth_remaining: [u32; 2],
    publish_depth_remaining: [u32; 2],
    publish_octets: [u32; 2],
    partial_flush: [PartialFlushType; 2],
}

impl StreamSplitterFinish {
    pub fn new() -> Self {
        Self {
            tcp_close: [false; 2],
            type_expected: [SectionType::NotCompute; 2],
            section_type: [SectionType::NotCompute; 2],
            partial_raw_bytes: [0; 2],
            octets_seen: [0; 2],
            file_depth_remaining: [0; 2],
            publish_depth_remaining: [0; 2],
            publish_octets: [0; 2],
            partial_flush: [PartialFlushType::Normal; 2],
        }
    }

    /// Check if finish should abort (ground http_stream_splitter_finish.cc:74-84)
    pub fn should_abort(&self, source_id: SourceId) -> bool {
        let idx = match source_id {
            SourceId::Client => 0,
            SourceId::Server => 1,
        };

        if self.type_expected[idx] == SectionType::Abort {
            return true;
        }

        if self.tcp_close[idx] {
            return true;
        }

        false
    }

    /// Check if section type is not compute (ground http_stream_splitter_finish.cc:87-88)
    pub fn is_not_compute(&self, source_id: SourceId) -> bool {
        let idx = match source_id {
            SourceId::Client => 0,
            SourceId::Server => 1,
        };

        // Ground code: if (session_data->section_type[source_id] != SEC__NOT_COMPUTE) return true;
        // So we return true when section_type is NOT NotCompute
        self.section_type[idx] != SectionType::NotCompute
    }

    /// Check for truncated body (ground http_stream_splitter_finish.cc:90-99)
    pub fn check_truncated_body(&self, source_id: SourceId) -> Option<&'static str> {
        let idx = match source_id {
            SourceId::Client => 0,
            SourceId::Server => 1,
        };

        match self.type_expected[idx] {
            SectionType::BodyCl => Some("INF_TRUNCATED_MSG_BODY_CL"),
            SectionType::BodyChunk => Some("INF_TRUNCATED_MSG_BODY_CHUNK"),
            _ => None,
        }
    }

    /// Check for partial start line (ground http_stream_splitter_finish.cc:104-128)
    pub fn check_partial_start(&self, source_id: SourceId) -> bool {
        let idx = match source_id {
            SourceId::Client => 0,
            SourceId::Server => 1,
        };

        // Simplified: check if there's leftover data
        self.octets_seen[idx] > self.partial_raw_bytes[idx] &&
        (self.type_expected[idx] == SectionType::Request || self.type_expected[idx] == SectionType::Status)
    }

    /// Check for empty header section (ground http_stream_splitter_finish.cc:133-140)
    pub fn check_empty_header(&self, source_id: SourceId) -> bool {
        let idx = match source_id {
            SourceId::Client => 0,
            SourceId::Server => 1,
        };

        self.type_expected[idx] == SectionType::Header &&
        self.octets_seen[idx] == 0
    }

    /// Check if file processing should finalize (ground http_stream_splitter_finish.cc:143-234)
    pub fn should_finalize_file(&self, source_id: SourceId) -> bool {
        let idx = match source_id {
            SourceId::Client => 0,
            SourceId::Server => 1,
        };

        self.octets_seen[idx] == self.partial_raw_bytes[idx] &&
        self.file_depth_remaining[idx] > 0
    }

    /// Check if body should be published (ground http_stream_splitter_finish.cc:200-232)
    pub fn should_publish_body(&self, source_id: SourceId) -> bool {
        let idx = match source_id {
            SourceId::Client => 0,
            SourceId::Server => 1,
        };

        self.publish_depth_remaining[idx] > 0
    }

    /// Prepare partial flush (ground http_stream_splitter_finish.cc:239-265)
    pub fn prep_partial_flush(&mut self, source_id: SourceId, flush_type: PartialFlushType) {
        let idx = match source_id {
            SourceId::Client => 0,
            SourceId::Server => 1,
        };

        self.partial_flush[idx] = flush_type;
    }
}

impl Default for StreamSplitterFinish {
    fn default() -> Self {
        Self::new()
    }
}

/// Body publish depth constant (ground http_stream_splitter_finish.cc:218)
pub const BODY_PUBLISH_DEPTH: u32 = 1024 * 1024; // 1 MB

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stream_splitter_finish_new() {
        let finish = StreamSplitterFinish::new();
        assert!(!finish.tcp_close[0]);
        assert!(!finish.tcp_close[1]);
    }

    #[test]
    fn test_should_abort() {
        let mut finish = StreamSplitterFinish::new();
        
        // No abort initially
        assert!(!finish.should_abort(SourceId::Client));
        
        // Abort when type_expected is Abort
        finish.type_expected[0] = SectionType::Abort;
        assert!(finish.should_abort(SourceId::Client));
    }

    #[test]
    fn test_is_not_compute() {
        let mut finish = StreamSplitterFinish::new();
        
        // Initially section_type is NotCompute, so is_not_compute returns false
        // (ground: if section_type != SEC__NOT_COMPUTE, return true - meaning it IS compute)
        assert!(!finish.is_not_compute(SourceId::Client));
        
        // When section_type is set to Header, it IS compute, so is_not_compute returns true
        finish.section_type[0] = SectionType::Header;
        assert!(finish.is_not_compute(SourceId::Client));
    }

    #[test]
    fn test_check_truncated_body() {
        let mut finish = StreamSplitterFinish::new();
        
        // No truncation initially
        assert!(finish.check_truncated_body(SourceId::Client).is_none());
        
        // Truncated body when type_expected is BodyCl
        finish.type_expected[0] = SectionType::BodyCl;
        assert!(finish.check_truncated_body(SourceId::Client).is_some());
    }

    #[test]
    fn test_check_partial_start() {
        let mut finish = StreamSplitterFinish::new();
        
        // No partial start initially
        assert!(!finish.check_partial_start(SourceId::Client));
        
        // Partial start when there's leftover data and type is Request
        finish.octets_seen[0] = 100;
        finish.partial_raw_bytes[0] = 50;
        finish.type_expected[0] = SectionType::Request;
        assert!(finish.check_partial_start(SourceId::Client));
    }

    #[test]
    fn test_check_empty_header() {
        let mut finish = StreamSplitterFinish::new();
        
        // No empty header initially
        assert!(!finish.check_empty_header(SourceId::Client));
        
        // Empty header when type is Header and no octets seen
        finish.type_expected[0] = SectionType::Header;
        finish.octets_seen[0] = 0;
        assert!(finish.check_empty_header(SourceId::Client));
    }

    #[test]
    fn test_should_finalize_file() {
        let mut finish = StreamSplitterFinish::new();
        
        // No finalize initially
        assert!(!finish.should_finalize_file(SourceId::Client));
        
        // Finalize when octets match and file depth > 0
        finish.octets_seen[0] = 100;
        finish.partial_raw_bytes[0] = 100;
        finish.file_depth_remaining[0] = 1;
        assert!(finish.should_finalize_file(SourceId::Client));
    }

    #[test]
    fn test_should_publish_body() {
        let mut finish = StreamSplitterFinish::new();
        
        // No publish initially
        assert!(!finish.should_publish_body(SourceId::Client));
        
        // Publish when depth > 0
        finish.publish_depth_remaining[0] = 1;
        assert!(finish.should_publish_body(SourceId::Client));
    }

    #[test]
    fn test_prep_partial_flush() {
        let mut finish = StreamSplitterFinish::new();
        
        finish.prep_partial_flush(SourceId::Client, PartialFlushType::Excess);
        assert_eq!(finish.partial_flush[0], PartialFlushType::Excess);
    }
}