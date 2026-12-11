//! http_stream_splitter — ported from service_inspectors/http_inspect/http_stream_splitter.h (94 L)
//! Original: 94 lines @ fe29cbe7403a
//!
//! HTTP stream splitter implementation.
//!
//! Deviations (documented):
//! - Simplified integration with flow data (no HttpInspect dependency)
//! - Partial scan/reassemble logic (delegates to reassemble module)
//! - No partial flush support (simplified error handling)

use super::http_flow_data::HttpFlowData;
use super::http_stream_splitter_reassemble::{HttpStreamSplitterReassemble, StreamBuffer};

/// Stream splitter status (ground http_stream_splitter.h:44-50)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamSplitterStatus {
    Ok,
    Error,
    Abort,
}

/// HTTP stream splitter (ground http_stream_splitter.h:37-92)
#[derive(Debug)]
pub struct HttpStreamSplitter {
    /// Whether this is client-to-server or server-to-client
    pub is_client_to_server: bool,
    /// Source ID (0 = client, 1 = server)
    pub source_id: u32,
    /// Reassembly component
    reassembler: HttpStreamSplitterReassemble,
}

impl HttpStreamSplitter {
    /// Create a new stream splitter (ground http_stream_splitter.h:40-43)
    pub fn new(is_client_to_server: bool) -> Self {
        Self {
            is_client_to_server,
            source_id: if is_client_to_server { 0 } else { 1 },
            reassembler: HttpStreamSplitterReassemble::new(),
        }
    }

    /// Scan packet data (ground http_stream_splitter.h:44-47)
    /// Simplified: delegates to reassembler
    pub fn scan(&mut self, _flow: &mut HttpFlowData, data: &[u8], _flags: u32) -> StreamSplitterStatus {
        // Simplified: just pass data to reassembler
        // Real implementation would:
        // 1. Check section types
        // 2. Handle partial buffers
        // 3. Process through cutters
        // 4. Update flow state
        
        let mut output = Vec::new();
        self.reassembler.chunk_spray(data, &mut output);
        
        if output.is_empty() {
            StreamSplitterStatus::Ok
        } else {
            StreamSplitterStatus::Ok
        }
    }

    /// Reassemble data (ground http_stream_splitter.h:48-49)
    /// Delegates to reassembler
    pub fn reassemble(&mut self, data: &[u8], flags: u32) -> StreamBuffer {
        self.reassembler.reassemble(data, flags)
    }

    /// Finish processing (ground http_stream_splitter.h:50)
    /// Simplified: returns true (no cleanup needed in simplified version)
    pub fn finish(&mut self, _flow: &mut HttpFlowData) -> bool {
        // Simplified: no cleanup needed
        true
    }

    /// Prepare for partial flush (ground http_stream_splitter.h:51-54)
    /// Simplified: no-op in simplified version
    pub fn prep_partial_flush(&mut self, _flow: &mut HttpFlowData, _num_flush: u32) {
        // Simplified: no-op
    }

    /// Check if this is a PAF (Protocol Application Fragment) splitter
    /// Ground: http_stream_splitter.h:55
    pub fn is_paf(&self) -> bool {
        true
    }

    /// Get maximum octets (ground http_stream_splitter.h:60)
    /// Simplified: returns a reasonable default
    pub fn max(&self, _flow: &mut HttpFlowData) -> u32 {
        65535 // MAX_OCTETS
    }

    /// Go away (cleanup) (ground http_stream_splitter.h:61)
    /// Simplified: no-op
    pub fn go_away(&mut self) {
        // Simplified: no-op
    }
}

impl Default for HttpStreamSplitter {
    fn default() -> Self {
        Self::new(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_stream_splitter_new() {
        let splitter = HttpStreamSplitter::new(true);
        assert!(splitter.is_client_to_server);
        assert_eq!(splitter.source_id, 0);
    }

    #[test]
    fn test_http_stream_splitter_new_server() {
        let splitter = HttpStreamSplitter::new(false);
        assert!(!splitter.is_client_to_server);
        assert_eq!(splitter.source_id, 1);
    }

    #[test]
    fn test_http_stream_splitter_is_paf() {
        let splitter = HttpStreamSplitter::new(true);
        assert!(splitter.is_paf());
    }

    #[test]
    fn test_http_stream_splitter_max() {
        let splitter = HttpStreamSplitter::new(true);
        let mut flow = HttpFlowData::new(None);
        assert_eq!(splitter.max(&mut flow), 65535);
    }

    #[test]
    fn test_http_stream_splitter_reassemble() {
        let mut splitter = HttpStreamSplitter::new(true);
        let data = b"hello";
        let buf = splitter.reassemble(data, 0);
        assert_eq!(buf.length, 5);
    }

    #[test]
    fn test_http_stream_splitter_finish() {
        let mut splitter = HttpStreamSplitter::new(true);
        let mut flow = HttpFlowData::new(None);
        assert!(splitter.finish(&mut flow));
    }

    #[test]
    fn test_http_stream_splitter_default() {
        let splitter = HttpStreamSplitter::default();
        assert!(splitter.is_client_to_server);
    }
}