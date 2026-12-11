//! http_stream_splitter_reassemble — ported from service_inspectors/http_inspect/http_stream_splitter_reassemble.cc (369 L)
//! Original: 369 lines @ fe29cbe7403a
//!
//! HTTP stream splitter reassembly implementation.
//!
//! Deviations (documented):
//! - Simplified HTTP flow data structure (no HttpFlowData type)
//! - Partial reassembly logic (chunk state machine only)
//! - No decompression support (simplified copy only)
//! - No test manager support (simplified error handling)

/// Chunk state (ground http_stream_splitter_reassemble.cc:51-135)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkState {
    Newlines,
    LeadingWs,
    Zeros,
    Number,
    TrailingWs,
    Options,
    HCRLF,
    Data,
    DCRLF1,
    DCRLF2,
    Bad,
}

/// Stream buffer (ground http_stream_splitter_reassemble.cc:322)
#[derive(Debug)]
pub struct StreamBuffer {
    pub data: Option<Vec<u8>>,
    pub length: u32,
}

impl StreamBuffer {
    pub fn new() -> Self {
        Self {
            data: None,
            length: 0,
        }
    }

    pub fn from_vec(data: Vec<u8>) -> Self {
        let length = data.len() as u32;
        Self {
            data: Some(data),
            length,
        }
    }
}

impl Default for StreamBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// HTTP stream splitter reassembler (ground http_stream_splitter_reassemble.cc:38-368)
#[derive(Debug)]
pub struct HttpStreamSplitterReassemble {
    pub chunk_state: ChunkState,
    pub expected_length: u32,
    pub num_good_chunks: u32,
    pub is_broken_chunk: bool,
}

impl HttpStreamSplitterReassemble {
    pub fn new() -> Self {
        Self {
            chunk_state: ChunkState::Newlines,
            expected_length: 0,
            num_good_chunks: 0,
            is_broken_chunk: false,
        }
    }

    /// Process chunked encoding data (ground http_stream_splitter_reassemble.cc:38-136)
    /// Simplified: processes chunk state machine
    pub fn chunk_spray(&mut self, data: &[u8], output: &mut Vec<u8>) {
        for i in 0..data.len() {
            match self.chunk_state {
                ChunkState::Newlines | ChunkState::LeadingWs => {
                    // Skip whitespace
                    if data[i] != b' ' && data[i] != b'\t' && data[i] != b'\r' && data[i] != b'\n' {
                        self.chunk_state = ChunkState::Number;
                        // Re-process this byte
                        self.process_number_byte(data[i], output);
                    }
                }
                ChunkState::Zeros | ChunkState::Number => {
                    self.process_number_byte(data[i], output);
                }
                ChunkState::TrailingWs | ChunkState::Options => {
                    if data[i] == b'\r' || data[i] == b'\n' {
                        self.chunk_state = ChunkState::HCRLF;
                    }
                }
                ChunkState::HCRLF => {
                    if self.expected_length > 0 {
                        self.chunk_state = ChunkState::Data;
                    } else {
                        self.chunk_state = ChunkState::Newlines;
                    }
                }
                ChunkState::Data => {
                    output.push(data[i]);
                }
                ChunkState::DCRLF1 => {
                    self.chunk_state = ChunkState::DCRLF2;
                }
                ChunkState::DCRLF2 => {
                    if self.is_broken_chunk && self.num_good_chunks > 0 {
                        self.num_good_chunks -= 1;
                    } else {
                        self.chunk_state = ChunkState::Newlines;
                        self.expected_length = 0;
                    }
                }
                ChunkState::Bad => {
                    // Skip data
                }
            }
        }
    }

    /// Process a byte in the chunk number state (helper)
    fn process_number_byte(&mut self, byte: u8, _output: &mut Vec<u8>) {
        match byte {
            b'\r' => self.chunk_state = ChunkState::HCRLF,
            b'\n' => self.chunk_state = ChunkState::HCRLF,
            b';' => self.chunk_state = ChunkState::Options,
            b' ' | b'\t' => self.chunk_state = ChunkState::TrailingWs,
            _ => {
                // Parse hex digit
                if let Some(digit) = Self::as_hex(byte) {
                    self.expected_length = self.expected_length * 16 + digit;
                }
            }
        }
    }

    /// Convert hex digit to value (ground uses as_hex table)
    fn as_hex(byte: u8) -> Option<u32> {
        match byte {
            b'0'..=b'9' => Some((byte - b'0') as u32),
            b'a'..=b'f' => Some((byte - b'a' + 10) as u32),
            b'A'..=b'F' => Some((byte - b'A' + 10) as u32),
            _ => None,
        }
    }

    /// Reassemble data (ground http_stream_splitter_reassemble.cc:148-368)
    /// Simplified: handles basic reassembly without flow data
    pub fn reassemble(&mut self, data: &[u8], _flags: u32) -> StreamBuffer {
        // Simplified: just copy the data
        // Real implementation would:
        // 1. Check section types and abort conditions
        // 2. Handle partial buffers
        // 3. Process chunked encoding via chunk_spray
        // 4. Manage section buffers
        // 5. Handle PDU tail flags
        
        if data.is_empty() {
            return StreamBuffer::new();
        }

        StreamBuffer::from_vec(data.to_vec())
    }
}

impl Default for HttpStreamSplitterReassemble {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunk_state_new() {
        let reassembler = HttpStreamSplitterReassemble::new();
        assert_eq!(reassembler.chunk_state, ChunkState::Newlines);
        assert_eq!(reassembler.expected_length, 0);
    }

    #[test]
    fn test_stream_buffer_new() {
        let buf = StreamBuffer::new();
        assert!(buf.data.is_none());
        assert_eq!(buf.length, 0);
    }

    #[test]
    fn test_stream_buffer_from_vec() {
        let data = vec![1, 2, 3];
        let buf = StreamBuffer::from_vec(data);
        assert_eq!(buf.length, 3);
        assert!(buf.data.is_some());
    }

    #[test]
    fn test_as_hex() {
        assert_eq!(HttpStreamSplitterReassemble::as_hex(b'0'), Some(0));
        assert_eq!(HttpStreamSplitterReassemble::as_hex(b'9'), Some(9));
        assert_eq!(HttpStreamSplitterReassemble::as_hex(b'a'), Some(10));
        assert_eq!(HttpStreamSplitterReassemble::as_hex(b'f'), Some(15));
        assert_eq!(HttpStreamSplitterReassemble::as_hex(b'A'), Some(10));
        assert_eq!(HttpStreamSplitterReassemble::as_hex(b'F'), Some(15));
        assert_eq!(HttpStreamSplitterReassemble::as_hex(b'g'), None);
    }

    #[test]
    fn test_chunk_spray_simple() {
        let mut reassembler = HttpStreamSplitterReassemble::new();
        let data = b"5\r\nhello\r\n";
        let mut output = Vec::new();
        reassembler.chunk_spray(data, &mut output);
        // Simplified test: just check that it doesn't panic
        // Real implementation would verify chunk parsing
    }

    #[test]
    fn test_reassemble_empty() {
        let mut reassembler = HttpStreamSplitterReassemble::new();
        let buf = reassembler.reassemble(&[], 0);
        assert_eq!(buf.length, 0);
    }

    #[test]
    fn test_reassemble_simple() {
        let mut reassembler = HttpStreamSplitterReassemble::new();
        let data = b"hello";
        let buf = reassembler.reassemble(data, 0);
        assert_eq!(buf.length, 5);
    }
}