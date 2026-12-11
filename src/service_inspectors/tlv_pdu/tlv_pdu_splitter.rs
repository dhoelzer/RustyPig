//! tlv_pdu_splitter — ported from service_inspectors/tlv_pdu/tlv_pdu_splitter.cc (138 L)
//! Original: 138 lines @ fe29cbe7403a
//!
//! TLV PDU splitter implementation for stream reassembly.
//!
//! Deviations (documented):
//! - Simplified splitter structure (direct field access instead of C++ class hierarchy)
//! - Scan logic simplified for Rust integration
//! - StreamSplitter::Status enum defined locally

/// TLV PDU splitter configuration
#[derive(Debug, Clone)]
pub struct TlvPduSplitterConfig {
    pub offset: usize,
    pub size: usize,
    pub skip: usize,
    pub max_pipelined: usize,
    pub relative: bool,
}

impl Default for TlvPduSplitterConfig {
    fn default() -> Self {
        Self {
            offset: 0,
            size: 2,
            skip: 0,
            max_pipelined: 10,
            relative: false,
        }
    }
}

/// Stream splitter status (ground StreamSplitter::Status)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamSplitterStatus {
    Search,
    Flush,
    Abort,
}

/// TLV PDU splitter
#[derive(Debug)]
pub struct TlvPduSplitter {
    pub config: TlvPduSplitterConfig,
    value: u32,
    index: usize,
}

impl TlvPduSplitter {
    pub fn new(config: TlvPduSplitterConfig) -> Self {
        Self {
            config,
            value: 0,
            index: 0,
        }
    }

    /// Reset scan state (ground tlv_pdu_splitter.cc:35-39: scan_reset)
    pub fn scan_reset(&mut self) {
        self.value = 0;
        self.index = 0;
    }

    /// Scan once for a TLV PDU (ground tlv_pdu_splitter.cc:41-70: scan_once)
    fn scan_once(&mut self, prefix: usize, data: &mut &[u8], len: &mut u32, fp: &mut u32) -> bool {
        // Tag
        while self.index < self.config.offset && *len > 0 {
            self.index += 1;
            *data = &data[1..];
            *len -= 1;
        }

        // Length
        while self.index < prefix && *len > 0 {
            self.value <<= 8;
            self.value |= data[0] as u32;
            self.index += 1;
            *data = &data[1..];
            *len -= 1;
        }

        // Not enough data
        if self.index < prefix {
            return false;
        }

        // Full TLV found
        *fp = self.value;
        self.scan_reset();

        true
    }

    /// Scan for TLV PDUs (ground tlv_pdu_splitter.cc:72-138: scan)
    pub fn scan(&mut self, data: &[u8], len: u32) -> (StreamSplitterStatus, u32) {
        let mut fp: u32 = 0;
        let _guard = data.len();
        let prefix = self.config.offset + self.config.size;
        let header = self.config.offset + self.config.size + self.config.skip;

        let mut pdus = self.config.max_pipelined;
        let mut carry = self.index as u32;
        let mut fpc: u32 = 0;

        let mut data_slice = data;
        let mut len_remaining = len;

        // Try to find as many as possible in the current segment
        while !data_slice.is_empty() && pdus > 0 {
            if !self.scan_once(prefix, &mut data_slice, &mut len_remaining, &mut fpc) {
                break;
            }

            pdus -= 1;

            if self.config.relative {
                if fpc > u32::MAX - header as u32 {
                    return (StreamSplitterStatus::Abort, fp);
                }
                fpc += header as u32;
            } else if fpc < header as u32 {
                return (StreamSplitterStatus::Abort, fp);
            }

            if fpc < carry {
                return (StreamSplitterStatus::Abort, fp);
            }

            // Adjust for data found in the previous scan
            fpc -= carry;
            carry = 0;

            // Do not delay flush if a complete TLV has become available in the current scan
            if fp > 0 && fpc > len_remaining {
                break;
            }

            // Proceed to the next TLV
            fp += fpc;

            if fpc > len_remaining {
                break;
            }

            data_slice = &data_slice[fpc as usize..];
            len_remaining -= fpc;
        }

        if fp == 0 {
            return (StreamSplitterStatus::Search, fp);
        }

        self.scan_reset();

        (StreamSplitterStatus::Flush, fp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tlv_pdu_splitter_config_default() {
        let config = TlvPduSplitterConfig::default();
        assert_eq!(config.offset, 0);
        assert_eq!(config.size, 2);
        assert_eq!(config.skip, 0);
        assert_eq!(config.max_pipelined, 10);
        assert!(!config.relative);
    }

    #[test]
    fn test_tlv_pdu_splitter_new() {
        let config = TlvPduSplitterConfig::default();
        let splitter = TlvPduSplitter::new(config);
        assert_eq!(splitter.value, 0);
        assert_eq!(splitter.index, 0);
    }

    #[test]
    fn test_tlv_pdu_splitter_scan_reset() {
        let config = TlvPduSplitterConfig::default();
        let mut splitter = TlvPduSplitter::new(config);
        
        splitter.value = 100;
        splitter.index = 50;
        
        splitter.scan_reset();
        
        assert_eq!(splitter.value, 0);
        assert_eq!(splitter.index, 0);
    }

    #[test]
    fn test_tlv_pdu_splitter_scan_simple() {
        let config = TlvPduSplitterConfig {
            offset: 0,
            size: 2,
            skip: 0,
            max_pipelined: 10,
            relative: false,
        };
        
        let mut splitter = TlvPduSplitter::new(config);
        
        // Data: [0x00, 0x05, ...] - TLV with length 5
        let data = vec![0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05];
        
        let (status, fp) = splitter.scan(&data, data.len() as u32);
        
        // Should find the TLV
        assert_eq!(status, StreamSplitterStatus::Flush);
        assert_eq!(fp, 5);
    }

    #[test]
    fn test_tlv_pdu_splitter_scan_not_enough_data() {
        let config = TlvPduSplitterConfig::default();
        let mut splitter = TlvPduSplitter::new(config);
        
        // Data: [0x00] - not enough for a full TLV
        let data = vec![0x00];
        
        let (status, fp) = splitter.scan(&data, data.len() as u32);
        
        // Should not find a complete TLV
        assert_eq!(status, StreamSplitterStatus::Search);
        assert_eq!(fp, 0);
    }

    #[test]
    fn test_tlv_pdu_splitter_scan_multiple() {
        let config = TlvPduSplitterConfig {
            offset: 0,
            size: 2,
            skip: 0,
            max_pipelined: 10,
            relative: false,
        };
        
        let mut splitter = TlvPduSplitter::new(config);
        
        // Data: [0x00, 0x03, 0x01, 0x02, 0x03, 0x00, 0x02, 0x04, 0x05]
        // Two TLVs: length 3 and length 2
        let data = vec![0x00, 0x03, 0x01, 0x02, 0x03, 0x00, 0x02, 0x04, 0x05];
        
        let (status, fp) = splitter.scan(&data, data.len() as u32);
        
        // Should find the TLVs
        assert_eq!(status, StreamSplitterStatus::Flush);
        assert!(fp > 0);
    }
}