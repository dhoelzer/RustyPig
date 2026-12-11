//! rpc_decode — ported from service_inspectors/rpc_decode/rpc_decode.cc (942 L)
//! Original: 942 lines @ fe29cbe7403a
//!
//! RPC (Remote Procedure Call) protocol inspector.
//! Normalizes RPC requests by converting fragmented RPC messages into a continuous stream.
//! This helps defeat evasion techniques where attackers fragment RPC requests to hide
//! malicious strings from IDS detection.
//!
//! Deviations (documented):
//! - Simplified fragment reassembly (uses Vec instead of linked list)
//! - Some complex stream handling simplified
//! - Detection engine integration deferred

use std::collections::HashMap;

/// RPC fragment header size (4 bytes)
pub const RPC_FRAG_HDR_SIZE: usize = 4;

/// Maximum inspection depth
pub const MAX_INSPECT_DEPTH: usize = 16384;

/// Partial flush quantum for body serialization
pub const RPC_PARTIAL_FLUSH_QUANTUM: usize = 256;

/// RPC fragment types
pub const RPC_MMSG: u8 = 0;  // Call message
pub const RPC_MREPLY: u8 = 1;  // Reply message
pub const RPC_FRAG: u8 = 2;  // Fragment
pub const RPC_ABORT: u8 = 3;  // Abort
pub const RPC_LAST_FRAGMENT: u8 = 4;  // Last fragment

/// RPC chunk node for fragment reassembly
#[derive(Debug, Clone)]
pub struct RpcChunkNode {
    pub data: Vec<u8>,
    pub len: u32,
    pub allocated: u32,
}

impl RpcChunkNode {
    pub fn new(data: Vec<u8>) -> Self {
        let len = data.len() as u32;
        let allocated = len;
        Self { data, len, allocated }
    }
}

/// RPC session data
#[derive(Debug)]
pub struct RpcSsnData {
    pub active: bool,
    pub events: u32,
    pub cur_frag_len: u32,
    pub cur_frag_received: u32,
    pub chunks: Vec<RpcChunkNode>,
    pub body_buffered: u32,
    pub partial_serialized: u32,
    pub skip_record: bool,
    pub has_non_last_frag: bool,
    pub record_complete: bool,
    pub hdr_buf: [u8; RPC_FRAG_HDR_SIZE],
    pub hdr_bytes_buffered: u8,
}

impl RpcSsnData {
    pub fn new() -> Self {
        Self {
            active: false,
            events: 0,
            cur_frag_len: 0,
            cur_frag_received: 0,
            chunks: Vec::new(),
            body_buffered: 0,
            partial_serialized: 0,
            skip_record: false,
            has_non_last_frag: false,
            record_complete: false,
            hdr_buf: [0; RPC_FRAG_HDR_SIZE],
            hdr_bytes_buffered: 0,
        }
    }

    /// Add a chunk to the reassembly buffer
    pub fn add_chunk(&mut self, data: Vec<u8>) {
        let chunk = RpcChunkNode::new(data);
        self.body_buffered += chunk.len;
        self.chunks.push(chunk);
    }

    /// Get reassembled data
    pub fn get_reassembled(&self) -> Vec<u8> {
        let mut result = Vec::new();
        for chunk in &self.chunks {
            result.extend_from_slice(&chunk.data);
        }
        result
    }

    /// Clear reassembly buffer
    pub fn clear(&mut self) {
        self.chunks.clear();
        self.body_buffered = 0;
        self.partial_serialized = 0;
        self.has_non_last_frag = false;
        self.record_complete = false;
    }
}

impl Default for RpcSsnData {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract RPC fragment length from header
pub fn rpc_frag_len(data: &[u8]) -> u32 {
    if data.len() < 4 {
        return 0;
    }
    
    let value = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    value & 0x7FFFFFFF
}

/// Check if RPC fragment is the last fragment
pub fn is_last_fragment(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    
    // Last fragment has bit 31 set
    (data[0] & 0x80) != 0
}

/// Process RPC fragment
pub fn process_rpc_fragment(session: &mut RpcSsnData, data: &[u8]) -> Result<(), String> {
    if data.len() < RPC_FRAG_HDR_SIZE {
        return Err("RPC fragment too short".to_string());
    }

    let frag_len = rpc_frag_len(data);
    let is_last = is_last_fragment(data);

    if frag_len == 0 {
        return Err("Invalid RPC fragment length".to_string());
    }

    // Track fragment progress
    session.cur_frag_len = frag_len;
    session.cur_frag_received += (data.len() - RPC_FRAG_HDR_SIZE) as u32;

    // Add fragment data to reassembly buffer
    let fragment_data = data[RPC_FRAG_HDR_SIZE..].to_vec();
    session.add_chunk(fragment_data);

    if is_last {
        session.record_complete = true;
        session.has_non_last_frag = true;
    } else {
        session.has_non_last_frag = true;
    }

    Ok(())
}

/// Main RPC inspection entry point
pub fn snort_rpc_decode(session: &mut RpcSsnData, data: &[u8]) -> Result<(), String> {
    if data.len() < RPC_FRAG_HDR_SIZE {
        return Ok(()); // Not enough data for RPC header
    }

    // Check if this looks like an RPC message
    // RPC messages typically start with message type (0-3)
    let msg_type = data[0] >> 5;
    if msg_type > RPC_LAST_FRAGMENT {
        return Ok(()); // Not an RPC message
    }

    // Process the RPC fragment
    process_rpc_fragment(session, data)?;

    // Check if we should flush partial data
    if session.body_buffered - session.partial_serialized >= RPC_PARTIAL_FLUSH_QUANTUM as u32 {
        // In a full implementation, this would serialize to the detection buffer
        session.partial_serialized = session.body_buffered;
    }

    Ok(())
}

/// RPC flow data
#[derive(Debug)]
pub struct RpcFlowData {
    pub session: RpcSsnData,
}

impl RpcFlowData {
    pub fn new() -> Self {
        Self {
            session: RpcSsnData::new(),
        }
    }
}

impl Default for RpcFlowData {
    fn default() -> Self {
        Self::new()
    }
}

/// RPC inspector statistics
#[derive(Debug, Default)]
pub struct RpcStats {
    pub concurrent_sessions: u32,
    pub max_concurrent_sessions: u32,
    pub fragments_reassembled: u32,
    pub malformed_fragments: u32,
}

/// RPC inspector configuration
#[derive(Debug, Default, Clone)]
pub struct RpcConfig {
    pub enabled: bool,
    pub max_sessions: u32,
    pub max_inspect_depth: usize,
}

impl RpcConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            max_sessions: 1000,
            max_inspect_depth: MAX_INSPECT_DEPTH,
        }
    }
}

/// RPC inspector module
pub struct RpcInspector {
    pub config: RpcConfig,
    pub stats: RpcStats,
    pub sessions: HashMap<u64, RpcFlowData>,
}

impl RpcInspector {
    pub fn new() -> Self {
        Self {
            config: RpcConfig::new(),
            stats: RpcStats::default(),
            sessions: HashMap::new(),
        }
    }

    /// Create new session
    pub fn create_session(&mut self, flow_id: u64) -> &mut RpcFlowData {
        self.stats.concurrent_sessions += 1;
        if self.stats.max_concurrent_sessions < self.stats.concurrent_sessions {
            self.stats.max_concurrent_sessions = self.stats.concurrent_sessions;
        }

        self.sessions.entry(flow_id).or_insert_with(RpcFlowData::new)
    }

    /// Get session
    pub fn get_session(&self, flow_id: u64) -> Option<&RpcFlowData> {
        self.sessions.get(&flow_id)
    }

    /// Remove session
    pub fn remove_session(&mut self, flow_id: u64) -> Option<RpcFlowData> {
        if self.sessions.remove(&flow_id).is_some() {
            self.stats.concurrent_sessions = self.stats.concurrent_sessions.saturating_sub(1);
        }
        None
    }

    /// Process packet
    pub fn process_packet(&mut self, flow_id: u64, data: &[u8]) -> Result<(), String> {
        if !self.config.enabled {
            return Ok(());
        }

        // Get or create session
        let session = self.sessions.get_mut(&flow_id).ok_or("Session not found")?;
        
        snort_rpc_decode(&mut session.session, data)
    }
}

impl Default for RpcInspector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rpc_chunk_node_new() {
        let data = vec![1, 2, 3, 4];
        let chunk = RpcChunkNode::new(data.clone());
        assert_eq!(chunk.len, 4);
        assert_eq!(chunk.data, data);
    }

    #[test]
    fn test_rpc_ssn_data_new() {
        let session = RpcSsnData::new();
        assert!(!session.active);
        assert_eq!(session.cur_frag_len, 0);
        assert_eq!(session.chunks.len(), 0);
    }

    #[test]
    fn test_rpc_frag_len() {
        let data = [0x00, 0x00, 0x00, 0x64, 0x01, 0x02];
        assert_eq!(rpc_frag_len(&data), 100);
        
        // Test with last fragment bit set
        let data_last = [0x80, 0x00, 0x00, 0x64];
        assert_eq!(rpc_frag_len(&data_last), 100);
    }

    #[test]
    fn test_is_last_fragment() {
        let data = [0x00, 0x00, 0x00, 0x01];
        assert!(!is_last_fragment(&data));
        
        let data_last = [0x80, 0x00, 0x00, 0x01];
        assert!(is_last_fragment(&data_last));
    }

    #[test]
    fn test_rpc_session_add_chunk() {
        let mut session = RpcSsnData::new();
        session.add_chunk(vec![1, 2, 3]);
        session.add_chunk(vec![4, 5]);
        
        assert_eq!(session.body_buffered, 5);
        assert_eq!(session.chunks.len(), 2);
    }

    #[test]
    fn test_rpc_session_get_reassembled() {
        let mut session = RpcSsnData::new();
        session.add_chunk(vec![1, 2, 3]);
        session.add_chunk(vec![4, 5, 6]);
        
        let reassembled = session.get_reassembled();
        assert_eq!(reassembled, vec![1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn test_rpc_inspector_new() {
        let inspector = RpcInspector::new();
        assert!(inspector.config.enabled);
        assert_eq!(inspector.stats.concurrent_sessions, 0);
    }

    #[test]
    fn test_rpc_session_creation() {
        let mut inspector = RpcInspector::new();
        let _session = inspector.create_session(123);
        assert_eq!(inspector.stats.concurrent_sessions, 1);
        assert_eq!(inspector.stats.max_concurrent_sessions, 1);
    }
}