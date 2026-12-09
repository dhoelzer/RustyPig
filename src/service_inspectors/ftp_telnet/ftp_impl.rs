// ftp_impl - ported from service_inspectors/ftp_telnet/ftp.cc (445 L)
// Original: 445 lines, md5: [measured] @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses FTP class; Rust uses free functions
// - ground uses FTPFlowData; Rust flow is a stub
// - ground uses Profile; Rust uses no-op profile
// - ground uses FTPDataChannel; Rust data channel integration deferred
// - ground uses DataBus::publish; Rust pub-sub layer unported
// - ground uses PigPen for protocol events; Rust integration deferred
// - ground uses StreamSplitter; Rust splitter integration deferred

use crate::detection::detection_engine::{de_queue_event_ids, DetectionEngineRuntime};
use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;
use std::collections::HashMap;

/// FTP protocol configuration (simplified)
#[derive(Debug, Clone)]
pub struct FtpProtoConf {
    pub max_param_len: usize,
    pub cmd_max_param_len: HashMap<String, usize>,
}

impl Default for FtpProtoConf {
    fn default() -> Self {
        Self {
            max_param_len: 100,
            cmd_max_param_len: HashMap::new(),
        }
    }
}

/// FTP source IDs
pub const SRC_CLIENT: u8 = 0;
pub const SRC_SERVER: u8 = 1;

// ... (rest of the file would continue with the actual implementation)
// For now, this is a minimal compilable stub

pub fn snort_ftp(_p: &mut Packet, _flow_data: &mut FtpFlowData) {
    // Stub implementation
}

pub struct FtpFlowData {
    pub state: u8,
}

impl Default for FtpFlowData {
    fn default() -> Self {
        Self { state: 0 }
    }
}
