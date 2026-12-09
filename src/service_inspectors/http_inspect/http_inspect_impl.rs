// http_inspect_impl - ported from service_inspectors/http_inspect/http_inspect.cc (854 L)
// Original: 854 lines, md5: [measured] @ fe29cbe7403a
//
// HTTP inspector main implementation - entry points and high-level logic.
//
// Deviations (documented):
// - ground uses HttpInspect class; Rust uses free functions
// - ground uses HttpFlowData; Rust flow is a stub
// - ground uses DataBus::publish; Rust pub_sub unported
// - ground uses HttpParaList config; Rust config deferred
// - ground uses MIME/PDF/JS normalization; Rust integration deferred

use crate::detection::detection_engine::{de_queue_event_ids, DetectionEngineRuntime};
use crate::flow::flow::Flow;
use crate::protocols::packet::Packet;

/// HTTP flow data (simplified - full structure in http_flow_data.rs)
pub struct HttpFlowData {
    pub section_type: [u8; 2],  // SEC__NOT_COMPUTE, etc.
    pub type_expected: [u8; 2],
    pub octets_reassembled: [u32; 2],
    // Additional fields deferred
}

impl Default for HttpFlowData {
    fn default() -> Self {
        Self {
            section_type: [0; 2],
            type_expected: [0; 2],
            octets_reassembled: [0; 2],
        }
    }
}

/// Source ID constants
pub const SRC_CLIENT: usize = 0;
pub const SRC_SERVER: usize = 1;

/// Section type constants (http_enum.h)
pub const SEC__NOT_COMPUTE: u8 = 0;
pub const SEC_ABORT: u8 = 1;

/// HTTP stats (thread-local)
thread_local! {
    pub static HTTP_STATS: std::cell::RefCell<HttpStats> = std::cell::RefCell::new(HttpStats::default());
}

/// HTTP stats structure
#[derive(Debug, Default, Clone)]
pub struct HttpStats {
    pub requests: u64,
    pub responses: u64,
    pub request_headers: u64,
    pub response_headers: u64,
    pub request_bodies: u64,
    pub response_bodies: u64,
    pub chunks: u64,
    pub decompressed: u64,
    pub uncompressed: u64,
}

/// Configure HTTP inspector (http_inspect.cc:144-153)
pub fn http_configure(_config: *mut u8) -> bool {
    // cc:146 params->js_norm_param.configure() - deferred
    // cc:147 params->mime_decode_conf->sync_all_depths(sc) - deferred
    // cc:149-150 if (!pub_id) pub_id = DataBus::get_id(http_pub_key) - deferred
    true
}

/// Show HTTP configuration (http_inspect.cc:155-175)
pub fn http_show(_config: *const u8) {
    // cc:157 assert(params) - precondition
    // cc:159-161 GetUnreservedChars, GetBadChars, GetXFFHeaders - deferred
    // cc:163-175 ConfigLogger::log_limit calls - deferred
}

/// Main HTTP eval entry point (http_inspect.cc:566-570)
pub fn http_eval(p: &mut Packet, der: &mut DetectionEngineRuntime) {
    // cc:568 const SourceId source_id = p->is_from_client() ? SRC_CLIENT : SRC_SERVER;
    // For now, default to client
    let source_id = SRC_CLIENT;
    
    // cc:569 eval(p, source_id, p->data, p->dsize);
    http_eval_with_source(p, der, source_id, p.data(), p.len() as u16);
}

/// HTTP eval with explicit source (http_inspect.cc:572-620)
pub fn http_eval_with_source(
    _p: &mut Packet,
    _der: &mut DetectionEngineRuntime,
    _source_id: usize,
    _data: &[u8],
    _dsize: u16,
) {
    // cc:574 Profile profile(HttpModule::get_profile_stats()) - no-op
    HTTP_STATS.with(|stats| {
        stats.borrow_mut().requests += 1;
    });

    // cc:576-581 HttpFlowData* session_data = http_get_flow_data(p->flow);
    // flow is a stub, so we can't get session data
    // if (session_data == nullptr) { assert(false); return; }

    // cc:583-593 Workaround checks for unexpected eval() calls - deferred

    // cc:595-620 Main HTTP processing - deferred
    // This includes:
    // - Message parsing (request/response)
    // - Header inspection
    // - Body inspection
    // - MIME processing
    // - URI normalization
    // - Chunked transfer decoding
    // - Compression handling
}

/// HTTP clear (http_inspect.cc - not shown, but standard pattern)
pub fn http_clear(_p: &mut Packet) {
    // Cleanup session data - deferred
}

/// Check if data looks like an HTTP request
pub fn is_http_request(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }

    // Check for common HTTP methods
    let method_prefix = &data[..4];
    let methods = [b"GET ", b"POST", b"HEAD", b"PUT ", b"DELE", b"PATC", b"OPTI", b"TRAC", b"CONN"];
    
    methods.iter().any(|m| *m == method_prefix)
}

/// Check if data looks like an HTTP response
pub fn is_http_response(data: &[u8]) -> bool {
    if data.len() < 5 {
        return false;
    }

    // Check for "HTTP/" prefix
    data[..5] == *b"HTTP/"
}

/// Get HTTP version from response
pub fn get_http_version(data: &[u8]) -> Option<(u8, u8)> {
    if !is_http_response(data) {
        return None;
    }

    // Parse "HTTP/X.Y" where X and Y are digits
    if data.len() < 8 {
        return None;
    }

    let major = data[5].wrapping_sub(b'0');
    let minor = data[7].wrapping_sub(b'0');

    if major <= 9 && minor <= 9 {
        Some((major, minor))
    } else {
        None
    }
}
