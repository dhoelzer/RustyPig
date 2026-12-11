#![allow(unused_assignments)]  // Phase 8: ground-faithful parser/hash dead stores preserved
#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
// http_inspect_impl - ported from service_inspectors/http_inspect/http_inspect.cc (854 L)
// Original: 854 lines, md5: 2d03ada8629d6b304da2cb27538ba591 @ fe29cbe7403a
//
// HTTP service inspector - main inspection logic.
//
// Deviations (documented):
// - ground uses HttpInspect class; Rust uses free functions
// - ground uses HttpFlowData; Rust flow is a stub
// - ground uses Profile; Rust uses no-op profile
// - ground uses HttpStreamSplitter; Rust splitter integration deferred
// - ground uses HttpCutter; Rust cutter integration deferred
// - ground uses MIME/JS normalization; Rust integration deferred
// - ground uses DataBus::publish; Rust pub-sub layer unported

use crate::detection::detection_engine::DetectionEngineRuntime;
use crate::protocols::packet::Packet;
use std::collections::HashMap;

/// HTTP source IDs
pub const SRC_CLIENT: u8 = 0;
pub const SRC_SERVER: u8 = 1;

// Global stats thread-local
thread_local! {
    pub static HTTP_STATS: std::cell::RefCell<HttpStats> = std::cell::RefCell::new(HttpStats::default());
}

/// HTTP stats structure
#[derive(Debug, Default, Clone)]
pub struct HttpStats {
    pub packets: u64,
    pub total_bytes: u64,
    pub requests: u64,
    pub responses: u64,
    pub bad_requests: u64,
    pub bad_responses: u64,
    pub uri_events: u64,
    pub header_events: u64,
    pub body_events: u64,
    pub gzip_requests: u64,
    pub compress_requests: u64,
    pub deflate_requests: u64,
    pub chunked_requests: u64,
}

/// HTTP method ID enum (simplified from http_enum.h)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MethodId {
    METH__NOT_PRESENT = 0,
    METH_GET,
    METH_POST,
    METH_HEAD,
    METH_PUT,
    METH_DELETE,
    METH_OPTIONS,
    METH_TRACE,
    METH_CONNECT,
    METH_PATCH,
}

/// HTTP version ID enum (simplified from http_enum.h)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum VersionId {
    VERS__NOT_PRESENT = 0,
    VERS_0_9,
    VERS_1_0,
    VERS_1_1,
    VERS_2_0,
    VERS_3_0,
}

/// Section type enum (simplified from http_common.h)
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SectionType {
    SEC__NOT_COMPUTE = 0,
    SEC_REQUEST,
    SEC_STATUS,
    SEC_HEADER,
    SEC_BODY,
    SEC_TRAILER,
    SEC_ABORT,
}

/// HTTP infraction flags (simplified)
#[derive(Debug, Clone, Copy, Default)]
pub struct HttpInfractions {
    pub flags: u32,
}

/// HTTP event generator (simplified)
#[derive(Debug, Clone, Default)]
pub struct HttpEventGen {
    pub event_count: u32,
}

/// HTTP flow data structure (simplified from http_flow_data.h)
#[derive(Debug, Clone)]
pub struct HttpFlowData {
    pub type_expected: [SectionType; 2],
    pub section_type: [SectionType; 2],
    pub octets_reassembled: [i32; 2],
    pub num_head_lines: [i32; 2],
    pub tcp_close: [bool; 2],
    pub data_length: [i64; 2],
    pub body_octets: [i64; 2],
    pub version_id: [VersionId; 2],
    pub method_id: MethodId,
    pub infractions: [HttpInfractions; 2],
    pub events: [HttpEventGen; 2],
    pub last_request_was_connect: bool,
}

impl Default for HttpFlowData {
    fn default() -> Self {
        Self {
            type_expected: [SectionType::SEC_REQUEST, SectionType::SEC_STATUS],
            section_type: [SectionType::SEC__NOT_COMPUTE, SectionType::SEC__NOT_COMPUTE],
            octets_reassembled: [-1, -1],
            num_head_lines: [-1, -1],
            tcp_close: [false, false],
            data_length: [-1, -1],
            body_octets: [-1, -1],
            version_id: [VersionId::VERS__NOT_PRESENT, VersionId::VERS__NOT_PRESENT],
            method_id: MethodId::METH__NOT_PRESENT,
            infractions: [HttpInfractions::default(), HttpInfractions::default()],
            events: [HttpEventGen::default(), HttpEventGen::default()],
            last_request_was_connect: false,
        }
    }
}

/// HTTP request structure (simplified)
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: MethodId,
    pub uri: Vec<u8>,
    pub version: VersionId,
    pub headers: HashMap<Vec<u8>, Vec<u8>>,
}

impl Default for HttpRequest {
    fn default() -> Self {
        Self {
            method: MethodId::METH__NOT_PRESENT,
            uri: Vec::new(),
            version: VersionId::VERS__NOT_PRESENT,
            headers: HashMap::new(),
        }
    }
}

/// HTTP response structure (simplified)
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub version: VersionId,
    pub status_code: u16,
    pub status_message: Vec<u8>,
    pub headers: HashMap<Vec<u8>, Vec<u8>>,
}

impl Default for HttpResponse {
    fn default() -> Self {
        Self {
            version: VersionId::VERS__NOT_PRESENT,
            status_code: 0,
            status_message: Vec::new(),
            headers: HashMap::new(),
        }
    }
}

/// Known HTTP methods
pub const HTTP_METHODS: &[(&str, MethodId)] = &[
    ("GET", MethodId::METH_GET),
    ("POST", MethodId::METH_POST),
    ("HEAD", MethodId::METH_HEAD),
    ("PUT", MethodId::METH_PUT),
    ("DELETE", MethodId::METH_DELETE),
    ("OPTIONS", MethodId::METH_OPTIONS),
    ("TRACE", MethodId::METH_TRACE),
    ("CONNECT", MethodId::METH_CONNECT),
    ("PATCH", MethodId::METH_PATCH),
];

/// Check if data is all uppercase (http_msg_request.cc:204-214)
pub fn http_is_all_uppercase(data: &[u8]) -> bool {
    for &c in data {
        if c.is_ascii_alphabetic() && !c.is_ascii_uppercase() {
            return false;
        }
    }
    true
}

/// Check for raw control characters (http_msg_request.cc:216-224)
pub fn http_has_raw_control_character(data: &[u8]) -> bool {
    for &octet in data {
        if octet.is_ascii_control() {
            return true;
        }
    }
    false
}

/// Check for HTTP name case insensitive (http_msg_request.cc:226-232)
pub fn http_name_nocase_ok(data: &[u8]) -> bool {
    data.len() >= 5 &&
    ((data[0] == b'H') || (data[0] == b'h')) &&
    ((data[1] == b'T') || (data[1] == b't')) &&
    ((data[2] == b'T') || (data[2] == b't')) &&
    ((data[3] == b'P') || (data[3] == b'p')) &&
    data[4] == b'/'
}

/// Parse HTTP version from start line
pub fn http_parse_version(data: &[u8]) -> Option<VersionId> {
    if data.len() < 8 {
        return None;
    }
    
    let version_str = String::from_utf8_lossy(data);
    if version_str.starts_with("HTTP/0.9") {
        Some(VersionId::VERS_0_9)
    } else if version_str.starts_with("HTTP/1.0") {
        Some(VersionId::VERS_1_0)
    } else if version_str.starts_with("HTTP/1.1") {
        Some(VersionId::VERS_1_1)
    } else if version_str.starts_with("HTTP/2") {
        Some(VersionId::VERS_2_0)
    } else if version_str.starts_with("HTTP/3") {
        Some(VersionId::VERS_3_0)
    } else {
        None
    }
}

/// Parse HTTP method from start line
pub fn http_parse_method(data: &[u8]) -> Option<MethodId> {
    for (name, method_id) in HTTP_METHODS {
        if data.len() >= name.len() && &data[..name.len()] == name.as_bytes() {
            return Some(*method_id);
        }
    }
    None
}

/// Handle HTTP 0.9 request (simplified from http_msg_request.cc:234-270)
pub fn http_handle_zero_nine_request(start_line: &[u8], request: &mut HttpRequest) -> bool {
    if start_line.len() >= 3 && &start_line[..3] == b"GET" && 
       (start_line.len() == 3 || start_line[3].is_ascii_whitespace()) {
        
        // Parse URI (simplified - skip whitespace after GET)
        let mut uri_begin = 4;
        while uri_begin < start_line.len() && start_line[uri_begin].is_ascii_whitespace() {
            uri_begin += 1;
        }
        
        if uri_begin < start_line.len() {
            let mut uri_end = start_line.len() - 1;
            while start_line[uri_end].is_ascii_whitespace() {
                uri_end -= 1;
            }
            
            request.method = MethodId::METH_GET;
            request.version = VersionId::VERS_0_9;
            request.uri = start_line[uri_begin..=uri_end].to_vec();
        }
        
        return true;
    }
    false
}

/// Main HTTP eval entry point (simplified from http_inspect.cc:566-650)
pub fn http_eval(p: &mut Packet, _der: &mut DetectionEngineRuntime) {
    HTTP_STATS.with(|stats| {
        stats.borrow_mut().packets += 1;
    });

    let data = p.data();
    if data.is_empty() {
        return;
    }

    // Determine source ID (simplified - would use p->is_from_client())
    let source_id: u8 = SRC_CLIENT; // TODO: implement direction detection\n
    // Create or get flow data (simplified - flow is a stub)
    let mut flow_data = HttpFlowData::default();

    // Check for section type mismatch (simplified from http_inspect.cc:580-590)
    if flow_data.section_type[source_id as usize] == SectionType::SEC__NOT_COMPUTE ||
       flow_data.type_expected[source_id as usize] == SectionType::SEC_ABORT {
        
        // FIXIT-M Workaround for unexpected eval() calls
        flow_data.type_expected[source_id as usize] = SectionType::SEC_ABORT;
        return;
    }

    // Parse based on section type
    match flow_data.type_expected[source_id as usize] {
        SectionType::SEC_REQUEST => {
            // Parse HTTP request
            HTTP_STATS.with(|stats| {
                stats.borrow_mut().requests += 1;
            });
            
            let mut request = HttpRequest::default();
            
            // Check for 0.9 request
            if http_handle_zero_nine_request(data, &mut request) {
                // 0.9 request handled
            } else {
                // Standard request parsing (simplified)
                if let Some(method) = http_parse_method(data) {
                    request.method = method;
                }
                
                if let Some(version) = http_parse_version(data) {
                    request.version = version;
                }
            }
            
            flow_data.method_id = request.method;
            flow_data.version_id[source_id as usize] = request.version;
            
        }
        SectionType::SEC_STATUS => {
            // Parse HTTP response
            HTTP_STATS.with(|stats| {
                stats.borrow_mut().responses += 1;
            });
            
            let mut response = HttpResponse::default();
            
            // Parse status line (simplified)
            if data.len() >= 12 && &data[..5] == b"HTTP/" {
                if let Some(version) = http_parse_version(data) {
                    response.version = version;
                }
                
                // Parse status code (simplified)
                if data.len() >= 12 {
                    let status_str = &data[9..12];
                    if let Ok(status) = std::str::from_utf8(status_str) {
                        if let Ok(code) = status.parse::<u16>() {
                            response.status_code = code;
                        }
                    }
                }
            }
            
            flow_data.version_id[source_id as usize] = response.version;
        }
        _ => {
            // Header or body section
        }
    }

    // Update stats
    HTTP_STATS.with(|stats| {
        let mut stats = stats.borrow_mut();
        stats.total_bytes += data.len() as u64;
    });
}

/// HTTP configure (simplified from http_inspect.cc:144-152)
pub fn http_configure() -> bool {
    // params->js_norm_param.configure();
    // params->mime_decode_conf->sync_all_depths(sc);
    true
}

/// HTTP show (simplified from http_inspect.cc:155-200)
pub fn http_show() {
    // Show configuration - deferred
    // In full implementation, would log:
    // - request_depth
    // - response_depth
    // - unreserved_chars
    // - bad_chars
    // - xff_headers
}

/// Check if data looks like an HTTP request
pub fn is_http_request(data: &[u8]) -> bool {
    for (method, _) in HTTP_METHODS {
        if data.len() >= method.len() && &data[..method.len()] == method.as_bytes() {
            return true;
        }
    }
    false
}

/// Check if data looks like an HTTP response
pub fn is_http_response(data: &[u8]) -> bool {
    data.len() >= 5 && &data[..5] == b"HTTP/"
}

/// Get HTTP version string from version ID
pub fn get_http_version(version: VersionId) -> &'static str {
    match version {
        VersionId::VERS_0_9 => "HTTP/0.9",
        VersionId::VERS_1_0 => "HTTP/1.0",
        VersionId::VERS_1_1 => "HTTP/1.1",
        VersionId::VERS_2_0 => "HTTP/2.0",
        VersionId::VERS_3_0 => "HTTP/3.0",
        _ => "Unknown",
    }
}
