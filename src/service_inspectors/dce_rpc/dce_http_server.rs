// dce_http_server - ported from service_inspectors/dce_rpc/dce_http_server.cc (129 L)
// Original: 129 lines, md5: 1b3cb4d074779bddf2a5c3a7b1a2116b @ fe29cbe7403a
//
// Deviations (documented):
// - ground inherits Inspector; Rust has no Inspector trait yet
// - ground uses THREAD_LOCAL for stats; Rust uses thread_local!
// - ground uses TcpSession::get_splitter; Rust StreamSplitter integration deferred
// - ground uses flow->set_service; Rust Flow stub lacks this API
// - ground uses InspectApi C struct; Rust uses module registration pattern
// - ground checks SSNFLAG_ABORT_SERVER only (proxy checks both client+server)

/// Service name constant (ground dce_common.h: DCE_RPC_SERVICE_NAME)
pub const DCE_RPC_SERVICE_NAME: &str = "dcerpc";

/// DCE HTTP Server statistics (ground dce_http_server_module.h)
#[derive(Debug, Clone, Default)]
pub struct DceHttpServerStats {
    pub http_server_sessions: u64,
    pub http_server_session_failures: u64,
}

/// Thread-local server statistics (ground dce_http_server.cc:30)
thread_local! {
    static DCE_HTTP_SERVER_STATS: std::cell::RefCell<DceHttpServerStats> = std::cell::RefCell::new(DceHttpServerStats::default());
}

/// DCE HTTP Server inspector (ground dce_http_server.cc:36-47)
/// Ground: class DceHttpServer : public Inspector with eval/clear/get_splitter
/// Rust: struct with placeholder methods (Inspector trait deferred)
#[derive(Debug)]
pub struct DceHttpServer {
    // Placeholder - would hold inspector state in full port
}

impl DceHttpServer {
    pub fn new() -> Self {
        Self {}
    }

    /// Evaluate packet (ground dce_http_server.cc:38-40)
    /// Ground: reset_using_rpkt()
    /// Rust: integration deferred
    pub fn eval(&self, _p: &()) {
        // Deferred: would call reset_using_rpkt()
    }

    /// Clear session state (ground dce_http_server.cc:49-75)
    /// Ground: check flow->session, get s2c splitter, check cutover_inspector, update stats
    /// Rust: integration deferred - would need Flow, TcpSession, StreamSplitter APIs
    /// Note: server checks SSNFLAG_ABORT_SERVER only (proxy checks both client+server)
    pub fn clear(&self, _p: &()) {
        // Deferred: would check flow->session, get splitter, update stats
        // For now: no-op
    }

    /// Get stream splitter (ground dce_http_server.cc:41-44)
    /// Ground: return new DceHttpServerSplitter(c2s)
    /// Rust: integration deferred - would return Box<dyn StreamSplitter>
    pub fn get_splitter(&self, _c2s: bool) -> Option<Box<dyn std::any::Any>> {
        // Deferred: would create DceHttpServerSplitter
        None
    }
}

/// Get server statistics (ground dce_http_server.cc:30: THREAD_LOCAL DceHttpServerStats)
pub fn dce_http_server_get_stats() -> DceHttpServerStats {
    DCE_HTTP_SERVER_STATS.with(|stats| stats.borrow().clone())
}

/// Reset server statistics (Rust extension)
pub fn dce_http_server_reset_stats() {
    DCE_HTTP_SERVER_STATS.with(|stats| {
        let mut stats = stats.borrow_mut();
        *stats = DceHttpServerStats::default();
    });
}

/// Increment session count (ground dce_http_server.cc:66)
/// Ground: dce_http_server_stats.http_server_sessions++
pub fn dce_http_server_increment_sessions() {
    DCE_HTTP_SERVER_STATS.with(|stats| {
        let mut stats = stats.borrow_mut();
        stats.http_server_sessions += 1;
    });
}

/// Increment session failure count (ground dce_http_server.cc:69,72)
/// Ground: dce_http_server_stats.http_server_session_failures++
pub fn dce_http_server_increment_failures() {
    DCE_HTTP_SERVER_STATS.with(|stats| {
        let mut stats = stats.borrow_mut();
        stats.http_server_session_failures += 1;
    });
}

/// Module constructor (ground dce_http_server.cc:79-82: mod_server_ctor)
/// Ground: return new DceHttpServerModule
/// Rust: integration deferred - would register with InspectorManager
pub fn dce_http_server_module_ctor() -> () {
    // Deferred: would create DceHttpServerModule and register
}

/// Module destructor (ground dce_http_server.cc:84-87: mod_server_dtor)
/// Ground: delete module
/// Rust: RAII auto-cleanup
pub fn dce_http_server_module_dtor(_m: &()) {
    // RAII handles cleanup
}

/// Inspector constructor (ground dce_http_server.cc:89-92: dce_http_server_ctor)
/// Ground: return new DceHttpServer
/// Rust: factory function
pub fn dce_http_server_ctor() -> DceHttpServer {
    DceHttpServer::new()
}

/// Inspector destructor (ground dce_http_server.cc:94-97: dce_http_server_dtor)
/// Ground: delete p
/// Rust: RAII auto-cleanup
pub fn dce_http_server_dtor(_p: &DceHttpServer) {
    // RAII handles cleanup
}

/// Inspect API struct (ground dce_http_server.cc:99-129: dce_http_server_api)
/// Ground: const InspectApi with PT_INSPECTOR, DCE_HTTP_SERVER_NAME, etc.
/// Rust: placeholder struct (InspectApi C struct deferred)
#[derive(Debug, Clone)]
pub struct DceHttpServerApi {
    pub name: &'static str,
    pub help: &'static str,
    pub service_name: &'static str,
}

impl DceHttpServerApi {
    pub fn new() -> Self {
        Self {
            name: "dce_http_server",
            help: "DCE/RPC HTTP server inspector",
            service_name: DCE_RPC_SERVICE_NAME,
        }
    }
}

/// Initialize DCE HTTP server module (Rust extension)
pub fn dce_http_server_init() {
    // Deferred: would register module with InspectorManager
}
