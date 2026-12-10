// appid_mcp_event_handler — ported from network_inspectors/appid/appid_mcp_event_handler.h (38 L / 1381 B, md5 8294f337ffc9e40427f4182eae132ae3)
//                                                          + network_inspectors/appid/appid_mcp_event_handler.cc (91 L / 3214 B, md5 27ea1313557f673629db901b0f73af30)
//
// FACES LANDED (row 930):
//   AppIdMcpEventHandler struct (h :25-:35 — the AppID MCP event handler)
//     inherits DataHandler base (h :25 public snort::DataHandler)
//     inspector field (h :34 AppIdInspector&)
//     new(inspector) -> Self (h :27 explicit ctor; cc :32-:34)
//     handle(event, flow) (h :29 override; cc :36-:70)
//
// DEVIATIONS (row 930):
//   - DataHandler base folded — the C class inherits from snort::DataHandler; the Rust struct
//     includes the base fields directly (DataHandler is landed as a trait but the C++ class
//     is not yet fully ported).
//   - AppIdInspector& (h :34) folded to *mut c_void — the inspector is landed but the C++ class
//     is not yet fully ported.
//   - snort::DataEvent& (h :29) folded to *mut c_void — the event is landed as a trait but the
//     C++ class is not yet fully ported.
//   - snort::Flow* (h :29) folded to *mut c_void — the flow is not yet landed.
//   - The C face uses DetectionEngine::get_current_packet(), appid_api.get_appid_session(),
//     AppIdSession::allocate_session(), and appidDebug; these are not yet landed;
//     the Rust face is a no-op placeholder.

use std::os::raw::c_void;

/// h :25-:35 — the AppID MCP event handler
pub struct AppIdMcpEventHandler {
    /// h :34 `AppIdInspector& inspector` — folded to *mut c_void
    pub inspector: *mut c_void,
}

impl AppIdMcpEventHandler {
    /// h :27 `explicit AppIdMcpEventHandler(AppIdInspector&);`
    /// cc :32-:34 — the constructor
    /// The C face:
    ///   1. Calls the DataHandler base ctor with MOD_NAME
    ///   2. Initializes the inspector reference
    /// The Rust face is a no-op placeholder (the DataHandler base is not yet fully ported).
    pub fn new(_inspector: *mut c_void) -> Self {
        AppIdMcpEventHandler {
            inspector: _inspector,
        }
    }

    /// h :29 `void handle(snort::DataEvent&, snort::Flow*) override;`
    /// cc :36-:70 — the handle implementation
    /// The C face:
    ///   1. Checks flow and pkt_thread_odp_ctxt
    ///   2. Gets the current packet from DetectionEngine
    ///   3. Gets or allocates the AppIdSession
    ///   4. Checks session flags and version
    ///   5. Activates debug logging if enabled
    ///   6. Casts the event to McpDetectionEvent and processes it
    /// The Rust face is a no-op placeholder (the DetectionEngine, appid_api, AppIdSession,
    /// and McpDetectionEvent are not yet landed).
    pub fn handle(&self, _event: *mut c_void, _flow: *mut c_void) {
        // stub: the DetectionEngine, appid_api, AppIdSession, and McpDetectionEvent are not yet landed
    }
}