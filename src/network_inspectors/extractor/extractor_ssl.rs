// extractor_ssl helpers - ported from network_inspectors/extractor/extractor_ssl.h

pub struct ExtractorSsl {
    // Stub: C integration point.
}

impl ExtractorSsl {
    pub fn new() -> Self {
        Self {}
    }
}

// ============================================================================
// A3.11 — the SslExtractor handler class (ground extractor_ssl.cc:598-615 +
// extractor_ssl.h:29). Unblocked by the A3.5-A3.10 handler-class +
// service-factory idiom.
//
// SHAPE: composition seat over the base ExtractorEvent. The ctor runs the base
// append-loop + subscribes one `Server` handler on ssl_pub_key
// (SSL_TLS_METADATA_EVENT).
//
// DEVIATIONS (all cited):
//   - The ground's `Extractor& i` owner seat rides nothing (A3.5 wall).
//   - The buf append leg (cc:608) is a WALL: the port's ssl getters are NOT
//     landed (extractor_ssl.rs is a stub), so buf_fields stays empty. Only the
//     three BASE append legs (nts/sip/num) are wired.
//   - The Server handler's owner leg + record emission ride nothing (A3.3c-y
//     typed-handler idiom; handle() leg is a separate unit).
//   - The subscribe_global 4th arg (SnortConfig) threads through GLOBAL_DBUS.
//   - ssl_pub_key name is "ssl" (ssl_events.h:40), num_ids = 3
//     (SslEventIds::NUM_IDS; SSL_TLS_METADATA_EVENT=2).
// ============================================================================

use crate::framework::data_bus::{DataBus, DataEvent, DataHandler, PubKey};
use crate::network_inspectors::extractor::extractors::{
    ExtractorEvent, NUM_GETTERS, SIP_GETTERS, NTS_GETTERS,
};
use crate::pub_sub::ssl_events::SslEventIds;

/// Ground extractor_ssl.cc:598-615 + extractor_ssl.h:29. Composition seat over
/// the base ExtractorEvent (the ground's inheritance has no Rust equivalent).
pub struct SslExtractor {
    /// The base ExtractorEvent (service_type/pick_by_default/tenant_id +
    /// nts_fields/sip_fields/num_fields/...).
    pub base: ExtractorEvent,
    /// The Server DataHandler box, boxed for the subscribe_global call.
    pub server: Option<Box<SslServerHandler>>,
}

/// Ground extractor_ssl.h `using Server = Handler<SslExtractor>;` + the generic
/// Handler<T> template (extractors.h:92-97). The port's typed-handler idiom is
/// a concrete DataHandler struct with a callable handle seat (A3.3c-y); the
/// owner leg is a documented wall.
pub struct SslServerHandler {
    module_name: *const i8,
}

impl SslServerHandler {
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for SslServerHandler {
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {}
}

impl SslExtractor {
    /// Ground extractor_ssl.cc:598-614 the ctor. DEVIATIONS: the `Extractor&`
    /// owner seat rides nothing (block header); the buf append leg is a
    /// documented wall (block header).
    pub fn new(tenant: u32, fields: &[String]) -> Self {
        // cc:599  : ExtractorEvent(ServiceType::SSL, i, t)
        // ServiceType::SSL rides ServiceType::new() (the port's ServiceType has
        // no SSL const face; new() is the default seat — cited deviation).
        let base = ExtractorEvent::new(
            crate::network_inspectors::extractor::extractor_enums::ServiceType::new(),
            false,
            tenant,
        );

        let mut ex = SslExtractor { base, server: None };

        // cc:601-609  for (const auto& f : fields) { append(nts/sip/num, ...) }
        // The three base append legs ride the landed getter maps. The buf leg is
        // a documented wall (block header).
        for f in fields {
            if ExtractorEvent::append(&mut ex.base.nts_fields, &NTS_GETTERS, f) {
                continue;
            }
            if ExtractorEvent::append(&mut ex.base.sip_fields, &SIP_GETTERS, f) {
                continue;
            }
            if ExtractorEvent::append(&mut ex.base.num_fields, &NUM_GETTERS, f) {
                continue;
            }
        }

        // cc:612-613  DataBus::subscribe_global(ssl_pub_key,
        // SslEventIds::SSL_TLS_METADATA_EVENT, new Server(*this, S_NAME), ...).
        ex.subscribe_ssl_server_handler();
        ex
    }

    /// cc:612-613 — build the ssl PubKey + subscribe the Server handler box.
    fn subscribe_ssl_server_handler(&mut self) {
        // The ssl publisher name is "ssl" (ssl_events.h:40 — ssl_pub_key =
        // { "ssl", SslEventIds::num_ids }); the NUL-terminated seat is a
        // thread_local RefCell<CString>.
        thread_local! {
            static SSL_PUB_NAME: std::cell::RefCell<std::ffi::CString> =
                std::cell::RefCell::new(std::ffi::CString::new("ssl").unwrap_or_default());
        }
        let pub_ptr: *const i8 = SSL_PUB_NAME.with(|c| c.borrow().as_ptr());
        let key = PubKey {
            publisher: pub_ptr,
            num_events: SslEventIds::NUM_IDS, // ground num_ids = 3
        };

        let mut server = Box::new(SslServerHandler::new(
            SSL_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        ));
        DataBus::subscribe_global(
            &key,
            SslEventIds::SSL_TLS_METADATA_EVENT,
            &mut *server as *mut dyn DataHandler,
        );
        self.server = Some(server);
    }
}

/// Ground extractor_ssl.h — the S_NAME-equivalent module name for the ssl
/// extractor's handler (the ground rides S_NAME = "extractor", extractor.h:36).
pub const SSL_HANDLER_MODULE_NAME: &[u8] = b"extractor\0";

/// The SslExtractor's ExtractorEventDispatch impl (the ground's get_field_names
/// is inherited from ExtractorEvent — extractor_ssl.h declares no override, so
/// the base's get_field_names is what the handlers vector surfaces). The port
/// rides the base's get_field_names (the buf leg is a documented wall).
impl crate::network_inspectors::extractor::extractor_service::ExtractorEventDispatch
    for SslExtractor
{
    fn get_field_names(&mut self) -> Vec<&'static str> {
        self.base.get_field_names()
    }
}
