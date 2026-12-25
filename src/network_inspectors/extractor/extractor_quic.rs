// extractor_quic helpers - ported from network_inspectors/extractor/extractor_quic.h

pub struct ExtractorQuic {
    // Stub: C integration point.
}

impl ExtractorQuic {
    pub fn new() -> Self {
        Self {}
    }
}

// ============================================================================
// A3.12 — the QuicExtractor handler class (ground extractor_quic.cc:147-166 +
// extractor_quic.h:27). Unblocked by the A3.5-A3.11 handler-class +
// service-factory idiom.
//
// SHAPE: composition seat over the base ExtractorEvent. The ctor runs the base
// append-loop + subscribes TWO handlers (`ClientHello` + `HandshakeComplete`)
// on quic_logging_pub_key (QUIC_CLIENT_HELLO_EVENT + QUIC_HANDSHAKE_COMPLETE_EVENT).
//
// DEVIATIONS (all cited):
//   - The ground's `Extractor& extractor` owner seat rides nothing (A3.5 wall).
//   - The fd_str append leg (cc:157) is a WALL: the port's quic getters are NOT
//     landed (extractor_quic.rs is a stub), so fd_str_fields stays empty. Only
//     the three BASE append legs (nts/sip/num) are wired.
//   - The ClientHello/HandshakeComplete handlers' owner legs + record emission
//     ride nothing (A3.3c-y typed-handler idiom; handle() leg is a separate
//     unit).
//   - The subscribe_global 4th args (SnortConfig) thread through GLOBAL_DBUS.
//   - quic_logging_pub_key name is "quic_logging" (quic_events.h:35), num_ids =
//     2 (QuicLoggingEventIds::QUIC_MAX_EVENT; QUIC_CLIENT_HELLO_EVENT=0,
//     QUIC_HANDSHAKE_COMPLETE_EVENT=1).
// ============================================================================

use crate::framework::data_bus::{DataBus, DataEvent, DataHandler, PubKey};
use crate::network_inspectors::extractor::extractors::{
    ExtractorEvent, NUM_GETTERS, SIP_GETTERS, NTS_GETTERS,
};
use crate::pub_sub::quic_events::QuicLoggingEventIds;

/// Ground extractor_quic.cc:147-166 + extractor_quic.h:27. Composition seat over
/// the base ExtractorEvent (the ground's inheritance has no Rust equivalent).
pub struct QuicExtractor {
    /// The base ExtractorEvent (service_type/pick_by_default/tenant_id +
    /// nts_fields/sip_fields/num_fields/...).
    pub base: ExtractorEvent,
    /// The ClientHello DataHandler box, boxed for the subscribe_global call.
    pub client_hello: Option<Box<QuicClientHelloHandler>>,
    /// The HandshakeComplete DataHandler box, boxed for the subscribe_global call.
    pub handshake_complete: Option<Box<QuicHandshakeCompleteHandler>>,
}

/// Ground extractor_quic.h `using ClientHello = Handler<QuicExtractor>;` + the
/// generic Handler<T> template (extractors.h:92-97). The port's typed-handler
/// idiom is a concrete DataHandler struct with a callable handle seat (A3.3c-y);
/// the owner leg is a documented wall.
pub struct QuicClientHelloHandler {
    module_name: *const i8,
}

impl QuicClientHelloHandler {
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for QuicClientHelloHandler {
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {}
}

/// Ground extractor_quic.h `using HandshakeComplete = Handler<QuicExtractor>;`.
pub struct QuicHandshakeCompleteHandler {
    module_name: *const i8,
}

impl QuicHandshakeCompleteHandler {
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for QuicHandshakeCompleteHandler {
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {}
}

impl QuicExtractor {
    /// Ground extractor_quic.cc:147-165 the ctor. DEVIATIONS: the `Extractor&`
    /// owner seat rides nothing (block header); the fd_str append leg is a
    /// documented wall (block header).
    pub fn new(tenant: u32, fields: &[String]) -> Self {
        // cc:148  : ExtractorEvent(ServiceType::QUIC, extractor, tenant)
        // ServiceType::QUIC rides ServiceType::new() (the port's ServiceType has
        // no QUIC const face; new() is the default seat — cited deviation).
        let base = ExtractorEvent::new(
            crate::network_inspectors::extractor::extractor_enums::ServiceType::new(),
            false,
            tenant,
        );

        let mut ex = QuicExtractor {
            base,
            client_hello: None,
            handshake_complete: None,
        };

        // cc:150-158  for (const auto& f : fields) { append(nts/sip/num, ...) }
        // The three base append legs ride the landed getter maps. The fd_str leg
        // is a documented wall (block header).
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

        // cc:161-164  DataBus::subscribe_global(quic_logging_pub_key,
        // QUIC_CLIENT_HELLO_EVENT, new ClientHello(...)); +
        // DataBus::subscribe_global(quic_logging_pub_key,
        // QUIC_HANDSHAKE_COMPLETE_EVENT, new HandshakeComplete(...));
        ex.subscribe_quic_handlers();
        ex
    }

    /// cc:161-164 — build the quic PubKey + subscribe the two handler boxes.
    fn subscribe_quic_handlers(&mut self) {
        // The quic publisher name is "quic_logging" (quic_events.h:35 —
        // quic_logging_pub_key = { "quic_logging", QUIC_MAX_EVENT }); the
        // NUL-terminated seat is a thread_local RefCell<CString>.
        thread_local! {
            static QUIC_PUB_NAME: std::cell::RefCell<std::ffi::CString> =
                std::cell::RefCell::new(std::ffi::CString::new("quic_logging").unwrap_or_default());
        }
        let pub_ptr: *const i8 = QUIC_PUB_NAME.with(|c| c.borrow().as_ptr());
        let key = PubKey {
            publisher: pub_ptr,
            num_events: QuicLoggingEventIds::QUIC_MAX_EVENT, // ground QUIC_MAX_EVENT = 2
        };

        let mut client_hello = Box::new(QuicClientHelloHandler::new(
            QUIC_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        ));
        DataBus::subscribe_global(
            &key,
            QuicLoggingEventIds::QUIC_CLIENT_HELLO_EVENT,
            &mut *client_hello as *mut dyn DataHandler,
        );
        self.client_hello = Some(client_hello);

        let mut handshake_complete = Box::new(QuicHandshakeCompleteHandler::new(
            QUIC_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        ));
        DataBus::subscribe_global(
            &key,
            QuicLoggingEventIds::QUIC_HANDSHAKE_COMPLETE_EVENT,
            &mut *handshake_complete as *mut dyn DataHandler,
        );
        self.handshake_complete = Some(handshake_complete);
    }
}

/// Ground extractor_quic.h — the S_NAME-equivalent module name for the quic
/// extractor's handler (the ground rides S_NAME = "extractor", extractor.h:36).
pub const QUIC_HANDLER_MODULE_NAME: &[u8] = b"extractor\0";

/// The QuicExtractor's ExtractorEventDispatch impl (the ground's get_field_names
/// is inherited from ExtractorEvent — extractor_quic.h declares no override, so
/// the base's get_field_names is what the handlers vector surfaces). The port
/// rides the base's get_field_names (the fd_str leg is a documented wall).
impl crate::network_inspectors::extractor::extractor_service::ExtractorEventDispatch
    for QuicExtractor
{
    fn get_field_names(&mut self) -> Vec<&'static str> {
        self.base.get_field_names()
    }
}
