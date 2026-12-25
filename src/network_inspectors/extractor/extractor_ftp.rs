// extractor_ftp helpers - ported from network_inspectors/extractor/extractor_ftp.h

pub struct ExtractorFtp {
    // Stub: C integration point.
}

impl ExtractorFtp {
    pub fn new() -> Self {
        Self {}
    }
}

// ============================================================================
// A3.13 — the FtpExtractor handler class (ground extractor_ftp.cc:420-447 +
// extractor_ftp.h:66). Unblocked by the A3.5-A3.12 handler-class +
// service-factory idiom.
//
// SHAPE: composition seat over the base ExtractorEvent. The ctor runs the base
// append-loop + subscribes TWO handlers (`Req` + `Resp`) on ftp_pub_key
// (FTP_REQUEST + FTP_RESPONSE).
//
// DEVIATIONS (all cited):
//   - The ground's `Extractor& i` owner seat rides nothing (A3.5 wall).
//   - The fd_buf/fd_sip/fd_num/fd_sub append legs (cc:424-431) are a WALL: the
//     port's flow fd getters are NOT landed, so fd_*_fields stay empty. Only
//     the three BASE append legs (nts/sip/num) are wired.
//   - The Req/Resp handlers' owner legs + record emission ride nothing (A3.3c-y
//     typed-handler idiom; handle() leg is a separate unit).
//   - The subscribe_global 4th args (SnortConfig) thread through GLOBAL_DBUS.
//   - ftp_pub_key name is "ftp" (ftp_events.h:40), num_ids = MAX = 2
//     (FtpEventIds::MAX; FTP_REQUEST=0, FTP_RESPONSE=1).
//   - The ground FtpExtractorService ctor pushes THREE classes
//     (FtpRequestExtractor/FtpResponseExtractor/FtpExtractor); this unit ports
//     FtpExtractor (the "eot" event). The other two are future units.
// ============================================================================

use crate::framework::data_bus::{DataBus, DataEvent, DataHandler, PubKey};
use crate::network_inspectors::extractor::extractors::{
    ExtractorEvent, NUM_GETTERS, SIP_GETTERS, NTS_GETTERS,
};
use crate::pub_sub::ftp_events::FtpEventIds;

/// Ground extractor_ftp.cc:420-447 + extractor_ftp.h:66. Composition seat over
/// the base ExtractorEvent (the ground's inheritance has no Rust equivalent).
pub struct FtpExtractor {
    /// The base ExtractorEvent (service_type/pick_by_default/tenant_id +
    /// nts_fields/sip_fields/num_fields/...).
    pub base: ExtractorEvent,
    /// The Req DataHandler box, boxed for the subscribe_global call.
    pub req: Option<Box<FtpReqHandler>>,
    /// The Resp DataHandler box, boxed for the subscribe_global call.
    pub resp: Option<Box<FtpRespHandler>>,
}

/// Ground extractor_ftp.h `using Req = Handler<FtpExtractor>;` + the generic
/// Handler<T> template (extractors.h:92-97). The port's typed-handler idiom is
/// a concrete DataHandler struct with a callable handle seat (A3.3c-y); the
/// owner leg is a documented wall.
pub struct FtpReqHandler {
    module_name: *const i8,
}

impl FtpReqHandler {
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for FtpReqHandler {
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {}
}

/// Ground extractor_ftp.h `using Resp = Handler<FtpExtractor>;`.
pub struct FtpRespHandler {
    module_name: *const i8,
}

impl FtpRespHandler {
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for FtpRespHandler {
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {}
}

impl FtpExtractor {
    /// Ground extractor_ftp.cc:420-446 the ctor. DEVIATIONS: the `Extractor&`
    /// owner seat rides nothing (block header); the fd_* append legs are
    /// documented walls (block header).
    pub fn new(tenant: u32, fields: &[String]) -> Self {
        // cc:420  : ExtractorEvent(ServiceType::FTP, i, t)
        // ServiceType::FTP rides ServiceType::new() (the port's ServiceType has
        // no FTP const face; new() is the default seat — cited deviation).
        let base = ExtractorEvent::new(
            crate::network_inspectors::extractor::extractor_enums::ServiceType::new(),
            false,
            tenant,
        );

        let mut ex = FtpExtractor {
            base,
            req: None,
            resp: None,
        };

        // cc:422-438  for (const auto& f : fields) { append(nts/sip/num, ...) }
        // The three base append legs ride the landed getter maps. The fd_* legs
        // are documented walls (block header).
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

        // cc:441-444  DataBus::subscribe_global(ftp_pub_key, FTP_REQUEST,
        // new Req(...)); + DataBus::subscribe_global(ftp_pub_key, FTP_RESPONSE,
        // new Resp(...));
        ex.subscribe_ftp_handlers();
        ex
    }

    /// cc:441-444 — build the ftp PubKey + subscribe the two handler boxes.
    fn subscribe_ftp_handlers(&mut self) {
        // The ftp publisher name is "ftp" (ftp_events.h:40 — ftp_pub_key =
        // { "ftp", FtpEventIds::MAX }); the NUL-terminated seat is a thread_local
        // RefCell<CString>.
        thread_local! {
            static FTP_PUB_NAME: std::cell::RefCell<std::ffi::CString> =
                std::cell::RefCell::new(std::ffi::CString::new("ftp").unwrap_or_default());
        }
        let pub_ptr: *const i8 = FTP_PUB_NAME.with(|c| c.borrow().as_ptr());
        let key = PubKey {
            publisher: pub_ptr,
            num_events: FtpEventIds::MAX, // ground MAX = 2
        };

        let mut req = Box::new(FtpReqHandler::new(FTP_HANDLER_MODULE_NAME.as_ptr() as *const i8));
        DataBus::subscribe_global(
            &key,
            FtpEventIds::FTP_REQUEST,
            &mut *req as *mut dyn DataHandler,
        );
        self.req = Some(req);

        let mut resp = Box::new(FtpRespHandler::new(FTP_HANDLER_MODULE_NAME.as_ptr() as *const i8));
        DataBus::subscribe_global(
            &key,
            FtpEventIds::FTP_RESPONSE,
            &mut *resp as *mut dyn DataHandler,
        );
        self.resp = Some(resp);
    }
}

/// Ground extractor_ftp.h — the S_NAME-equivalent module name for the ftp
/// extractor's handler (the ground rides S_NAME = "extractor", extractor.h:36).
pub const FTP_HANDLER_MODULE_NAME: &[u8] = b"extractor\0";

/// The FtpExtractor's ExtractorEventDispatch impl (the ground's get_field_names
/// is overridden at extractor_ftp.cc:449+ to add the fd_sub fields, but those
/// are a documented wall; the port rides the base's get_field_names).
impl crate::network_inspectors::extractor::extractor_service::ExtractorEventDispatch
    for FtpExtractor
{
    fn get_field_names(&mut self) -> Vec<&'static str> {
        self.base.get_field_names()
    }
}
