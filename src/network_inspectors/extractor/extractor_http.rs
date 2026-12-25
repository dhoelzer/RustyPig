//! extractor_http field getters — ported from network_inspectors/extractor/
//! extractor_http.cc:40-167 (the static field getters + the 3 field maps).
//!
//! GROUND PATTERN (extractor_http.cc:40-167):
//!   19 static getters — each a `static_cast<const
//!   HttpTransactionEndEvent*>(event)` delegation — registered into 3
//!   field maps (sub_buf_getters cc:138-146, sub_num_getters cc:148-154,
//!   sub_getters cc:156-167) consumed by the HttpExtractor ctor's
//!   append() loop (cc:171-192).
//!
//! SLICE SCOPE (unit 14, the unit-12/13 pattern): the getters + field maps
//! ONLY, taking &HttpTransactionEndEvent directly (the port event is
//! landed at pub_sub/http_transaction_end_event.rs). The event-dispatch
//! machinery (the ctor's append() loop, internal_tinit, handle(),
//! get_field_names, subscribe_global/DataBus wiring,
//! DataEvent->typed-event downcast) is a separate design wall — NOT
//! ported here (same wall as units 12/13).
//!
//! SIGNATURE CONVENTION (unit 12/13): the ground's `const DataEvent*` and
//! `const Flow*` params are dropped; each getter takes the typed value it
//! actually reads. No downcast is invented.
//!
//! DEVIATIONS:
//! - The 9 Field-returning getters (ground cc:40-68, :78-86, :108-111)
//!   return `&Field`, but the port event face's getters (get_method,
//!   get_host_hdr, get_uri, get_user_agent, get_referer_hdr,
//!   get_origin_hdr, get_stat_code, get_stat_msg, get_info_msg) all
//!   return `*const c_void` — there is NO `&Field` to return and NO
//!   string face. These are DOCUMENTED-DEFERRED seats returning
//!   `Field::FIELD_NULL` (the landed const, http_field.rs:86). The raw
//!   `*const c_void` pointers are NOT fabricated into Fields.
//! - The 6 const char* getters (ground cc:70-76, :113-136) return
//!   `event->get_X().c_str()`, but the port event face returns
//!   `*const c_void` (NOT a String), so there is no `.c_str()`. These
//!   are DOCUMENTED-DEFERRED seats returning `""`.
//! - Ground/port NAME mismatches (kept GROUND names in the maps; the
//!   port-face names are noted in the comments): ground `get_referrer`
//!   delegates to the port face `get_referer_hdr`; ground `get_origin`
//!   delegates to the port face `get_origin_hdr`; ground `get_host`
//!   delegates to the port face `get_host_hdr`.
//! - get_version (cc:70-76): the ground reads a `VersionId` then
//!   `version_id_to_str(version) ? ... : ""`; the port event face has
//!   NO VersionId (get_version returns `*const c_void`), so the seat
//!   returns `""` — no VersionId is fabricated and version_id_to_str
//!   is NOT called.
//! - get_orig_filenames/get_resp_filenames (cc:118-126): the ground
//!   calls `event->get_filename(HttpCommon::SRC_CLIENT/SERVER)`; the
//!   port event has no `get_transaction_files` face — its
//!   `get_filename(*const c_void) -> *const c_void` is a different
//!   signature. The seat returns `""`.
//! - get_orig_mime_types/get_resp_mime_types (cc:128-136): the ground
//!   calls `event->get_content_type(HttpCommon::SRC_CLIENT/SERVER)`;
//!   the port `get_content_type(*const c_void) -> *const c_void` takes
//!   a raw pointer, not the landed SourceId. The seat returns `""`.
//! - get_info_code (cc:103-106): the port event returns `u8` (REAL) but
//!   the ground returns uint64_t — the delegation casts `as u64` at
//!   the ground's return boundary.
//! - The ground's maps are heterogeneous fn tables dispatched via the
//!   ctor's append() loop (out of scope), so the maps are ORDERED
//!   (name, tag) tables — ground key order + membership verbatim,
//!   value dispatch deferred with the ctor's append() loop.

use crate::pub_sub::http_transaction_end_event::HttpTransactionEndEvent;
use crate::service_inspectors::http_inspect::http_field::Field;

// --- Group A: the Field-returning getters (ground cc:40-68, :78-86, :108-111) ---
//
// DOCUMENTED-DEFERRED seats: the port event face returns *const c_void,
// NOT &Field. Each returns Field::FIELD_NULL (http_field.rs:86) — the
// landed const. No Field is fabricated from a raw pointer.

/// Ground cc:40-43: get_method -> event->get_method().
/// Field-returning getter deferred — event face returns *const c_void;
/// needs Field plumbed.
pub fn get_method(_ev: &HttpTransactionEndEvent) -> &'static Field {
    &Field::FIELD_NULL
}

/// Ground cc:45-48: get_host -> event->get_host_hdr() (the port face is
/// `get_host_hdr`, returning *const c_void).
/// Field-returning getter deferred — event face returns *const c_void;
/// needs Field plumbed.
pub fn get_host(_ev: &HttpTransactionEndEvent) -> &'static Field {
    &Field::FIELD_NULL
}

/// Ground cc:55-58: get_uri -> event->get_uri().
/// Field-returning getter deferred — event face returns *const c_void;
/// needs Field plumbed.
pub fn get_uri(_ev: &HttpTransactionEndEvent) -> &'static Field {
    &Field::FIELD_NULL
}

/// Ground cc:50-53: get_user_agent -> event->get_user_agent().
/// Field-returning getter deferred — event face returns *const c_void;
/// needs Field plumbed.
pub fn get_user_agent(_ev: &HttpTransactionEndEvent) -> &'static Field {
    &Field::FIELD_NULL
}

/// Ground cc:60-63: get_referrer -> event->get_referer_hdr(). NAME
/// MISMATCH: ground `get_referrer`, port face `get_referer_hdr` (kept
/// the GROUND name; the port-face name is noted here and in the map).
/// Field-returning getter deferred — event face returns *const c_void;
/// needs Field plumbed.
pub fn get_referrer(_ev: &HttpTransactionEndEvent) -> &'static Field {
    &Field::FIELD_NULL
}

/// Ground cc:65-68: get_origin -> event->get_origin_hdr(). NAME
/// MISMATCH: ground `get_origin`, port face `get_origin_hdr` (kept the
/// GROUND name; the port-face name is noted here and in the map).
/// Field-returning getter deferred — event face returns *const c_void;
/// needs Field plumbed.
pub fn get_origin(_ev: &HttpTransactionEndEvent) -> &'static Field {
    &Field::FIELD_NULL
}

/// Ground cc:78-81: get_stat_code -> event->get_stat_code().
/// Field-returning getter deferred — event face returns *const c_void;
/// needs Field plumbed.
pub fn get_stat_code(_ev: &HttpTransactionEndEvent) -> &'static Field {
    &Field::FIELD_NULL
}

/// Ground cc:83-86: get_stat_msg -> event->get_stat_msg().
/// Field-returning getter deferred — event face returns *const c_void;
/// needs Field plumbed.
pub fn get_stat_msg(_ev: &HttpTransactionEndEvent) -> &'static Field {
    &Field::FIELD_NULL
}

/// Ground cc:108-111: get_info_msg -> event->get_info_msg().
/// Field-returning getter deferred — event face returns *const c_void;
/// needs Field plumbed.
pub fn get_info_msg(_ev: &HttpTransactionEndEvent) -> &'static Field {
    &Field::FIELD_NULL
}

// --- Group B: the const char* getters (ground cc:70-76, :113-136) ---
//
// DOCUMENTED-DEFERRED seats: the port event face returns *const c_void
// (NOT a String), so there is no `.c_str()`. Each returns "".

/// Ground cc:70-76: get_version reads `VersionId version =
/// event->get_version()` then `version_id_to_str(version) ? ... : ""`.
/// The port event's get_version returns `*const c_void`; there is NO
/// VersionId on the event face (version_id_to_str is landed at
/// http_enum.rs:447 but unreachable from here). DOCUMENTED-DEFERRED
/// seat returning "" — no VersionId fabricated, version_id_to_str NOT
/// called.
pub fn get_version(_ev: &HttpTransactionEndEvent) -> &'static str {
    ""
}

/// Ground cc:113-116: get_proxied -> event->get_proxied().c_str(). The
/// port `get_proxied()` returns `*const c_void`, so there is no
/// `.c_str()`. DOCUMENTED-DEFERRED seat returning "".
pub fn get_proxied(_ev: &HttpTransactionEndEvent) -> &'static str {
    ""
}

/// Ground cc:118-121: get_orig_filenames ->
/// event->get_filename(HttpCommon::SRC_CLIENT).c_str(). The port event
/// has NO `get_transaction_files`/typed `get_filename(SourceId)` face —
/// its `get_filename(*const c_void) -> *const c_void` is a different
/// signature. DOCUMENTED-DEFERRED seat returning "".
pub fn get_orig_filenames(_ev: &HttpTransactionEndEvent) -> &'static str {
    ""
}

/// Ground cc:123-126: get_resp_filenames ->
/// event->get_filename(HttpCommon::SRC_SERVER).c_str(). Same missing
/// face as get_orig_filenames. DOCUMENTED-DEFERRED seat returning "".
pub fn get_resp_filenames(_ev: &HttpTransactionEndEvent) -> &'static str {
    ""
}

/// Ground cc:128-131: get_orig_mime_types ->
/// event->get_content_type(HttpCommon::SRC_CLIENT).c_str(). The port
/// `get_content_type(*const c_void) -> *const c_void` takes a raw
/// pointer, not the landed SourceId (SRC_CLIENT=0, http_common.rs).
/// DOCUMENTED-DEFERRED seat returning "".
pub fn get_orig_mime_types(_ev: &HttpTransactionEndEvent) -> &'static str {
    ""
}

/// Ground cc:133-136: get_resp_mime_types ->
/// event->get_content_type(HttpCommon::SRC_SERVER).c_str(). Same raw
/// pointer face as get_orig_mime_types. DOCUMENTED-DEFERRED seat
/// returning "".
pub fn get_resp_mime_types(_ev: &HttpTransactionEndEvent) -> &'static str {
    ""
}

// --- Group C: the numeric getters (ground cc:88-107) ---
//
// REAL delegations: the port event face's typed getters are landed.

/// Ground cc:88-91: get_trans_depth -> event->get_trans_depth(). REAL
/// delegation (port face returns u64).
pub fn get_trans_depth(ev: &HttpTransactionEndEvent) -> u64 {
    ev.get_trans_depth()
}

/// Ground cc:93-96: get_request_body_len ->
/// event->get_request_body_len(). REAL delegation (port face returns
/// u64).
pub fn get_request_body_len(ev: &HttpTransactionEndEvent) -> u64 {
    ev.get_request_body_len()
}

/// Ground cc:98-101: get_response_body_len ->
/// event->get_response_body_len(). REAL delegation (port face returns
/// u64).
pub fn get_response_body_len(ev: &HttpTransactionEndEvent) -> u64 {
    ev.get_response_body_len()
}

/// Ground cc:103-106: get_info_code -> event->get_info_code() (ground
/// returns uint64_t). The port face returns `u8` (REAL) — the cast to
/// u64 is applied at the ground's return boundary.
pub fn get_info_code(ev: &HttpTransactionEndEvent) -> u64 {
    ev.get_info_code() as u64
}

// --- the 3 field maps (ground cc:138-146, :148-154, :156-167) ---
//
// DEVIATION: the ground's maps are map<string, BufGetFn/NumGetFn/
// SubGetFn> tables of heterogeneous signatures dispatched via the
// ctor's append() loop (out of scope), so these are ordered
// (name, tag) tables: ground key ORDER + MEMBERSHIP verbatim; the tag
// identifies which getter the dispatch layer will call.

/// Value tag for the sub_buf_getters/sub_num_getters/sub_getters
/// dispatch layer. Each variant names the getter the append() loop
/// will dispatch to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractorHttpGetter {
    // sub_getters (Field-returning)
    Method,
    Host,
    Uri,
    UserAgent,
    Referrer,
    Origin,
    StatCode,
    StatMsg,
    InfoMsg,
    // sub_buf_getters (const char*-returning)
    Version,
    Proxied,
    OrigFilenames,
    RespFilenames,
    OrigMimeTypes,
    RespMimeTypes,
    // sub_num_getters (numeric)
    TransDepth,
    RequestBodyLen,
    ResponseBodyLen,
    InfoCode,
}

/// Ground cc:138-146: sub_buf_getters — 6 entries, ground order:
/// version, proxied, orig_filenames, resp_filenames, orig_mime_types,
/// resp_mime_types.
pub fn sub_buf_getters() -> Vec<(&'static str, ExtractorHttpGetter)> {
    vec![
        ("version", ExtractorHttpGetter::Version),
        ("proxied", ExtractorHttpGetter::Proxied),
        ("orig_filenames", ExtractorHttpGetter::OrigFilenames),
        ("resp_filenames", ExtractorHttpGetter::RespFilenames),
        ("orig_mime_types", ExtractorHttpGetter::OrigMimeTypes),
        ("resp_mime_types", ExtractorHttpGetter::RespMimeTypes),
    ]
}

/// Ground cc:148-154: sub_num_getters — 4 entries, ground order:
/// trans_depth, request_body_len, response_body_len, info_code.
pub fn sub_num_getters() -> Vec<(&'static str, ExtractorHttpGetter)> {
    vec![
        ("trans_depth", ExtractorHttpGetter::TransDepth),
        ("request_body_len", ExtractorHttpGetter::RequestBodyLen),
        ("response_body_len", ExtractorHttpGetter::ResponseBodyLen),
        ("info_code", ExtractorHttpGetter::InfoCode),
    ]
}

/// Ground cc:156-167: sub_getters — 9 entries, ground order: method,
/// host, uri, user_agent, referrer, origin, status_code, status_msg,
/// info_msg. NOTE the key/ground-function name pairs: the ground map
/// keys "status_code"/"status_msg" bind get_stat_code/get_stat_msg
/// (cc:164-165), and keys "referrer"/"origin" bind get_referrer/
/// get_origin (cc:162-163) whose port faces are get_referer_hdr/
/// get_origin_hdr.
pub fn sub_getters() -> Vec<(&'static str, ExtractorHttpGetter)> {
    vec![
        ("method", ExtractorHttpGetter::Method),
        ("host", ExtractorHttpGetter::Host),
        ("uri", ExtractorHttpGetter::Uri),
        ("user_agent", ExtractorHttpGetter::UserAgent),
        ("referrer", ExtractorHttpGetter::Referrer),
        ("origin", ExtractorHttpGetter::Origin),
        ("status_code", ExtractorHttpGetter::StatCode),
        ("status_msg", ExtractorHttpGetter::StatMsg),
        ("info_msg", ExtractorHttpGetter::InfoMsg),
    ]
}

// ============================================================================
// A3.10 — the HttpExtractor handler class (ground extractor_http.cc:171-190 +
// extractor_http.h:27). Unblocked by the A3.5-A3.9 handler-class +
// service-factory idiom.
//
// SHAPE: composition seat over the base ExtractorEvent. The ctor runs the base
// append-loop + subscribes one `Eot` handler on http_pub_key
// (END_OF_TRANSACTION).
//
// DEVIATIONS (all cited):
//   - The ground's `Extractor& i` owner seat rides nothing (A3.5 wall).
//   - The sub_num/sub_buf/sub append legs (cc:181-186) are a WALL: the port's
//     http getters are (name, ExtractorHttpGetter) tables
//     (extractor_http.rs:267-309), NOT `fn(&dyn DataEvent, &Flow) -> Ret`, so
//     they have no DataField target (LAW #37). Only the three BASE append legs
//     (nts/sip/num) are wired.
//   - The Eot handler's owner leg + record emission ride nothing (A3.3c-y
//     typed-handler idiom; handle() leg is a separate unit).
//   - The subscribe_global 4th arg (SnortConfig) threads through GLOBAL_DBUS.
//   - http_pub_key name is "http_inspect" (http_event_ids.h:47 — NOT "http"),
//     num_ids = 8 (HttpEventIds::HTTP_EVENT_IDS_NUM_IDS).
// ============================================================================

use crate::framework::data_bus::{DataBus, DataEvent, DataHandler, PubKey};
use crate::network_inspectors::extractor::extractors::{ExtractorEvent, NUM_GETTERS, SIP_GETTERS, NTS_GETTERS};
use crate::pub_sub::http_event_ids::HttpEventIds;

/// Ground extractor_http.cc:171-190 + extractor_http.h:27. Composition seat over
/// the base ExtractorEvent (the ground's inheritance has no Rust equivalent).
pub struct HttpExtractor {
    /// The base ExtractorEvent (service_type/pick_by_default/tenant_id +
    /// nts_fields/sip_fields/num_fields/...).
    pub base: ExtractorEvent,
    /// The Eot DataHandler box, boxed for the subscribe_global call.
    pub eot: Option<Box<HttpEotHandler>>,
}

/// Ground extractor_http.h `using Eot = Handler<HttpExtractor>;` + the generic
/// Handler<T> template (extractors.h:92-97). The port's typed-handler idiom is
/// a concrete DataHandler struct with a callable handle seat (A3.3c-y); the
/// owner leg is a documented wall.
pub struct HttpEotHandler {
    module_name: *const i8,
}

impl HttpEotHandler {
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for HttpEotHandler {
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {}
}

impl HttpExtractor {
    /// Ground extractor_http.cc:171-189 the ctor. DEVIATIONS: the `Extractor&`
    /// owner seat rides nothing (block header); the sub-getter append legs are
    /// a documented wall (block header — LAW #37).
    pub fn new(tenant: u32, fields: &[String]) -> Self {
        // cc:172  : ExtractorEvent(ServiceType::HTTP, i, t)
        // ServiceType::HTTP rides ServiceType::new() (the port's ServiceType has
        // no HTTP const face; new() is the default seat — cited deviation).
        let base = ExtractorEvent::new(
            crate::network_inspectors::extractor::extractor_enums::ServiceType::new(),
            false,
            tenant,
        );

        let mut ex = HttpExtractor { base, eot: None };

        // cc:174-187  for (const auto& f : fields) { append(nts/sip/num, ...) }
        // The three base append legs ride the landed getter maps. The sub legs
        // are a documented wall (block header — LAW #37).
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

        // cc:188-189  DataBus::subscribe_global(http_pub_key,
        // HttpEventIds::END_OF_TRANSACTION, new Eot(*this, S_NAME), ...).
        ex.subscribe_http_eot_handler();
        ex
    }

    /// cc:188-189 — build the http PubKey + subscribe the Eot handler box.
    fn subscribe_http_eot_handler(&mut self) {
        // The http publisher name is "http_inspect" (http_event_ids.h:47 —
        // http_pub_key = { "http_inspect", HttpEventIds::num_ids }); the
        // NUL-terminated seat is a thread_local RefCell<CString>.
        thread_local! {
            static HTTP_PUB_NAME: std::cell::RefCell<std::ffi::CString> =
                std::cell::RefCell::new(std::ffi::CString::new("http_inspect").unwrap_or_default());
        }
        let pub_ptr: *const i8 = HTTP_PUB_NAME.with(|c| c.borrow().as_ptr());
        let key = PubKey {
            publisher: pub_ptr,
            num_events: HttpEventIds::HTTP_EVENT_IDS_NUM_IDS, // ground num_ids = 8
        };

        let mut eot = Box::new(HttpEotHandler::new(
            HTTP_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        ));
        DataBus::subscribe_global(
            &key,
            HttpEventIds::END_OF_TRANSACTION,
            &mut *eot as *mut dyn DataHandler,
        );
        self.eot = Some(eot);
    }
}

/// Ground extractor_http.h — the S_NAME-equivalent module name for the http
/// extractor's handler (the ground rides S_NAME = "extractor", extractor.h:36).
pub const HTTP_HANDLER_MODULE_NAME: &[u8] = b"extractor\0";

/// The HttpExtractor's ExtractorEventDispatch impl (the ground's get_field_names
/// is inherited from ExtractorEvent — extractor_http.h declares no override, so
/// the base's get_field_names is what the handlers vector surfaces). The port
/// rides the base's get_field_names (the sub-getter legs are a documented wall).
impl crate::network_inspectors::extractor::extractor_service::ExtractorEventDispatch
    for HttpExtractor
{
    fn get_field_names(&mut self) -> Vec<&'static str> {
        self.base.get_field_names()
    }
}
