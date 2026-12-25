//! extractor_file field getters — ported from network_inspectors/extractor/
//! extractor_file.cc:36-137 (the static field getters + field maps).
//!
//! GROUND PATTERN (extractor_file.cc:36-137):
//!   14 static getters, each `static_cast<const FileEvent*>(event)->get_X()`,
//!   registered into 4 field maps (sub_num_getters/sub_buf_getters/
//!   sub_dbl_getters/sub_getters) consumed by the FileExtractor ctor's
//!   append() loop.
//!
//! SLICE SCOPE (unit 12): the getters + field maps ONLY, taking &FileEvent
//! directly. The event-dispatch machinery (DataEvent->FileEvent downcast,
//! subscribe_global, log()/append(), the ctor loop, handle()) is a separate
//! design wall — NOT ported here.
//!
//! DEVIATIONS:
//! - The ground getters take (const DataEvent*, const Flow*); the port takes
//!   &FileEvent (no downcast path exists; DataEvent is a placeholder struct,
//!   data_bus.rs:104). The ground's const Flow* param is dropped — no getter
//!   in this slice reads it (get_analyzer, the only flow-reader, is deferred).
//! - get_analyzer (cc:82-88) is a documented-deferred seat: flow->gadget->
//!   get_name() has no valid target (Inspector is fieldless, inspector.rs:123;
//!   get_name() is a no-receiver placeholder, inspector.rs:231). Rides the
//!   ground's null-gadget fallback: returns "".

use crate::pub_sub::file_events::FileEvent;

// --- the 13 FileEvent-backed getters (ground cc:36-80, 89-104) ---

/// Ground cc:36-39: get_seen_bytes -> FileEvent::get_seen_bytes()
pub fn get_seen_bytes(ev: &FileEvent) -> u64 { ev.get_seen_bytes() }

/// Ground cc:41-44: get_total_bytes
pub fn get_total_bytes(ev: &FileEvent) -> u64 { ev.get_total_bytes() }

/// Ground cc:46-49: get_extracted_size
pub fn get_extracted_size(ev: &FileEvent) -> u64 { ev.get_extracted_size() }

/// Ground cc:51-54: get_duration (ground double -> port f64)
pub fn get_duration(ev: &FileEvent) -> f64 { ev.get_duration() }

/// Ground cc:56-59: get_timedout
pub fn get_timedout(ev: &FileEvent) -> bool { ev.get_timedout() }

/// Ground cc:61-64: get_is_orig
pub fn get_is_orig(ev: &FileEvent) -> bool { ev.get_is_orig() }

/// Ground cc:66-69: get_is_extracted_cutoff -> FileEvent::get_extracted_cutoff()
pub fn get_is_extracted_cutoff(ev: &FileEvent) -> bool { ev.get_extracted_cutoff() }

/// Ground cc:76-79: get_fuid
pub fn get_fuid(ev: &FileEvent) -> u64 { ev.get_fuid() }

// --- the string getters (ground .c_str() -> port Option<&str>) ---
// DEVIATION: the ground returns const char* via .c_str(); the port's
// FileEvent getters return Option<&str>. The .c_str() leg (empty C string
// for a null std::string) has no Option<&str> equivalent; the port returns
// the Option directly. Units 13+ (the log()/append() chain) will map
// Option<&str> -> C string at the dispatch boundary.

/// Ground cc:71-74: get_extracted_name -> FileEvent::get_extracted_name()
pub fn get_extracted_name(ev: &FileEvent) -> Option<&str> { ev.get_extracted_name() }

/// Ground cc:89-92: get_source
pub fn get_source(ev: &FileEvent) -> Option<&str> { ev.get_source() }

/// Ground cc:94-97: get_mime_type
pub fn get_mime_type(ev: &FileEvent) -> Option<&str> { ev.get_mime_type() }

/// Ground cc:99-102: get_filename
pub fn get_filename(ev: &FileEvent) -> Option<&str> { ev.get_filename() }

/// Ground cc:104-107: get_sha256
pub fn get_sha256(ev: &FileEvent) -> Option<&str> { ev.get_sha256() }

/// Ground cc:82-88: get_analyzer — DOCUMENTED-DEFERRED seat.
/// The ground reads flow->gadget->get_name(); the port's Inspector is
/// fieldless (inspector.rs:123) with a no-receiver placeholder get_name()
/// (inspector.rs:231). No valid target. Rides the ground's null-gadget
/// fallback (cc:86): returns "".
pub fn get_analyzer(_ev: &FileEvent) -> &str { "" }

/// Ground cc:82-88, Option<&str> seat form for the sub_buf_getters map
/// (the map's value type is fn(&FileEvent) -> Option<&str>; the deferred
/// analyzer rides Some("") == the ground's null-gadget fallback).
pub fn get_analyzer_deferred(_ev: &FileEvent) -> Option<&str> { Some("") }

// --- the 4 field maps (ground cc:109-137), key order + membership verbatim ---

/// Ground cc:109-115: sub_num_getters (NumGetFn map)
pub fn sub_num_getters() -> Vec<(&'static str, fn(&FileEvent) -> u64)> {
    vec![
        ("fuid", get_fuid),
        ("seen_bytes", get_seen_bytes),
        ("total_bytes", get_total_bytes),
        ("extracted_size", get_extracted_size),
    ]
}

/// Ground cc:117-125: sub_buf_getters (BufGetFn map)
/// DEVIATION: the ground's BufGetFn returns const char*; the port's string
/// getters return Option<&str>, so this map's value type is
/// fn(&FileEvent) -> Option<&str>. get_analyzer rides the deferred "".
pub fn sub_buf_getters() -> Vec<(&'static str, fn(&FileEvent) -> Option<&str>)> {
    vec![
        ("analyzers", get_analyzer_deferred), // get_analyzer deferred -> ""
        ("source", get_source),
        ("filename", get_filename),
        ("mime_type", get_mime_type),
        ("extracted", get_extracted_name),
        ("sha256", get_sha256),
    ]
}

/// Ground cc:127-130: sub_dbl_getters (DblGetFn map)
pub fn sub_dbl_getters() -> Vec<(&'static str, fn(&FileEvent) -> f64)> {
    vec![("duration", get_duration)]
}

/// Ground cc:132-137: sub_getters (SubGetFn map — the bool fields)
pub fn sub_getters() -> Vec<(&'static str, fn(&FileEvent) -> bool)> {
    vec![
        ("timedout", get_timedout),
        ("is_orig", get_is_orig),
        ("extracted_cutoff", get_is_extracted_cutoff),
    ]
}

// ============================================================================
// A3.8 — the FileExtractor handler class (ground extractor_file.cc:141-165 +
// extractor_file.h). Unblocked by the A3.5/A3.6/A3.7 handler-class +
// service-factory idiom.
//
// SHAPE: composition seat over the base ExtractorEvent (the A3.5/A3.7 house
// idiom). The ctor runs the base append-loop + subscribes one `Eof` handler on
// file_adv_pub_key (FILE_COMPLETE).
//
// DEVIATIONS (all cited):
//   - The ground's `Extractor& i` owner seat rides nothing (A3.5 wall).
//   - The sub_num/sub_buf/sub_dbl/sub append legs (cc:155-160) are a WALL:
//     the port's file getters are `fn(&FileEvent) -> Ret` maps
//     (extractor_file.rs:90-137), NOT `fn(&dyn DataEvent, &Flow) -> Ret`, so
//     they have no DataField target (LAW #37). Only the three BASE append legs
//     (nts/sip/num) are wired.
//   - The Eof handler's owner leg + record emission ride nothing (A3.3c-y
//     typed-handler idiom; handle() leg is a separate unit).
//   - The subscribe_global 4th arg (SnortConfig) threads through GLOBAL_DBUS.
//   - file_adv_pub_key num_ids = 1 (ground FileEventIds::num_ids, only
//     FILE_COMPLETE=*** defined; file_inspect.h:50).
// ============================================================================

use crate::file_api::file_lib::FILE_EVENT_ID_FILE_COMPLETE;
use crate::framework::data_bus::{DataBus, DataEvent, DataHandler, PubKey};
use crate::network_inspectors::extractor::extractors::{
    ExtractorEvent, NUM_GETTERS, SIP_GETTERS, NTS_GETTERS,
};

/// Ground extractor_file.cc:141-165 + extractor_file.h. Composition seat over
/// the base ExtractorEvent (the ground's inheritance has no Rust equivalent).
pub struct FileExtractor {
    /// The base ExtractorEvent (service_type/pick_by_default/tenant_id +
    /// nts_fields/sip_fields/num_fields/...).
    pub base: ExtractorEvent,
    /// The Eof DataHandler box, boxed for the subscribe_global call.
    pub eof: Option<Box<FileEofHandler>>,
}

/// Ground extractor_file.h `using Eof = Handler<FileExtractor>;` + the generic
/// Handler<T> template (extractors.h:92-97). The port's typed-handler idiom is
/// a concrete DataHandler struct with a callable handle seat (A3.3c-y); the
/// owner leg is a documented wall.
pub struct FileEofHandler {
    module_name: *const i8,
}

impl FileEofHandler {
    pub fn new(module_name: *const i8) -> Self {
        Self { module_name }
    }
}

impl DataHandler for FileEofHandler {
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {}
}

impl FileExtractor {
    /// Ground extractor_file.cc:141-164 the ctor. DEVIATIONS: the `Extractor&`
    /// owner seat rides nothing (block header); the sub-getter append legs are
    /// a documented wall (block header — LAW #37).
    pub fn new(tenant: u32, fields: &[String]) -> Self {
        // cc:142  : ExtractorEvent(ServiceType::FILE, i, t)
        // ServiceType::FILE rides ServiceType::new() (the port's ServiceType has
        // no FILE const face; new() is the default seat — cited deviation).
        let base = ExtractorEvent::new(
            crate::network_inspectors::extractor::extractor_enums::ServiceType::new(),
            false,
            tenant,
        );

        let mut ex = FileExtractor { base, eof: None };

        // cc:144-161  for (const auto& f : fields) { append(nts/sip/num, ...) }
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

        // cc:162-163  DataBus::subscribe_global(file_adv_pub_key,
        // FileEventIds::FILE_COMPLETE, new Eof(*this, S_NAME), ...).
        ex.subscribe_file_eof_handler();
        ex
    }

    /// cc:162-163 — build the file_adv PubKey + subscribe the Eof handler box.
    fn subscribe_file_eof_handler(&mut self) {
        // The file_adv publisher name is "file_adv_events" (file_inspect.h:50 —
        // file_adv_pub_key = { "file_adv_events", FileEventIds::num_ids }); the
        // NUL-terminated seat is a thread_local RefCell<CString>.
        thread_local! {
            static FILE_ADV_PUB_NAME: std::cell::RefCell<std::ffi::CString> =
                std::cell::RefCell::new(std::ffi::CString::new("file_adv_events").unwrap_or_default());
        }
        let pub_ptr: *const i8 = FILE_ADV_PUB_NAME.with(|c| c.borrow().as_ptr());
        let key = PubKey {
            publisher: pub_ptr,
            num_events: 1, // FileEventIds::num_ids (only FILE_COMPLETE=*** defined)
        };

        let mut eof = Box::new(FileEofHandler::new(
            FILE_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        ));
        DataBus::subscribe_global(
            &key,
            FILE_EVENT_ID_FILE_COMPLETE,
            &mut *eof as *mut dyn DataHandler,
        );
        self.eof = Some(eof);
    }
}

/// Ground extractor_file.h — the S_NAME-equivalent module name for the file
/// extractor's handler (the ground rides S_NAME = "extractor", extractor.h:36).
pub const FILE_HANDLER_MODULE_NAME: &[u8] = b"extractor\0";

/// The FileExtractor's ExtractorEventDispatch impl (the ground's get_field_names
/// — extractor_file.cc:189-198 — is base + sub_fields; the sub_fields leg is a
/// documented wall, so the port rides the base's get_field_names).
impl crate::network_inspectors::extractor::extractor_service::ExtractorEventDispatch
    for FileExtractor
{
    fn get_field_names(&mut self) -> Vec<&'static str> {
        self.base.get_field_names()
    }
}
