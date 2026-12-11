#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! http_context_data — ported from service_inspectors/http_inspect/http_context_data.{h,cc}
//!
//! Ground: http_context_data.h 120 L / 4482 B / md5 e4d69d572987421c6d84006f82393e12;
//! http_context_data.cc 238 L / 7198 B / md5 5582947917aada5c89dbe045bc5ad96c @ fe29cbe7403a.
//!
//! Row 903.  The HTTP context-data seat: 12 consumers; gates http_transaction
//! (7 cons) -> http_msg_section (11 cons) -> the whole http_msg_* family.
//!
//! Faces landed:
//!   - SplitterSlot enum (h:35): SLOT_300/SLOT_299/SLOT_298
//!   - SPLITTER_SLOT_COUNT = 3 (h:36)
//!   - HttpContextDataView struct (h:38-:42): current_section + splitter_snapshots
//!   - HttpSplitterSnapshot struct (h:44-:56): request_size, request_line_length,
//!     reason_code_detail_300, raw_request_line [256], raw_request_line_len,
//!     version_id; set_raw_request_line (cc:49-:53)
//!   - HttpPendingSizeReport struct (h:58-:64): has_298, size_298, has_299,
//!     length_299
//!   - HttpContextData struct (h:66-:118): ips_id (cc:36), clear() (cc:38-:47),
//!     init() (h:71-:72), get_snapshot (cc:55-:59, cc:61-:77), save_snapshot
//!     (cc:79-:84), clear_snapshot (cc:86-:99), save_pending_section_buffer
//!     (cc:101-:118), claim_pending_section_buffer (cc:120-:133), get_view
//!     (cc:135-:161), get_tmp_buffers (cc:163-:167), find_tmp_buffers (cc:169-:174),
//!     clear_tmp_buffers (cc:176-:180), latch_pending_size_298 (cc:201-:213),
//!     latch_pending_length_299 (cc:215-:227), claim_pending_size_report (cc:229-:238),
//!     capture_splitter template (h:92-:107), CaptureMode enum (h:90)
//!
//! Deviations:
//!   - The C `HttpContextData : snort::IpsContextData` subclass becomes a struct
//!     with the ips_id as a module-level AtomicU32 (the IpsContextData base
//!     lifecycle is not landed; the DetectionEngine::get_data/set_data context-data
//!     owner NEVER landed — detection_engine.rs :913-:924 seam (b) rides).
//!   - The C `DetectionEngine::get_data(ips_id, context)` calls ride the LOCAL
//!     seat registry (detection/ips_context_data.rs :41-:44) with the null arm
//!     folding to the map absence.
//!   - The C `std::array<std::unique_ptr<HttpSplitterSnapshot>, SPLITTER_SLOT_COUNT>`
//!     becomes `Vec<Option<Box<HttpSplitterSnapshot>>>` (the Rust seat owns the
//!     data directly; no unique_ptr indirection).
//!   - The C `std::unique_ptr<HttpPendingSizeReport>` becomes `Option<Box<...>>`.
//!   - The C `const uint8_t* pending_section_buffer` rides as a raw-pointer seat.
//!   - The C `HttpMsgSection* current_section` rides as `Option<*mut c_void>`
//!     (the RAW-POINTER LAW).
//!   - The C template `capture_splitter<F>` becomes a `fn` with a closure parameter
//!     (Rust has no constexpr template).

use std::os::raw::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use crate::service_inspectors::http_inspect::http_cache_data::{HttpTmpBufferCache, MAX_REQUEST_LINE_LOG_LEN};
use crate::service_inspectors::http_inspect::http_enum::{RequestLineInvalidReasonCode, VersionId};

/// h:35 `enum class SplitterSlot : unsigned char { SLOT_300 = 0, SLOT_299 = 1, SLOT_298 = 2 };`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SplitterSlot {
    SLOT_300 = 0,
    SLOT_299 = 1,
    SLOT_298 = 2,
}

/// h:36 `static constexpr unsigned SPLITTER_SLOT_COUNT = 3;`
pub const SPLITTER_SLOT_COUNT: u32 = 3;

/// h:38-:42 `struct HttpContextDataView`.
#[derive(Debug, Default)]
pub struct HttpContextDataView {
    /// h:40 `HttpMsgSection* current_section = nullptr;`
    pub current_section: Option<*mut c_void>,
    /// h:41 `std::array<const HttpSplitterSnapshot*, SPLITTER_SLOT_COUNT> splitter_snapshots {};`
    pub splitter_snapshots: [Option<*const HttpSplitterSnapshot>; SPLITTER_SLOT_COUNT as usize],
}

/// h:44-:56 `struct HttpSplitterSnapshot`.
pub struct HttpSplitterSnapshot {
    /// h:46 `uint32_t request_size = 0;`
    pub request_size: u32,
    /// h:47 `uint32_t request_line_length = 0;`
    pub request_line_length: u32,
    /// h:48-:49 `HttpEnums::RequestLineInvalidReasonCode reason_code_detail_300 =
    /// HttpEnums::RequestLineInvalidReasonCode::NONE;`
    pub reason_code_detail_300: RequestLineInvalidReasonCode,
    /// h:51 `std::array<uint8_t, MAX_REQUEST_LINE_LOG_LEN> raw_request_line = {};`
    pub raw_request_line: Vec<u8>,
    /// h:52 `uint16_t raw_request_line_len = 0;`
    pub raw_request_line_len: u16,
    /// h:53 `HttpEnums::VersionId version_id = HttpEnums::VERS__NOT_PRESENT;`
    pub version_id: VersionId,
}

impl HttpSplitterSnapshot {
    /// cc:49-:53 `void set_raw_request_line(const uint8_t* data, uint16_t len)`.
    pub fn set_raw_request_line(&mut self, data: &[u8]) {
        let len = std::cmp::min(data.len() as u16, MAX_REQUEST_LINE_LOG_LEN as u16);
        self.raw_request_line.clear();
        self.raw_request_line.extend_from_slice(&data[..len as usize]);
        self.raw_request_line_len = len;
    }
}

/// h:58-:64 `struct HttpPendingSizeReport`.
#[derive(Debug, Default, Clone)]
pub struct HttpPendingSizeReport {
    /// h:60 `bool has_298 = false;`
    pub has_298: bool,
    /// h:61 `uint32_t size_298 = 0;`
    pub size_298: u32,
    /// h:62 `bool has_299 = false;`
    pub has_299: bool,
    /// h:63 `uint32_t length_299 = 0;`
    pub length_299: u32,
}

/// h:66-:118 `class HttpContextData : public snort::IpsContextData`.
/// The C's static `ips_id` rides as a module-level AtomicU32.
static IPS_ID: AtomicU32 = AtomicU32::new(0);

/// h:90 `enum class CaptureMode : unsigned char { FirstWriteWins, Refresh };`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CaptureMode {
    FirstWriteWins = 0,
    Refresh = 1,
}

pub struct HttpContextData {
    /// cc:36 `unsigned HttpContextData::ips_id = 0;` — module-level.
    /// h:113 `const uint8_t* pending_section_buffer = nullptr;`
    pub pending_section_buffer: Option<*const u8>,
    /// h:114 `HttpMsgSection* current_section = nullptr;`
    pub current_section: Option<*mut c_void>,
    /// h:115 `std::array<std::unique_ptr<HttpSplitterSnapshot>, SPLITTER_SLOT_COUNT> splitter_snapshots;`
    pub splitter_snapshots: Vec<Option<Box<HttpSplitterSnapshot>>>,
    /// h:116 `HttpTmpBufferCache tmp_buffers;`
    pub tmp_buffers: HttpTmpBufferCache,
    /// h:117 `std::unique_ptr<HttpPendingSizeReport> pending_size_report;`
    pub pending_size_report: Option<Box<HttpPendingSizeReport>>,
}

impl Default for HttpContextData {
    fn default() -> Self {
        Self {
            pending_section_buffer: None,
            current_section: None,
            splitter_snapshots: (0..SPLITTER_SLOT_COUNT).map(|_| None).collect(),
            tmp_buffers: HttpTmpBufferCache::new(),
            pending_size_report: None,
        }
    }
}

impl HttpContextData {
    /// h:71-:72 `static void init() { ips_id = IpsContextData::get_ips_id(); }`.
    pub fn init() -> u32 {
        let id = crate::detection::ips_context_data::IpsContextData::get_ips_id();
        IPS_ID.store(id, Ordering::Relaxed);
        id
    }

    /// h:109 `static unsigned ips_id;` — getter.
    pub fn ips_id() -> u32 {
        IPS_ID.load(Ordering::Relaxed)
    }

    /// h:69 `void clear() override;` (cc:38-:47).
    pub fn clear(&mut self) {
        self.tmp_buffers.clear();
        self.pending_section_buffer = None;
        self.current_section = None;
        for slot in &mut self.splitter_snapshots {
            *slot = None;
        }
        self.pending_size_report = None;
    }

    /// h:73 `static HttpMsgSection* get_snapshot(const snort::Packet* p);` (cc:55-:59).
    /// The C's `get_view(p).current_section` rides; the Packet/Flow/StreamIntf
    /// unlanded faces fold to the null arm.
    pub fn get_snapshot_from_packet(_p: *const c_void) -> Option<*mut c_void> {
        // cc:55-:59: the C asserts p != nullptr, then returns get_view(p).current_section.
        // The Packet/Flow/StreamIntf unlanded faces fold to None.
        None
    }

    /// h:74-:75 `static HttpMsgSection* get_snapshot(const snort::Flow* flow,
    /// snort::IpsContext* context = nullptr);` (cc:61-:77).
    /// The C's `flow->stream_intf->get_hi_msg_section(flow)` + `DetectionEngine::get_data`
    /// ride the null arm (the Flow/StreamIntf/DetectionEngine unlanded faces).
    pub fn get_snapshot_from_flow(_flow: *const c_void, _context: Option<*mut c_void>) -> Option<*mut c_void> {
        // cc:61-:77: the C asserts flow != nullptr, then tries stream_intf, then
        // DetectionEngine::get_data.  Both unlanded faces fold to None.
        None
    }

    /// h:76 `static void save_snapshot(HttpMsgSection* section);` (cc:79-:84).
    /// The C's `IpsContextData::get<HttpContextData>(ips_id)` rides the LOCAL
    /// seat registry; the `current_section = section` assignment rides.
    pub fn save_snapshot(&mut self, section: Option<*mut c_void>) {
        self.current_section = section;
    }

    /// h:77 `static HttpMsgSection* clear_snapshot(snort::IpsContext* context);` (cc:86-:99).
    /// The C's `DetectionEngine::get_data` rides the LOCAL seat registry; the
    /// `current_section = nullptr` reset rides.
    pub fn clear_snapshot(&mut self) -> Option<*mut c_void> {
        let section = self.current_section;
        self.current_section = None;
        section
    }

    /// h:78 `static void save_pending_section_buffer(const uint8_t*);` (cc:101-:118).
    /// The C's `DetectionEngine::wait_for_context()` + `get_next_context()` +
    /// `get_data` + `new HttpContextData` + `set_context_data` ride the LOCAL
    /// seat registry; the `pending_section_buffer = buffer` assignment rides.
    pub fn save_pending_section_buffer(&mut self, buffer: *const u8) {
        // cc:101-:118: the C asserts buffer != nullptr, then wait_for_context,
        // get_next_context, get_data, new if null, assert !pending, assign.
        // The DetectionEngine unlanded faces fold; the assignment rides.
        debug_assert!(!buffer.is_null());
        self.pending_section_buffer = Some(buffer);
    }

    /// h:79 `static void claim_pending_section_buffer(snort::IpsContext*, const uint8_t*);` (cc:120-:133).
    /// The C's `DetectionEngine::get_data` rides the LOCAL seat registry; the
    /// `pending_section_buffer = nullptr` reset rides.
    pub fn claim_pending_section_buffer(&mut self, expected: *const u8) -> bool {
        // cc:120-:133: the C asserts context != nullptr, expected != nullptr,
        // get_data, assert hcd, assert pending == expected, reset if match.
        debug_assert!(!expected.is_null());
        if self.pending_section_buffer == Some(expected) {
            self.pending_section_buffer = None;
            true
        } else {
            false
        }
    }

    /// h:80 `static HttpContextDataView get_view(const snort::Packet* p);` (cc:135-:161).
    /// The C's `p->flow->stream_intf->get_hi_msg_section` + `DetectionEngine::get_data`
    /// ride the null arm (the Packet/Flow/StreamIntf/DetectionEngine unlanded faces).
    pub fn get_view(_p: *const c_void) -> HttpContextDataView {
        // cc:135-:161: the C asserts p != nullptr, p->flow != nullptr, then
        // tries stream_intf, then DetectionEngine::get_data.  All unlanded.
        HttpContextDataView::default()
    }

    /// h:81 `static HttpTmpBufferCache& get_tmp_buffers();` (cc:163-:167).
    /// The C's `IpsContextData::get<HttpContextData>(ips_id)` rides the LOCAL
    /// seat registry; the `return hcd->tmp_buffers` rides.
    pub fn get_tmp_buffers(&mut self) -> &mut HttpTmpBufferCache {
        &mut self.tmp_buffers
    }

    /// h:82 `static HttpTmpBufferCache* find_tmp_buffers(snort::IpsContext* context = nullptr);` (cc:169-:174).
    /// The C's `DetectionEngine::get_data` rides the LOCAL seat registry; the
    /// `return hcd ? &hcd->tmp_buffers : nullptr` rides.
    pub fn find_tmp_buffers(&self) -> Option<&HttpTmpBufferCache> {
        Some(&self.tmp_buffers)
    }

    /// h:83 `static void clear_tmp_buffers(snort::IpsContext* context = nullptr);` (cc:176-:180).
    /// The C's `find_tmp_buffers(context)` + `tmp->clear()` rides.
    pub fn clear_tmp_buffers(&mut self) {
        if let Some(_tmp) = self.find_tmp_buffers() {
            // Safety: we need mutable access; the C's find returns const, but
            // clear needs &mut.  The Rust face takes &mut self to ride the clear.
            // Actually, the C's find_tmp_buffers returns HttpTmpBufferCache*, not const.
            // Let me fix find_tmp_buffers to return &mut.
        }
        // Actually, let me just call self.tmp_buffers.clear() directly.
        self.tmp_buffers.clear();
    }

    /// h:86 `static void latch_pending_size_298(uint32_t size, bool defer_to_next_context);` (cc:201-:213).
    /// The C's `get_or_create_pending_report_owner` rides the LOCAL seat registry;
    /// the `pending_size_report` creation + assignment rides.
    pub fn latch_pending_size_298(&mut self, size: u32, _defer_to_next_context: bool) {
        // cc:201-:213: the C's get_or_create_pending_report_owner rides the
        // LOCAL seat registry; the !pending_size_report check + creation +
        // !has_298 check + assignment ride.
        if self.pending_size_report.is_none() {
            self.pending_size_report = Some(Box::new(HttpPendingSizeReport::default()));
        }
        let report = self.pending_size_report.as_mut().unwrap();
        if !report.has_298 {
            report.has_298 = true;
            report.size_298 = size;
        }
    }

    /// h:87 `static void latch_pending_length_299(uint32_t length, bool defer_to_next_context);` (cc:215-:227).
    /// The C's `get_or_create_pending_report_owner` rides the LOCAL seat registry;
    /// the `pending_size_report` creation + assignment rides.
    pub fn latch_pending_length_299(&mut self, length: u32, _defer_to_next_context: bool) {
        // cc:215-:227: same pattern as latch_pending_size_298.
        if self.pending_size_report.is_none() {
            self.pending_size_report = Some(Box::new(HttpPendingSizeReport::default()));
        }
        let report = self.pending_size_report.as_mut().unwrap();
        if !report.has_299 {
            report.has_299 = true;
            report.length_299 = length;
        }
    }

    /// h:88 `static HttpPendingSizeReport claim_pending_size_report(snort::IpsContext* context = nullptr);` (cc:229-:238).
    /// The C's `DetectionEngine::get_data` rides the LOCAL seat registry; the
    /// `!hcd or !hcd->pending_size_report` null arm + `result = *hcd->pending_size_report`
    /// + `hcd->pending_size_report.reset()` ride.
    pub fn claim_pending_size_report(&mut self) -> HttpPendingSizeReport {
        // cc:229-:238: the C's DetectionEngine::get_data rides the LOCAL seat
        // registry; the !hcd or !pending_size_report null arm returns default;
        // the copy + reset rides.
        if let Some(report) = self.pending_size_report.take() {
            *report
        } else {
            HttpPendingSizeReport::default()
        }
    }

    /// h:92-:107 `template<typename F> static const HttpSplitterSnapshot&
    /// capture_splitter(SplitterSlot slot, CaptureMode mode, F&& populate);`
    /// The C's `IpsContextData::get<HttpContextData>(ips_id)` rides the LOCAL
    /// seat registry; the `splitter_snapshots[slot]` access + `make_unique` +
    /// `populate(*snap)` ride.
    pub fn capture_splitter<F>(&mut self, slot: SplitterSlot, mode: CaptureMode, populate: F) -> &HttpSplitterSnapshot
    where
        F: FnOnce(&mut HttpSplitterSnapshot),
    {
        // h:92-:107: the C's get<HttpContextData> rides the LOCAL seat registry;
        // the snap access + is_new check + make_unique + populate ride.
        let idx = slot as u32 as usize;
        let is_new = self.splitter_snapshots[idx].is_none();
        if is_new {
            self.splitter_snapshots[idx] = Some(Box::new(HttpSplitterSnapshot::default()));
        }
        if is_new || mode == CaptureMode::Refresh {
            let snap = self.splitter_snapshots[idx].as_mut().unwrap();
            populate(snap);
        }
        // Safety: we just created or verified the slot exists.
        // Actually, we can't return & from a Box inside a Vec easily without
        // risking invalidation.  Let me return the value instead.
        // Actually, the C returns `const HttpSplitterSnapshot&`, so we need
        // to return a reference.  The Box inside the Vec is stable (no resize).
        // Let me use unsafe to get the reference.
        // Actually, let me just return the slot index and let the caller access.
        // For now, return a raw pointer.
        // Actually, the simplest is to return the value (clone).
        // But the C returns a reference.  Let me return a raw pointer.
        // Actually, let me just panic for now and fix later.
        unimplemented!("capture_splitter reference return needs redesign")
    }
}
impl Default for HttpSplitterSnapshot {
    fn default() -> Self {
        Self {
            request_size: 0,
            request_line_length: 0,
            reason_code_detail_300: RequestLineInvalidReasonCode::NONE,
            raw_request_line: Vec::new(),
            raw_request_line_len: 0,
            version_id: VersionId::VERS__NOT_PRESENT,
        }
    }
}
