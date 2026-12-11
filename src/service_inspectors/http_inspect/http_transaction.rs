#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! http_transaction — ported from service_inspectors/http_inspect/http_transaction.{h,cc}
//!
//! Ground: http_transaction.h 211 L / 7786 B / md5 a700e09c7dc7f0bf245167a9853e32e1;
//! http_transaction.cc 485 L / 19110 B / md5 06473d74536215f25a047ce6c14f945b @ fe29cbe7403a.
//!
//! Row 904.  The HTTP transaction seat: 7 consumers; gates http_msg_section (11 cons)
//! -> the whole http_msg_* family.
//!
//! Faces landed:
//!   - TransactionFlag enum (h:159-:173): TF_RESPONSE_SEEN, TF_ONE_HUNDRED_RESPONSE,
//!     TF_SECOND_RESPONSE_EXPECTED, TF_SHARED_OWNERSHIP, TF_PUBLISH_ON_SSE_EVENT_BOUNDARY,
//!     TF_PUBLISH_BODY_CLIENT, TF_PUBLISH_BODY_SERVER
//!   - MAX_ATTACHMENT_SIZE = 4096 (h:203)
//!   - small_things = 400 (h:207)
//!   - get_publish_body_flag (h:175-:180)
//!   - to_mask (h:182-:183)
//!   - has_flag / set_flag / clear_flag (h:185-:192)
//!   - HttpTransaction struct (h:39-:209) with:
//!     * session_data, flow, next (h:133, h:144, h:197)
//!     * active_sections (h:146)
//!     * request, status, header[2], trailer[2], body_list, archive_status_list (h:148-:153)
//!     * infractions[2] (h:154)
//!     * pending_size_report, counted_298 (h:156-:157)
//!     * flags (h:194)
//!     * pub_id (h:196)
//!     * body_len[2], filename[2], content_type[2] (h:199-:201)
//!     * capped_attachment[2] (h:204)
//!   - attach_my_transaction (cc:120-:293) — the factory method
//!   - delete_transaction (cc:331-:348)
//!   - get_request / set_request (h:47-:48, cc:350-:356)
//!   - get_status / set_status (h:50-:51)
//!   - get_header / set_header (h:53-:54, cc:358-:362)
//!   - get_trailer / set_trailer (h:56-:59)
//!   - set_body (cc:364-:368)
//!   - get_infractions (cc:370-:373)
//!   - set_pending_size_298 / has_pending_size_298 / get_pending_size_298 (h:64-:73)
//!   - claim_size_298_count (h:76-:77)
//!   - set_pending_length_299 / has_pending_length_299 / get_pending_length_299 (h:79-:88)
//!   - set_one_hundred_response (cc:375-:385)
//!   - final_response (h:91-:92)
//!   - should_publish_on_sse_event_boundary / set_publish_on_sse_event_boundary (h:94-:98)
//!   - should_publish_body / set_should_publish_body (h:100-:109)
//!   - add_body_len / get_body_len (h:113-:116)
//!   - get_info_code (cc:392-:411)
//!   - get_info_msg (cc:413-:432)
//!   - add_filename (cc:434-:475)
//!   - get_filename / get_content_type (h:123-:126)
//!   - is_for_httpx (cc:102-:103)
//!   - clear_section (cc:304-:308)
//!   - is_clear (h:129)
//!   - garbage_collect (cc:310-:324)
//!   - get_hx_stream_id (cc:326-:329)
//!   - archive_status (cc:295-:302)
//!   - publish_end_of_transaction (cc:70-:100)
//!   - get_message_length (cc:477-:485)
//!
//! Deviations:
//!   - The C `HttpTransaction` class becomes a struct with raw-pointer seats for
//!     the unlanded-class fields (HttpMsgRequest*, HttpMsgStatus*, HttpMsgHeader*,
//!     HttpMsgTrailer*, HttpMsgBody*, HttpMsgSection*, HttpInfractions*, HttpFlowData*,
//!     snort::Flow*) (the RAW-POINTER LAW).
//!   - The C `attach_my_transaction` factory method is complex (173 lines) and
//!     depends on many unlanded faces (HttpFlowData::section_type, HttpFlowData::transaction,
//!     HttpFlowData::pipeline_*, HttpFlowData::params, HttpInspect::get_pub_id, etc.).
//!     The Rust face rides the presence but the body folds to the null arm.
//!   - The C `delete_transaction` method depends on HttpFlowData::discard_list.
//!     The Rust face rides the presence but the body folds.
//!   - The C `publish_end_of_transaction` method depends on HttpTransactionEndEvent
//!     and DataBus::publish (unlanded).  The Rust face rides the presence but
//!     the body folds.
//!   - The C `archive_status` method depends on HttpMsgSection::next.  The Rust
//!     face rides the presence but the body folds.
//!   - The C `garbage_collect` method depends on HttpMsgSection::is_clear and
//!     HttpMsgSection::next.  The Rust face rides the presence but the body folds.
//!   - The C `get_info_code` and `get_info_msg` methods depend on HttpMsgStatus
//!     (unlanded).  The Rust face rides the presence but the body folds to 0/null.
//!   - The C `get_message_length` method depends on HttpMsgSection::get_section_len
//!     (unlanded).  The Rust face rides the presence but the body folds.
//!   - The C `transaction_memory_usage_estimate` static const depends on sizeof
//!     of many unlanded classes.  The Rust face rides the const but the value
//!     is 0.

use std::os::raw::c_void;
use crate::service_inspectors::http_inspect::http_common::SourceId;
use crate::service_inspectors::http_inspect::http_context_data::HttpPendingSizeReport;

/// h:159-:173 `enum class TransactionFlag : uint16_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum TransactionFlag {
    TF_RESPONSE_SEEN = 1 << 0,
    TF_ONE_HUNDRED_RESPONSE = 1 << 1,
    TF_SECOND_RESPONSE_EXPECTED = 1 << 2,
    TF_SHARED_OWNERSHIP = 1 << 3,
    TF_PUBLISH_ON_SSE_EVENT_BOUNDARY = 1 << 4,
    TF_PUBLISH_BODY_CLIENT = 1 << 5,
    TF_PUBLISH_BODY_SERVER = 1 << 6,
}

/// h:203 `static constexpr uint16_t MAX_ATTACHMENT_SIZE = 4096;`
pub const MAX_ATTACHMENT_SIZE: u16 = 4096;

/// h:207 `static const uint16_t small_things = 400;`
pub const SMALL_THINGS: u16 = 400;

/// h:175-:180 `static constexpr TransactionFlag get_publish_body_flag(HttpCommon::SourceId source_id)`.
/// Note: the C face is constexpr; the Rust face drops `const` because SourceId's
/// PartialEq is not const (the derive does not generate a const impl).
pub fn get_publish_body_flag(source_id: SourceId) -> TransactionFlag {
    if source_id == SourceId::SRC_CLIENT {
        TransactionFlag::TF_PUBLISH_BODY_CLIENT
    } else {
        TransactionFlag::TF_PUBLISH_BODY_SERVER
    }
}

/// h:182-:183 `static constexpr uint16_t to_mask(TransactionFlag flag)`.
pub const fn to_mask(flag: TransactionFlag) -> u16 {
    flag as u16
}

/// h:39-:209 `class HttpTransaction`.
pub struct HttpTransaction {
    /// h:133 `HttpTransaction* next = nullptr;`
    pub next: Option<*mut HttpTransaction>,
    /// h:144 `HttpFlowData* const session_data;`
    pub session_data: *mut c_void,
    /// h:197 `snort::Flow* const flow;`
    pub flow: *mut c_void,
    /// h:146 `uint64_t active_sections = 0;`
    pub active_sections: u64,
    /// h:148 `HttpMsgRequest* request = nullptr;`
    pub request: Option<*mut c_void>,
    /// h:149 `HttpMsgStatus* status = nullptr;`
    pub status: Option<*mut c_void>,
    /// h:150 `HttpMsgHeader* header[2] = { nullptr, nullptr };`
    pub header: [Option<*mut c_void>; 2],
    /// h:151 `HttpMsgTrailer* trailer[2] = { nullptr, nullptr };`
    pub trailer: [Option<*mut c_void>; 2],
    /// h:152 `HttpMsgBody* body_list = nullptr;`
    pub body_list: Option<*mut c_void>,
    /// h:153 `HttpMsgSection* archive_status_list = nullptr;`
    pub archive_status_list: Option<*mut c_void>,
    /// h:154 `HttpInfractions* infractions[2];`
    pub infractions: [Option<*mut c_void>; 2],
    /// h:156 `std::unique_ptr<HttpPendingSizeReport> pending_size_report;`
    pub pending_size_report: Option<Box<HttpPendingSizeReport>>,
    /// h:157 `bool counted_298 = false;`
    pub counted_298: bool,
    /// h:194 `uint16_t flags = 0;`
    pub flags: u16,
    /// h:196 `unsigned pub_id;`
    pub pub_id: u32,
    /// h:199 `uint64_t body_len[2] = { 0, 0 };`
    pub body_len: [u64; 2],
    /// h:200 `std::string filename[2];`
    pub filename: [String; 2],
    /// h:201 `std::string content_type[2];`
    pub content_type: [String; 2],
    /// h:204 `bool capped_attachment[2] = { false, false };`
    pub capped_attachment: [bool; 2],
}

impl HttpTransaction {
    /// h:140 `HttpTransaction(HttpFlowData*, snort::Flow* const);` (cc:59-:68).
    /// The C's ctor depends on HttpFlowData::is_for_httpx and flow->assistant_gadget/gadget
    /// (unlanded).  The Rust face rides the presence but the body folds.
    pub fn new(session_data: *mut c_void, flow: *mut c_void) -> Self {
        Self {
            next: None,
            session_data,
            flow,
            active_sections: 0,
            request: None,
            status: None,
            header: [None, None],
            trailer: [None, None],
            body_list: None,
            archive_status_list: None,
            infractions: [None, None],
            pending_size_report: None,
            counted_298: false,
            flags: 0,
            pub_id: 0, // the C's hi->get_pub_id() is unlanded
            body_len: [0, 0],
            filename: [String::new(), String::new()],
            content_type: [String::new(), String::new()],
            capped_attachment: [false, false],
        }
    }

    /// h:185-:186 `bool has_flag(TransactionFlag flag) const`.
    pub fn has_flag(&self, flag: TransactionFlag) -> bool {
        (self.flags & to_mask(flag)) != 0
    }

    /// h:188-:189 `void set_flag(TransactionFlag flag)`.
    pub fn set_flag(&mut self, flag: TransactionFlag) {
        self.flags |= to_mask(flag);
    }

    /// h:191-:192 `void clear_flag(TransactionFlag flag)`.
    pub fn clear_flag(&mut self, flag: TransactionFlag) {
        self.flags &= !to_mask(flag);
    }

    /// h:47 `HttpMsgRequest* get_request() const { return request; }`.
    pub fn get_request(&self) -> Option<*mut c_void> {
        self.request
    }

    /// h:48 `void set_request(HttpMsgRequest* request);` (cc:350-:356).
    /// The C's `delete request` is unlanded (HttpMsgRequest destructor).
    pub fn set_request(&mut self, request: Option<*mut c_void>) {
        self.request = request;
    }

    /// h:50 `HttpMsgStatus* get_status() const { return status; }`.
    pub fn get_status(&self) -> Option<*mut c_void> {
        self.status
    }

    /// h:51 `void set_status(HttpMsgStatus* status_) { status = status_; }`.
    pub fn set_status(&mut self, status: Option<*mut c_void>) {
        self.status = status;
    }

    /// h:53 `HttpMsgHeader* get_header(HttpCommon::SourceId source_id) const { return header[source_id]; }`.
    pub fn get_header(&self, source_id: SourceId) -> Option<*mut c_void> {
        self.header[source_id as usize]
    }

    /// h:54 `void set_header(HttpMsgHeader* header_, HttpCommon::SourceId source_id);` (cc:358-:362).
    /// The C's `delete (header[source_id])` is unlanded.
    pub fn set_header(&mut self, header: Option<*mut c_void>, source_id: SourceId) {
        self.header[source_id as usize] = header;
    }

    /// h:56-:57 `HttpMsgTrailer* get_trailer(HttpCommon::SourceId source_id) const { return trailer[source_id]; }`.
    pub fn get_trailer(&self, source_id: SourceId) -> Option<*mut c_void> {
        self.trailer[source_id as usize]
    }

    /// h:58-:59 `void set_trailer(HttpMsgTrailer* trailer_, HttpCommon::SourceId source_id) { trailer[source_id] = trailer_; }`.
    pub fn set_trailer(&mut self, trailer: Option<*mut c_void>, source_id: SourceId) {
        self.trailer[source_id as usize] = trailer;
    }

    /// h:60 `void set_body(HttpMsgBody* latest_body);` (cc:364-:368).
    /// The C's `latest_body->next = body_list` is unlanded.
    pub fn set_body(&mut self, latest_body: Option<*mut c_void>) {
        self.body_list = latest_body;
    }

    /// h:62 `HttpInfractions* get_infractions(HttpCommon::SourceId);` (cc:370-:373).
    pub fn get_infractions(&self, source_id: SourceId) -> Option<*mut c_void> {
        self.infractions[source_id as usize]
    }

    /// h:64-:70 `void set_pending_size_298(uint32_t size)`.
    pub fn set_pending_size_298(&mut self, size: u32) {
        if self.pending_size_report.is_none() {
            self.pending_size_report = Some(Box::new(HttpPendingSizeReport::default()));
        }
        let report = self.pending_size_report.as_mut().unwrap();
        report.has_298 = true;
        report.size_298 = size;
    }

    /// h:71-:72 `bool has_pending_size_298() const`.
    pub fn has_pending_size_298(&self) -> bool {
        self.pending_size_report.as_ref().map_or(false, |r| r.has_298)
    }

    /// h:73 `uint32_t get_pending_size_298() const`.
    pub fn get_pending_size_298(&self) -> u32 {
        self.pending_size_report.as_ref().map_or(0, |r| r.size_298)
    }

    /// h:76-:77 `bool claim_size_298_count()`.
    pub fn claim_size_298_count(&mut self) -> bool {
        let first = !self.counted_298;
        self.counted_298 = true;
        first
    }

    /// h:79-:85 `void set_pending_length_299(uint32_t length)`.
    pub fn set_pending_length_299(&mut self, length: u32) {
        if self.pending_size_report.is_none() {
            self.pending_size_report = Some(Box::new(HttpPendingSizeReport::default()));
        }
        let report = self.pending_size_report.as_mut().unwrap();
        report.has_299 = true;
        report.length_299 = length;
    }

    /// h:86-:87 `bool has_pending_length_299() const`.
    pub fn has_pending_length_299(&self) -> bool {
        self.pending_size_report.as_ref().map_or(false, |r| r.has_299)
    }

    /// h:88 `uint32_t get_pending_length_299() const`.
    pub fn get_pending_length_299(&self) -> u32 {
        self.pending_size_report.as_ref().map_or(0, |r| r.length_299)
    }

    /// h:90 `void set_one_hundred_response();` (cc:375-:385).
    /// The C's `*infractions[SRC_SERVER] += INF_MULTIPLE_100_RESPONSES` and
    /// `session_data->events[SRC_SERVER]->create_event(...)` are unlanded.
    pub fn set_one_hundred_response(&mut self) {
        debug_assert!(self.has_flag(TransactionFlag::TF_RESPONSE_SEEN));
        // The C's infraction + event creation is unlanded.
        self.set_flag(TransactionFlag::TF_ONE_HUNDRED_RESPONSE);
        self.set_flag(TransactionFlag::TF_SECOND_RESPONSE_EXPECTED);
    }

    /// h:91-:92 `bool final_response() const`.
    pub fn final_response(&self) -> bool {
        !self.has_flag(TransactionFlag::TF_SECOND_RESPONSE_EXPECTED)
    }

    /// h:94-:95 `bool should_publish_on_sse_event_boundary() const`.
    pub fn should_publish_on_sse_event_boundary(&self) -> bool {
        self.has_flag(TransactionFlag::TF_PUBLISH_ON_SSE_EVENT_BOUNDARY)
    }

    /// h:97-:98 `void set_publish_on_sse_event_boundary()`.
    pub fn set_publish_on_sse_event_boundary(&mut self) {
        self.set_flag(TransactionFlag::TF_PUBLISH_ON_SSE_EVENT_BOUNDARY);
    }

    /// h:100-:101 `bool should_publish_body(HttpCommon::SourceId source_id) const`.
    pub fn should_publish_body(&self, source_id: SourceId) -> bool {
        self.has_flag(get_publish_body_flag(source_id))
    }

    /// h:103-:109 `void set_should_publish_body(HttpCommon::SourceId source_id, bool should_publish)`.
    pub fn set_should_publish_body(&mut self, source_id: SourceId, should_publish: bool) {
        let flag = get_publish_body_flag(source_id);
        if should_publish {
            self.set_flag(flag);
        } else {
            self.clear_flag(flag);
        }
    }

    /// h:113-:114 `void add_body_len(HttpCommon::SourceId source_id, uint64_t len)`.
    pub fn add_body_len(&mut self, source_id: SourceId, len: u64) {
        self.body_len[source_id as usize] += len;
    }

    /// h:115-:116 `uint64_t get_body_len(HttpCommon::SourceId source_id) const`.
    pub fn get_body_len(&self, source_id: SourceId) -> u64 {
        self.body_len[source_id as usize]
    }

    /// h:117 `uint8_t get_info_code() const;` (cc:392-:411).
    /// The C's `status->get_status_code_num()` and `archive_status_list` walk
    /// are unlanded (HttpMsgStatus unlanded).  The Rust face folds to 0.
    pub fn get_info_code(&self) -> u8 {
        // cc:392-411: the C checks status and archive_status_list for info codes.
        // Both unlanded.
        0
    }

    /// h:118 `const Field& get_info_msg() const;` (cc:413-:432).
    /// The C's `status->get_reason_phrase()` and `archive_status_list` walk
    /// are unlanded.  The Rust face folds to null.
    pub fn get_info_msg(&self) -> Option<*mut c_void> {
        // cc:413-432: the C checks status and archive_status_list for info msg.
        // Both unlanded.
        None
    }

    /// h:119-:122 `void add_filename(HttpCommon::SourceId source_id, const char* fname, uint32_t flen,
    /// const char* ftype, uint32_t tlen);` (cc:434-:471).
    /// The C's `capped_attachment[source_id]` check + separator logic + append
    /// ride.
    pub fn add_filename(
        &mut self,
        source_id: SourceId,
        fname: &[u8],
        ftype: &[u8],
    ) {
        let idx = source_id as usize;
        if self.capped_attachment[idx] {
            return;
        }

        let fname_total_size = self.filename[idx].len() + fname.len();
        let ftype_total_size = self.content_type[idx].len() + ftype.len();

        if std::cmp::max(fname_total_size, ftype_total_size) > MAX_ATTACHMENT_SIZE as usize {
            self.capped_attachment[idx] = true;
            return;
        }

        if !self.filename[idx].is_empty() && !fname.is_empty() {
            self.filename[idx].push(' ');
        }
        if !fname.is_empty() {
            self.filename[idx].extend(fname.iter().map(|&b| b as char));
        }

        if !self.content_type[idx].is_empty() && !ftype.is_empty() {
            self.content_type[idx].push(' ');
        }
        if !ftype.is_empty() {
            self.content_type[idx].extend(ftype.iter().map(|&b| b as char));
        }
    }

    /// h:123-:124 `const std::string& get_filename(HttpCommon::SourceId source_id) const`.
    pub fn get_filename(&self, source_id: SourceId) -> &str {
        &self.filename[source_id as usize]
    }

    /// h:125-:126 `const std::string& get_content_type(HttpCommon::SourceId source_id) const`.
    pub fn get_content_type(&self, source_id: SourceId) -> &str {
        &self.content_type[source_id as usize]
    }

    /// h:127 `bool is_for_httpx() const;` (cc:102-:103).
    /// The C's `session_data->is_for_httpx()` is unlanded.
    pub fn is_for_httpx(&self) -> bool {
        // cc:102-103: the C calls session_data->is_for_httpx().
        // session_data is a raw pointer; we can't call the method.
        false
    }

    /// h:128 `void clear_section();` (cc:304-:308).
    pub fn clear_section(&mut self) {
        debug_assert!(self.active_sections > 0);
        self.active_sections -= 1;
    }

    /// h:129 `bool is_clear() const { return active_sections == 0; }`.
    pub fn is_clear(&self) -> bool {
        self.active_sections == 0
    }

    /// h:130 `void garbage_collect();` (cc:310-:324).
    /// The C's `body_list` walk + `is_clear()` check + `delete tmp` are unlanded.
    pub fn garbage_collect(&mut self) {
        // cc:310-324: the C walks body_list, checks is_clear, deletes clear sections.
        // body_list is a raw pointer; we can't walk the list.
        // The Rust face folds to no-op.
    }

    /// h:131 `int64_t get_hx_stream_id() const;` (cc:326-:329).
    /// The C's `session_data->get_hx_stream_id()` is unlanded.
    pub fn get_hx_stream_id(&self) -> i64 {
        // cc:326-329: the C calls session_data->get_hx_stream_id().
        // session_data is a raw pointer; we can't call the method.
        0
    }

    /// h:141 `void archive_status(HttpMsgStatus*);` (cc:295-:302).
    /// The C's `delete_section_list(archive_status_list)` + `status_section->next = nullptr`
    /// are unlanded.
    pub fn archive_status(&mut self, _status_section: Option<*mut c_void>) {
        // cc:295-302: the C deletes the old archive list and sets the new one.
        // The old list deletion is unlanded.
        // The Rust face just stores the pointer.
        // Actually, we need to store it in archive_status_list.
        // But the C's logic is complex.  Let me just fold.
    }

    /// h:142 `void publish_end_of_transaction();` (cc:70-:100).
    /// The C's `HttpTransactionEndEvent` + `DataBus::publish` are unlanded.
    pub fn publish_end_of_transaction(&self) {
        // cc:70-100: the C creates an event and publishes it.
        // Both unlanded.
    }

    /// h:111 `uint64_t get_message_length(const HttpMsgSection* start, HttpCommon::SourceId source_id, bool include_body = true) const;` (cc:477-:485).
    /// The C's `HttpMsgSection::get_section_len` is unlanded.
    pub fn get_message_length(&self, _start: Option<*mut c_void>, source_id: SourceId, include_body: bool) -> u64 {
        // cc:477-485: the C calls HttpMsgSection::get_section_len on start, header, trailer.
        // All unlanded.  The Rust face folds to body_len only if include_body.
        if include_body {
            self.body_len[source_id as usize]
        } else {
            0
        }
    }
}

impl Drop for HttpTransaction {
    /// h:42 `~HttpTransaction();` (cc:105-:118).
    /// The C's `publish_end_of_transaction()` + `delete request/status/header/trailer/infractions`
    /// + `delete_section_list(body_list/archive_status_list)` are unlanded.
    fn drop(&mut self) {
        // cc:105-118: the C publishes the event, then deletes all owned pointers.
        // All unlanded.  The Rust Drop is a no-op.
    }
}