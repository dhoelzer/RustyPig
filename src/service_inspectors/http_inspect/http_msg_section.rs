//! http_msg_section — ported from service_inspectors/http_inspect/http_msg_section.{h,cc}
//!
//! Ground: http_msg_section.h 151 L / 5894 B; http_msg_section.cc 547 L / 18592 B.
//!
//! Row 905.  The section base class: 11 consumers; gates the entire http_msg_* family.
//!
//! Faces landed:
//!   - HttpMsgSection struct (h:36-:149) with:
//!     * msg_text, session_data, flow, params, transaction (h:131-:135)
//!     * trans_num, status_code_num, source_id, version_id, method_id, tcp_close (h:136-:141)
//!     * cleared (h:142)
//!     * request, status, header[2], trailer[2] (h:145-:149)
//!     * next (h:103)
//!   - get_source_id (h:45)
//!   - get_transaction (h:46)
//!   - get_params (h:47)
//!   - get_request (h:49)
//!   - get_status (h:50)
//!   - get_header (h:51)
//!   - get_trailer (h:52-:53)
//!   - get_session_data (h:99)
//!   - get_transaction_id (h:94)
//!   - is_clear (h:92)
//!   - clear (h:91, cc:521-:525)
//!   - get_section_len (h:95-:96)
//!   - get_length (h:97-:98)
//!
//! Deviations:
//!   - The C class uses virtual methods (detection_required, analyze, gen_events,
//!     update_flow, publish, run_detection, get_body, get_inspection_section,
//!     print_section).  The Rust struct does not use virtual dispatch; the faces
//!     that depend on virtual methods are omitted or folded.
//!   - The C ctor (cc:62-:90) depends on HttpTransaction::attach_my_transaction,
//!     session_data->expected_trans_num, session_data->status_code_num,
//!     session_data->version_id, session_data->method_id, session_data->tcp_close,
//!     flow->stream_intf, HttpContextData::save_snapshot (all unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C clear() method depends on HttpContextData::clear_tmp_buffers()
//!     (unlanded) and transaction->clear_section() (transaction is a raw pointer).
//!     The Rust face just sets cleared.
//!   - The C get_classic_buffer, get_param_buffer, classic_normalize,
//!     get_num_headers, get_max_header_line, get_num_cookies, get_version_id,
//!     add_infraction, create_event, update_depth, run_detection,
//!     get_related_sections, print_section_title, print_section_wrapup,
//!     print_peg_counts, get_tmp_buffer methods depend on many unlanded faces
//!     (HttpMsgRequest, HttpMsgStatus, HttpMsgHeader, HttpMsgTrailer,
//!     HttpMsgHeadShared, HttpMsgBody, HttpUri, HttpQueryParser, Cursor,
//!     DetectionEngine, SnortConfig, FlushBucket, UriNormalizer, HttpModule,
//!     HttpTestManager, HttpContextData::find_tmp_buffers, etc.).
//!     These faces are omitted.

use std::os::raw::c_void;
use crate::service_inspectors::http_inspect::http_common::SourceId;
use crate::service_inspectors::http_inspect::http_enum::MethodId;
use crate::service_inspectors::http_inspect::http_field::Field;
// HttpParaList is not landed; use raw pointer

/// h:36-:149 `class HttpMsgSection`.
pub struct HttpMsgSection {
    /// h:131 `const Field msg_text;`
    pub msg_text: Field,
    /// h:132 `HttpFlowData* const session_data;`
    pub session_data: *mut c_void,
    /// h:133 `snort::Flow* const flow;`
    pub flow: *mut c_void,
    /// h:134 `const HttpParaList* const params;`
    pub params: Option<*mut std::os::raw::c_void>,
    /// h:135 `HttpTransaction* const transaction;`
    pub transaction: *mut c_void,
    /// h:136 `uint64_t trans_num;`
    pub trans_num: u64,
    /// h:137 `int32_t status_code_num;`
    pub status_code_num: i32,
    /// h:138 `const HttpCommon::SourceId source_id;`
    pub source_id: SourceId,
    /// h:139 `HttpEnums::VersionId version_id;`
    pub version_id: u16,
    /// h:140 `HttpEnums::MethodId method_id;`
    pub method_id: MethodId,
    /// h:141 `const bool tcp_close;`
    pub tcp_close: bool,
    /// h:142 `bool cleared = false;`
    pub cleared: bool,
    /// h:145 `HttpMsgRequest* request = nullptr;`
    pub request: Option<*mut c_void>,
    /// h:146 `HttpMsgStatus* status = nullptr;`
    pub status: Option<*mut c_void>,
    /// h:147 `HttpMsgHeader* header[2] = {nullptr, nullptr};`
    pub header: [Option<*mut c_void>; 2],
    /// h:148 `HttpMsgTrailer* trailer[2] = {nullptr, nullptr};`
    pub trailer: [Option<*mut c_void>; 2],
    /// h:103 `HttpMsgSection* next = nullptr;`
    pub next: Option<*mut HttpMsgSection>,
}

impl HttpMsgSection {
    /// h:126-:129 `HttpMsgSection(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_);` (cc:62-:90).
    /// The C's ctor depends on HttpTransaction::attach_my_transaction,
    /// session_data->expected_trans_num, session_data->status_code_num,
    /// session_data->version_id, session_data->method_id, session_data->tcp_close,
    /// flow->stream_intf, HttpContextData::save_snapshot (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(
        session_data: *mut c_void,
        flow: *mut c_void,
        params: Option<*mut std::os::raw::c_void>,
        transaction: *mut c_void,
        source_id: SourceId,
    ) -> Self {
        Self {
            msg_text: Field::default(),
            session_data,
            flow,
            params,
            transaction,
            trans_num: 0,
            status_code_num: 0,
            source_id,
            version_id: 0,
            method_id: MethodId::METH__NOT_PRESENT,
            tcp_close: false,
            cleared: false,
            request: None,
            status: None,
            header: [None, None],
            trailer: [None, None],
            next: None,
        }
    }

    /// h:45 `HttpCommon::SourceId get_source_id() const { return source_id; }`.
    pub fn get_source_id(&self) -> SourceId {
        self.source_id
    }

    /// h:46 `HttpTransaction* get_transaction() const { return transaction; }`.
    pub fn get_transaction(&self) -> *mut c_void {
        self.transaction
    }

    /// h:47 `const HttpParaList* get_params() const { return params; }`.
    pub fn get_params(&self) -> Option<*mut std::os::raw::c_void> {
        self.params
    }

    /// h:49 `HttpMsgRequest* get_request() const { return request; }`.
    pub fn get_request(&self) -> Option<*mut c_void> {
        self.request
    }

    /// h:50 `HttpMsgStatus* get_status() const { return status; }`.
    pub fn get_status(&self) -> Option<*mut c_void> {
        self.status
    }

    /// h:51 `HttpMsgHeader* get_header(HttpCommon::SourceId source) const
    /// { return header[source]; }`.
    pub fn get_header(&self, source: SourceId) -> Option<*mut c_void> {
        self.header[source as usize]
    }

    /// h:52-:53 `HttpMsgTrailer* get_trailer(HttpCommon::SourceId source) const
    /// { return trailer[source]; }`.
    pub fn get_trailer(&self, source: SourceId) -> Option<*mut c_void> {
        self.trailer[source as usize]
    }

    /// h:99 `HttpFlowData* get_session_data() const { return session_data; }`.
    pub fn get_session_data(&self) -> *mut c_void {
        self.session_data
    }

    /// h:94 `uint64_t get_transaction_id() { return trans_num; }`.
    pub fn get_transaction_id(&self) -> u64 {
        self.trans_num
    }

    /// h:92 `bool is_clear() { return cleared; }`.
    pub fn is_clear(&self) -> bool {
        self.cleared
    }

    /// h:91 `virtual void clear();` (cc:521-:525).
    /// The C's `HttpContextData::clear_tmp_buffers()` is unlanded and
    /// `transaction->clear_section()` requires a raw pointer call (unlanded).
    /// The Rust face just sets cleared.
    pub fn clear(&mut self) {
        self.cleared = true;
    }

    /// h:95-:96 `static uint32_t get_section_len(const HttpMsgSection* sec)`.
    pub fn get_section_len(sec: Option<*const HttpMsgSection>) -> u32 {
        match sec {
            Some(s) => unsafe { (*s).get_length() },
            None => 0,
        }
    }

    /// h:97-:98 `virtual uint32_t get_length() const
    /// { return (msg_text.length() > 0) ? msg_text.length() : 0; }`.
    pub fn get_length(&self) -> u32 {
        let len = self.msg_text.length();
        if len > 0 {
            len as u32
        } else {
            0
        }
    }
}

impl Default for HttpMsgSection {
    fn default() -> Self {
        Self::new(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            None,
            std::ptr::null_mut(),
            SourceId::SRC_CLIENT,
        )
    }
}