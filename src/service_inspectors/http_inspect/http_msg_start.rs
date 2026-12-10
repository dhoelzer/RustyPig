//! http_msg_start — ported from service_inspectors/http_inspect/http_msg_start.{h,cc}
//!
//! Ground: http_msg_start.h 65 L / 2716 B; http_msg_start.cc 123 L / 4216 B.
//!
//! Row 906.  The start-line base: gates http_msg_request, http_msg_status,
//! http_msg_header, http_msg_trailer.
//!
//! Faces landed:
//!   - HttpMsgStart struct (h:28-:63) with:
//!     * start_line, version, own_msg_buffer, request_line_invalid_reason (h:53-:56)
//!   - HttpMsgStart base (h:28) : HttpMsgSection
//!   - detection_required (h:33)
//!   - get_version (h:34)
//!   - get_version_id (h:35)
//!   - get_length (h:37-:38)
//!   - get_start_line_length (h:40-:41)
//!   - get_request_line_invalid_reason (h:42-:43)
//!   - derive_version_id (cc:62-:122)
//!   - create_event_request_line_not_valid (cc:47-:59)
//!   - analyze (cc:42-:46)
//!
//! Deviations:
//!   - The C class uses virtual methods (parse_start_line, analyze).  The Rust
//!     struct does not use virtual dispatch; the faces that depend on virtual
//!     methods are omitted or folded.
//!   - The C ctor (cc:34-:38) depends on HttpMsgSection ctor (unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C derive_version_id method depends on session_data->for_httpx,
//!     flow->get_flow_data, Http2FlowData, HttpModule::increment_peg_counts,
//!     add_infraction, create_event, create_event_request_line_not_valid
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C create_event_request_line_not_valid method depends on
//!     HttpModule::increment_peg_counts, session_data->events[source_id]->
//!     create_event_if_new (all unlanded).  The Rust face rides the presence
//!     but the body folds.
//!   - The C analyze method depends on parse_start_line() (virtual, unlanded).
//!     The Rust face rides the presence but the body folds.

use crate::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
use crate::service_inspectors::http_inspect::http_field::Field;

/// h:28-:63 `class HttpMsgStart : public HttpMsgSection`.
pub struct HttpMsgStart {
    /// h:28 base class
    pub base: HttpMsgSection,
    /// h:53 `Field start_line;`
    pub start_line: Field,
    /// h:54 `Field version;`
    pub version: Field,
    /// h:55 `bool own_msg_buffer;`
    pub own_msg_buffer: bool,
    /// h:56-:57 `HttpEnums::RequestLineInvalidReasonCode request_line_invalid_reason =
    /// HttpEnums::RequestLineInvalidReasonCode::NONE;`
    pub request_line_invalid_reason: u8,
}

impl HttpMsgStart {
    /// h:49-:51 `HttpMsgStart(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_);` (cc:34-:38).
    /// The C's ctor depends on HttpMsgSection ctor (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgSection, own_msg_buffer: bool) -> Self {
        Self {
            base,
            start_line: Field::default(),
            version: Field::default(),
            own_msg_buffer,
            request_line_invalid_reason: 0, // NONE
        }
    }

    /// h:33 `bool detection_required() const override { return false; }`.
    pub fn detection_required(&self) -> bool {
        false
    }

    /// h:34 `const Field& get_version() const { return version; }`.
    pub fn get_version(&self) -> &Field {
        &self.version
    }

    /// h:35 `HttpEnums::VersionId get_version_id() const { return version_id; }`.
    /// version_id is in the base class (HttpMsgSection).
    pub fn get_version_id(&self) -> u16 {
        self.base.version_id
    }

    /// h:37-:38 `uint32_t get_length() const override
    /// { auto len = HttpMsgSection::get_length(); return (len > 0) ? len + 2 : 0; }`.
    pub fn get_length(&self) -> u32 {
        let len = self.base.get_length();
        if len > 0 {
            len + 2
        } else {
            0
        }
    }

    /// h:40-:41 `uint32_t get_start_line_length() const
    /// { return HttpMsgSection::get_length(); }`.
    pub fn get_start_line_length(&self) -> u32 {
        self.base.get_length()
    }

    /// h:42-:43 `HttpEnums::RequestLineInvalidReasonCode get_request_line_invalid_reason() const
    /// { return request_line_invalid_reason; }`.
    pub fn get_request_line_invalid_reason(&self) -> u8 {
        self.request_line_invalid_reason
    }

    /// h:58 `void derive_version_id();` (cc:62-:122).
    /// The C's method depends on session_data->for_httpx, flow->get_flow_data,
    /// Http2FlowData, HttpModule::increment_peg_counts, add_infraction,
    /// create_event, create_event_request_line_not_valid (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn derive_version_id(&mut self) {
        // cc:62-122: the C checks version bytes and sets version_id + infractions + events.
        // All unlanded.
    }

    /// h:59 `void create_event_request_line_not_valid(HttpEnums::RequestLineInvalidReasonCode reason);`
    /// (cc:47-:59).
    /// The C's method depends on HttpModule::increment_peg_counts and
    /// session_data->events[source_id]->create_event_if_new (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn create_event_request_line_not_valid(&mut self, _reason: u8) {
        // cc:47-59: the C checks request_line_invalid_reason and creates events.
        // All unlanded.
    }

    /// h:32 `void analyze() override;` (cc:42-:46).
    /// The C's method depends on parse_start_line() (virtual, unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn analyze(&mut self) {
        // cc:42-46: the C sets start_line = msg_text and calls parse_start_line().
        // parse_start_line is virtual and unlanded.
        self.start_line.set_from(&self.base.msg_text);
    }
}

impl Drop for HttpMsgStart {
    /// h:52 `~HttpMsgStart() override;` (cc:40-:41).
    fn drop(&mut self) {
        // cc:40-41: the C's destructor is empty.
    }
}