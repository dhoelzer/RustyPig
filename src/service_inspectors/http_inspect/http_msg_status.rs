//! http_msg_status — ported from service_inspectors/http_inspect/http_msg_status.{h,cc}
//!
//! Ground: http_msg_status.h 65 L / 2358 B; http_msg_status.cc 228 L / ~7000 B.
//!
//! Row 907.  The status-line section: inherits HttpMsgStart; gates http_msg_header
//! (via gen_events/update_flow).
//!
//! Faces landed:
//!   - HttpMsgStatus struct (h:28-:63) with:
//!     * base (HttpMsgStart) (h:28)
//!     * status_code, reason_phrase (h:59-:60)
//!   - HttpMsgStatus base (h:28) : HttpMsgStart
//!   - get_status_code (h:37)
//!   - get_reason_phrase (h:38)
//!   - derive_status_code_num (cc:102-:122)
//!   - parse_start_line (cc:44-:99)
//!   - gen_events (cc:124-:137)
//!   - update_flow (cc:139-:145)
//!
//! Deviations:
//!   - The C class uses virtual methods (parse_start_line, gen_events, update_flow).
//!     The Rust struct does not use virtual dispatch; the faces that depend on
//!     virtual methods are omitted or folded.
//!   - The C ctor (cc:34-:41) depends on HttpMsgStart ctor (unlanded) and
//!     transaction->set_status, get_related_sections (unlanded).  The Rust face
//!     rides the presence but the body folds.
//!   - The C parse_start_line method depends on is_sp_tab, add_infraction,
//!     create_event, HttpModule::increment_peg_counts, derive_version_id
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C derive_status_code_num method depends on add_infraction,
//!     create_event (unlanded).  The Rust face rides the presence but the body
//!     folds.
//!   - The C gen_events method depends on HttpEvent, DataBus::publish (unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C update_flow method depends on session_data->status_code_num,
//!     HttpMsgHeader, transaction->get_header (unlanded).  The Rust face rides
//!     the presence but the body folds.

use crate::service_inspectors::http_inspect::http_msg_start::HttpMsgStart;
use crate::service_inspectors::http_inspect::http_field::Field;

/// h:28-:63 `class HttpMsgStatus : public HttpMsgStart`.
pub struct HttpMsgStatus {
    /// h:28 base class
    pub base: HttpMsgStart,
    /// h:59 `Field status_code;`
    pub status_code: Field,
    /// h:60 `Field reason_phrase;`
    pub reason_phrase: Field,
}

impl HttpMsgStatus {
    /// h:32-:34 `HttpMsgStatus(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_);` (cc:34-:41).
    /// The C's ctor depends on HttpMsgStart ctor (unlanded) and
    /// transaction->set_status, get_related_sections (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgStart) -> Self {
        Self {
            base,
            status_code: Field::default(),
            reason_phrase: Field::default(),
        }
    }

    /// h:37 `const Field& get_status_code() const { return status_code; }`.
    pub fn get_status_code(&self) -> &Field {
        &self.status_code
    }

    /// h:38 `const Field& get_reason_phrase() const { return reason_phrase; }`.
    pub fn get_reason_phrase(&self) -> &Field {
        &self.reason_phrase
    }

    /// h:57 `void parse_start_line() override;` (cc:44-:99).
    /// The C's method depends on is_sp_tab, add_infraction, create_event,
    /// HttpModule::increment_peg_counts, derive_version_id (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn parse_start_line(&mut self) {
        // cc:44-99: the C parses the status line and sets version, status_code, reason_phrase.
        // All unlanded.
    }

    /// h:58 `void derive_status_code_num();` (cc:102-:122).
    /// The C's method depends on add_infraction, create_event (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn derive_status_code_num(&mut self) {
        // cc:102-122: the C parses status_code and sets status_code_num.
        // All unlanded.
    }

    /// h:35 `void gen_events() override;` (cc:124-:137).
    /// The C's method depends on HttpEvent, DataBus::publish (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn gen_events(&mut self) {
        // cc:124-137: the C creates and publishes events.
        // All unlanded.
    }

    /// h:36 `void update_flow() override;` (cc:139-:145).
    /// The C's method depends on session_data->status_code_num, HttpMsgHeader,
    /// transaction->get_header (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn update_flow(&mut self) {
        // cc:139-145: the C updates flow data based on status code.
        // All unlanded.
    }
}

impl Drop for HttpMsgStatus {
    fn drop(&mut self) {
        // The C's destructor is defaulted.
    }
}