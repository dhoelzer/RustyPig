//! http_msg_trailer — ported from service_inspectors/http_inspect/http_msg_trailer.{h,cc}
//!
//! Ground: http_msg_trailer.h 49 L / 1977 B / md5 0c171e1f937dfa0692dacc7f478b2da7
//! Ground: http_msg_trailer.cc 104 L / md5 abd93725c53815d07984c3aa31da0dd6
//!
//! Row 909. The trailer section: inherits HttpMsgHeadShared; gates nothing
//! (terminal section).
//!
//! Faces landed:
//!   - HttpMsgTrailer struct (h:28-:49) with:
//!     * base (HttpMsgHeadShared) (h:28)
//!   - HttpMsgTrailer base (h:28) : HttpMsgHeadShared
//!   - get_inspection_section (h:32-:33)
//!   - detection_required (h:34)
//!   - gen_events (h:35)
//!   - update_flow (h:36)
//!
//! Deviations:
//!   - The C class uses virtual methods (gen_events, update_flow).
//!     The Rust struct does not use virtual dispatch; the faces that depend on
//!     virtual methods are omitted or folded.
//!   - The C ctor (cc:34-:41) depends on HttpMsgHeadShared ctor (unlanded) and
//!     transaction->set_trailer, get_related_sections (unlanded).  The Rust face
//!     rides the presence but the body folds.
//!   - The C gen_events method depends on get_header_count, add_infraction,
//!     create_event, bad_trailer array with 27 HeaderIds (all unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C update_flow method depends on session_data->half_reset
//!     (unlanded).  The Rust face rides the presence but the body folds.

use crate::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;

/// h:28-:49 `class HttpMsgTrailer : public HttpMsgHeadShared`.
pub struct HttpMsgTrailer {
    /// h:28 base class
    pub base: HttpMsgHeadShared,
}

impl HttpMsgTrailer {
    /// h:30-:32 `HttpMsgTrailer(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_);` (cc:34-:41).
    /// The C's ctor depends on HttpMsgHeadShared ctor (unlanded) and
    /// transaction->set_trailer, get_related_sections (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgHeadShared) -> Self {
        Self {
            base,
        }
    }

    /// h:32-:33 `snort::PduSection get_inspection_section() const override
    /// { return snort::PS_TRAILER; }`.
    pub fn get_inspection_section(&self) -> u32 {
        4  // PS_TRAILER
    }

    /// h:34 `bool detection_required() const override { return (msg_text.length() > 0); }`.
    /// The C's method depends on msg_text (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn detection_required(&self) -> bool {
        // cc: msg_text.length() > 0
        // All unlanded.
        false
    }

    /// h:35 `void gen_events() override;` (cc:43-:89).
    /// The C's method depends on get_header_count, add_infraction, create_event,
    /// bad_trailer array with 27 HeaderIds (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn gen_events(&mut self) {
        // cc:43-89: the C checks for illegal trailer headers.
        // All unlanded.
    }

    /// h:36 `void update_flow() override;` (cc:91-:94).
    /// The C's method depends on session_data->half_reset (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn update_flow(&mut self) {
        // cc:91-94: the C updates flow.
        // All unlanded.
    }
}

impl Drop for HttpMsgTrailer {
    fn drop(&mut self) {
        // The C's destructor is defaulted.
    }
}