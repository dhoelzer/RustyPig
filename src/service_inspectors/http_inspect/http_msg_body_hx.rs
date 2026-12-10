//! http_msg_body_hx — ported from service_inspectors/http_inspect/http_msg_body_hx.{h,cc}
//!
//! Ground: http_msg_body_hx.h 45 L / 1824 B / md5 0120b651fdb04ea1de5654804ac8273d
//! Ground: http_msg_body_hx.cc 44 L / md5 c01e0fdedd669410d4cc07a0580622aa
//!
//! Row 911. The HTTP/2 body section: inherits HttpMsgBody; gates nothing
//! (terminal section for HTTP/2 responses).
//!
//! Faces landed:
//!   - HttpMsgBodyHx struct (h:26-:43) with:
//!     * base (HttpMsgBody) (h:26)
//!   - HttpMsgBodyHx base (h:26) : HttpMsgBody
//!   - update_flow (h:31)
//!
//! Deviations:
//!   - The C class uses virtual method (update_flow).
//!     The Rust struct does not use virtual dispatch; the face that depends on
//!     virtual method is omitted or folded.
//!   - The C ctor (h:28-:30) depends on HttpMsgBody ctor (unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C update_flow method depends on session_data->body_octets,
//!     session_data->hx_body_state, body_octets, update_depth,
//!     session_data->trailer_prep (all unlanded).  The Rust face rides the
//!     presence but the body folds.

use crate::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;

/// h:26-:43 `class HttpMsgBodyHx : public HttpMsgBody`.
pub struct HttpMsgBodyHx {
    /// h:26 base class
    pub base: HttpMsgBody,
}

impl HttpMsgBodyHx {
    /// h:28-:30 `HttpMsgBodyHx(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_)` (h:28-:30, inline).
    /// The C's ctor depends on HttpMsgBody ctor (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgBody) -> Self {
        Self {
            base,
        }
    }

    /// h:31 `void update_flow() override;` (cc:22-:30).
    /// The C's method depends on session_data->body_octets,
    /// session_data->hx_body_state, body_octets, update_depth,
    /// session_data->trailer_prep (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn update_flow(&mut self) {
        // cc:22-30: the C updates flow for HTTP/2 body.
        // All unlanded.
    }
}

impl Drop for HttpMsgBodyHx {
    fn drop(&mut self) {
        // The C's destructor is defaulted.
    }
}