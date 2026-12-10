//! http_msg_body_cl — ported from service_inspectors/http_inspect/http_msg_body_cl.{h,cc}
//!
//! Ground: http_msg_body_cl.h 47 L / 1875 B / md5 c42978b3d0cb8c63e4bb8bea10d238f9
//! Ground: http_msg_body_cl.cc 47 L / md5 09abd5c86841f304b1a934023a51d4fa
//!
//! Row 913. The Content-Length body section: inherits HttpMsgBody; gates nothing
//! (terminal section for Content-Length responses).
//!
//! Faces landed:
//!   - HttpMsgBodyCl struct (h:26-:45) with:
//!     * base (HttpMsgBody) (h:26)
//!   - HttpMsgBodyCl base (h:26) : HttpMsgBody
//!   - update_flow (h:33)
//!
//! Deviations:
//!   - The C class uses virtual method (update_flow).
//!     The Rust struct does not use virtual dispatch; the face that depends on
//!     virtual method is omitted or folded.
//!   - The C ctor (h:30-:33) depends on HttpMsgBody ctor (unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C update_flow method depends on session_data->cutter, body_octets,
//!     update_depth, session_data->half_reset (all unlanded).  The Rust face
//!     rides the presence but the body folds.

use crate::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;

/// h:26-:45 `class HttpMsgBodyCl : public HttpMsgBody`.
pub struct HttpMsgBodyCl {
    /// h:26 base class
    pub base: HttpMsgBody,
}

impl HttpMsgBodyCl {
    /// h:30-:33 `HttpMsgBodyCl(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_)` (h:30-:33, inline).
    /// The C's ctor depends on HttpMsgBody ctor (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgBody) -> Self {
        Self {
            base,
        }
    }

    /// h:33 `void update_flow() override;` (cc:22-:35).
    /// The C's method depends on session_data->cutter, body_octets,
    /// update_depth, session_data->half_reset (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn update_flow(&mut self) {
        // cc:22-35: the C updates flow for Content-Length body.
        // All unlanded.
    }
}

impl Drop for HttpMsgBodyCl {
    fn drop(&mut self) {
        // The C's destructor is defaulted.
    }
}