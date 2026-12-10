//! http_msg_body_old — ported from service_inspectors/http_inspect/http_msg_body_old.{h,cc}
//!
//! Ground: http_msg_body_old.h 47 L / 1881 B / md5 780c0a06075bb0b171bd72bc40a85d5c
//! Ground: http_msg_body_old.cc 39 L / md5 ba8d604ac80c797f6b93de02dac6e4b1
//!
//! Row 910. The old-style body section: inherits HttpMsgBody; gates nothing
//! (terminal section for old-style responses).
//!
//! Faces landed:
//!   - HttpMsgBodyOld struct (h:27-:45) with:
//!     * base (HttpMsgBody) (h:27)
//!   - HttpMsgBodyOld base (h:27) : HttpMsgBody
//!   - update_flow (h:33)
//!
//! Deviations:
//!   - The C class uses virtual method (update_flow).
//!     The Rust struct does not use virtual dispatch; the face that depends on
//!     virtual method is omitted or folded.
//!   - The C ctor (h:30-:32) depends on HttpMsgBody ctor (unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C update_flow method depends on session_data->body_octets,
//!     body_octets, update_depth (all unlanded).  The Rust face rides the
//!     presence but the body folds.

use crate::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;

/// h:27-:45 `class HttpMsgBodyOld : public HttpMsgBody`.
pub struct HttpMsgBodyOld {
    /// h:27 base class
    pub base: HttpMsgBody,
}

impl HttpMsgBodyOld {
    /// h:30-:32 `HttpMsgBodyOld(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_)` (h:30-:32, inline).
    /// The C's ctor depends on HttpMsgBody ctor (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgBody) -> Self {
        Self {
            base,
        }
    }

    /// h:33 `void update_flow() override;` (cc:21-:26).
    /// The C's method depends on session_data->body_octets, body_octets,
    /// update_depth (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn update_flow(&mut self) {
        // cc:21-26: the C updates flow for old-style body.
        // All unlanded.
    }
}

impl Drop for HttpMsgBodyOld {
    fn drop(&mut self) {
        // The C's destructor is defaulted.
    }
}