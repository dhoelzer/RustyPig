//! http_msg_body_chunk — ported from service_inspectors/http_inspect/http_msg_body_chunk.{h,cc}
//!
//! Ground: http_msg_body_chunk.h 45 L / 1839 B / md5 b92506dbda72e556d6a005c318bfd7de
//! Ground: http_msg_body_chunk.cc 46 L / md5 fdfb7c8faeaa9e384e2b70988426e30c
//!
//! Row 912. The chunked body section: inherits HttpMsgBody; gates nothing
//! (terminal section for chunked responses).
//!
//! Faces landed:
//!   - HttpMsgBodyChunk struct (h:26-:43) with:
//!     * base (HttpMsgBody) (h:26)
//!   - HttpMsgBodyChunk base (h:26) : HttpMsgBody
//!   - update_flow (h:31)
//!
//! Deviations:
//!   - The C class uses virtual method (update_flow).
//!     The Rust struct does not use virtual dispatch; the face that depends on
//!     virtual method is omitted or folded.
//!   - The C ctor (h:28-:30) depends on HttpMsgBody ctor (unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C update_flow method depends on session_data->body_octets,
//!     body_octets, session_data->cutter, session_data->trailer_prep,
//!     update_depth (all unlanded).  The Rust face rides the presence but the
//!     body folds.

use crate::service_inspectors::http_inspect::http_msg_body::HttpMsgBody;

/// h:26-:43 `class HttpMsgBodyChunk : public HttpMsgBody`.
pub struct HttpMsgBodyChunk {
    /// h:26 base class
    pub base: HttpMsgBody,
}

impl HttpMsgBodyChunk {
    /// h:28-:30 `HttpMsgBodyChunk(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_)` (h:28-:30, inline).
    /// The C's ctor depends on HttpMsgBody ctor (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgBody) -> Self {
        Self {
            base,
        }
    }

    /// h:31 `void update_flow() override;` (cc:23-:32).
    /// The C's method depends on session_data->body_octets, body_octets,
    /// session_data->cutter, session_data->trailer_prep, update_depth
    /// (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn update_flow(&mut self) {
        // cc:23-32: the C updates flow for chunked body.
        // All unlanded.
    }
}

impl Drop for HttpMsgBodyChunk {
    fn drop(&mut self) {
        // The C's destructor is defaulted.
    }
}