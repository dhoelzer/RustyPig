// http2_module helpers - ported from service_inspectors/http2_inspect/http2_module.h

// h:31-:32 `#define HTTP2_NAME "http2_inspect"` / `#define HTTP2_HELP "HTTP/2 inspector"`
// (LANDED as the Module-name/help consts — the http_module.rs:48-:51 P3b precedent;
// the http2_api record's name seat rides HTTP2_NAME via Http2Api::http2_my_name,
// http2_api.cc:31/:60; NOTE the record's HELP seat is the DISTINCT literal
// "the HTTP/2 inspector" (http2_api.cc:32, LANDED as
// http2_api::HTTP2_SERVICE_HELP), NOT HTTP2_HELP.)
pub const HTTP2_NAME: &str = "http2_inspect";
pub const HTTP2_HELP: &str = "HTTP/2 inspector";

pub struct Http2Module {
    // Stub: C integration point.
}

impl Http2Module {
    pub fn new() -> Self {
        Self {}
    }
}
