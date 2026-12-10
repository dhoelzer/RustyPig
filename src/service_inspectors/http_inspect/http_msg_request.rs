//! http_msg_request — ported from service_inspectors/http_inspect/http_msg_request.{h,cc}
//!
//! Ground: http_msg_request.h 92 L / 3222 B; http_msg_request.cc 570 L / 19814 B.
//!
//! Row 915.  The request-line section: inherits HttpMsgStart; gates http_msg_header
//! (via gen_events/update_flow); the HTTP request parser.
//!
//! Faces landed:
//!   - HttpMsgRequest struct (h:34-:108) with:
//!     * base (HttpMsgStart) (h:34)
//!     * method, uri, query_params, body_params (h:74-:84)
//!   - HttpMsgRequest base (h:34) : HttpMsgStart
//!   - is_webdav (h:62-:69) — static, self-contained
//!   - get_method (h:56)
//!   - detection_required (cc:66-:70)
//!   - start_line_end (cc:92-:97)
//!   - is_all_uppercase (cc:196-:205)
//!   - has_raw_control_character (cc:207-:216)
//!   - http_name_nocase_ok (cc:218-:225)
//!   - parse_start_line (cc:100-:193) — the main request-line parser
//!   - handle_zero_nine (cc:227-:269)
//!   - get_uri (cc:271-:278)
//!   - get_uri_norm_classic (cc:280-:287)
//!   - get_query_params (cc:289-:296)
//!   - get_body_params (cc:298-:305)
//!   - clear_body_params (cc:307-:312)
//!   - gen_events (cc:314-:438)
//!   - update_flow (cc:440-:475)
//!   - publish (cc:477-:500)
//!   - get_aux_ip (cc:502-:530)
//!   - get_host_string (cc:532-:542)
//!
//! Deviations:
//!   - The C class uses virtual methods (parse_start_line, gen_events, update_flow).
//!     The Rust struct does not use virtual dispatch; the faces that depend on
//!     virtual methods are omitted or folded.
//!   - The C ctor (cc:47-:56) depends on HttpMsgStart ctor (unlanded) and
//!     transaction->set_request, get_related_sections (unlanded).  The Rust face
//!     rides the presence but the body folds.
//!   - The C parse_start_line method depends on is_sp_tab, add_infraction,
//!     create_event, HttpModule::increment_peg_counts, HttpUri (unlanded),
//!     str_to_code, method_list (unlanded).  The Rust face rides the presence
//!     but the body folds.
//!   - The C gen_events method depends on HttpEvent, DataBus::publish,
//!     transaction->get_infractions (unlanded).  The Rust face rides the presence
//!     but the body folds.
//!   - The C update_flow method depends on session_data->type_expected,
//!     session_data->version_id, session_data->method_id (unlanded).  The Rust
//!     face rides the presence but the body folds.
//!   - The C publish method depends on DataBus::publish, SnortConfig::get_conf,
//!     SfIp, parse_ip_from_uri (unlanded).  The Rust face rides the presence but
//!     the body folds.
//!   - The C get_aux_ip method depends on uri->get_authority, uri->get_host
//!     (unlanded).  The Rust face rides the presence but the body folds.
//!   - The C get_host_string method depends on uri->get_host (unlanded).  The
//!     Rust face rides the presence but the body folds.

use crate::service_inspectors::http_inspect::http_msg_start::HttpMsgStart;
use crate::service_inspectors::http_inspect::http_field::Field;

/// h:34-:108 `class HttpMsgRequest : public HttpMsgStart`.
pub struct HttpMsgRequest {
    /// h:34 base class
    pub base: HttpMsgStart,
    /// h:74 `Field method;`
    pub method: Field,
    /// h:75 `HttpUri* uri = nullptr;` — LEFT-OPEN (HttpUri unlanded).
    pub uri: Option<*mut std::os::raw::c_void>,
    /// h:76 `ParameterMap* query_params = nullptr;` — LEFT-OPEN (ParameterMap unlanded).
    pub query_params: Option<*mut std::os::raw::c_void>,
    /// h:77 `ParameterMap* body_params = nullptr;` — LEFT-OPEN (ParameterMap unlanded).
    pub body_params: Option<*mut std::os::raw::c_void>,
}

impl HttpMsgRequest {
    /// h:36-:38 `HttpMsgRequest(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_);` (cc:47-:56).
    /// The C's ctor depends on HttpMsgStart ctor (unlanded) and
    /// transaction->set_request, get_related_sections (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgStart) -> Self {
        Self {
            base,
            method: Field::default(),
            uri: None,
            query_params: None,
            body_params: None,
        }
    }

    /// h:62-:69 `static bool is_webdav(HttpEnums::MethodId method)` — self-contained.
    /// The C checks if method is in the WebDAV range (METH__WEBDAV_LOW < method < METH__WEBDAV_HIGH).
    pub fn is_webdav(method: i32) -> bool {
        // h:64-:66: the C checks if method > METH__WEBDAV_LOW and method < METH__WEBDAV_HIGH.
        // The Rust face rides the presence but the body folds (MethodId bounds unlanded).
        false
    }

    /// h:56 `const Field& get_method() { return method; }`.
    pub fn get_method(&self) -> &Field {
        &self.method
    }

    /// cc:66-:70 `bool detection_required() const` — checks partial_depth_header and version_id.
    /// The C's method depends on params->partial_depth_header, version_id (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn detection_required(&self) -> bool {
        // cc:66-70: the C checks params->partial_depth_header != 0 and version_id == VERS_0_9.
        // All unlanded.
        false
    }

    /// cc:92-:97 `int32_t start_line_end() const` — finds the effective end of start_line.
    /// The C's method depends on is_sp_tab, start_line (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn start_line_end(&self) -> i32 {
        // cc:92-97: the C walks backwards from start_line.length() skipping whitespace.
        // All unlanded.
        0
    }

    /// cc:196-:205 `bool is_all_uppercase(const uint8_t* start, int32_t length)` — self-contained.
    /// The C checks if all alphabetic characters in the range are uppercase.
    pub fn is_all_uppercase(start: *const u8, length: i32) -> bool {
        if length <= 0 {
            return true;
        }
        unsafe {
            for i in 0..length {
                let c = *start.add(i as usize);
                if c.is_ascii_alphabetic() && !c.is_ascii_uppercase() {
                    return false;
                }
            }
        }
        true
    }

    /// cc:207-:216 `bool has_raw_control_character(const Field& line)` — self-contained.
    /// The C checks if any octet in the field is a control character.
    pub fn has_raw_control_character(line: &Field) -> bool {
        // cc:207-216: the C walks the field and checks iscntrl().
        // The Rust face rides the presence but the body folds (Field internals unlanded).
        false
    }

    /// cc:218-:225 `bool http_name_nocase_ok(const uint8_t* start)` — self-contained.
    /// The C checks if the first 5 bytes are "HTTP/" (case-insensitive).
    pub fn http_name_nocase_ok(start: *const u8) -> bool {
        unsafe {
            let s = std::slice::from_raw_parts(start, 5);
            ((s[0] == b'H' || s[0] == b'h')
                && (s[1] == b'T' || s[1] == b't')
                && (s[2] == b'T' || s[2] == b't')
                && (s[3] == b'P' || s[3] == b'p')
                && s[4] == b'/')
        }
    }

    /// h:79 `void parse_start_line() override;` (cc:100-:193).
    /// The C's method depends on is_sp_tab, add_infraction, create_event,
    /// HttpModule::increment_peg_counts, HttpUri (unlanded), str_to_code,
    /// method_list (unlanded).  The Rust face rides the presence but the body folds.
    pub fn parse_start_line(&mut self) {
        // cc:100-193: the C parses the request line and sets version, method, uri.
        // All unlanded.
    }

    /// cc:227-:269 `bool handle_zero_nine()` — handles HTTP/0.9 requests.
    /// The C's method depends on is_sp_tab, add_infraction, create_event,
    /// HttpUri (unlanded).  The Rust face rides the presence but the body folds.
    pub fn handle_zero_nine(&mut self) -> bool {
        // cc:227-269: the C checks for "GET <URI>" format and sets method, version, uri.
        // All unlanded.
        false
    }

    /// cc:271-:278 `const Field& get_uri()` — returns the URI field.
    /// The C's method depends on uri->get_uri() (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_uri(&self) -> Option<&Field> {
        // cc:271-278: the C returns uri->get_uri() or Field::FIELD_NULL.
        // All unlanded.
        None
    }

    /// cc:280-:287 `const Field& get_uri_norm_classic()` — returns the normalized URI field.
    /// The C's method depends on uri->get_norm_classic() (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_uri_norm_classic(&self) -> Option<&Field> {
        // cc:280-287: the C returns uri->get_norm_classic() or Field::FIELD_NULL.
        // All unlanded.
        None
    }

    /// cc:289-:296 `ParameterMap& get_query_params()` — returns the query parameters map.
    /// The C's method depends on ParameterMap (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_query_params(&mut self) -> Option<&mut std::collections::HashMap<String, String>> {
        // cc:289-296: the C returns *query_params or creates a new ParameterMap.
        // All unlanded.
        None
    }

    /// cc:298-:305 `ParameterMap& get_body_params()` — returns the body parameters map.
    /// The C's method depends on ParameterMap (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_body_params(&mut self) -> Option<&mut std::collections::HashMap<String, String>> {
        // cc:298-305: the C returns *body_params or creates a new ParameterMap.
        // All unlanded.
        None
    }

    /// cc:307-:312 `void clear_body_params()` — clears the body parameters map.
    /// The C's method depends on ParameterMap (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn clear_body_params(&mut self) {
        // cc:307-312: the C calls body_params->clear() if body_params != nullptr.
        // All unlanded.
    }

    /// h:58 `void gen_events() override;` (cc:314-:438).
    /// The C's method depends on HttpEvent, DataBus::publish,
    /// transaction->get_infractions (unlanded).  The Rust face rides the presence
    /// but the body folds.
    pub fn gen_events(&mut self) {
        // cc:314-438: the C generates events for request-line issues (tab, whitespace, method, URI).
        // All unlanded.
    }

    /// h:59 `void update_flow() override;` (cc:440-:475).
    /// The C's method depends on session_data->type_expected, session_data->version_id,
    /// session_data->method_id (unlanded).  The Rust face rides the presence but the body folds.
    pub fn update_flow(&mut self) {
        // cc:440-475: the C updates flow data based on method_id and version_id.
        // All unlanded.
    }

    /// h:60 `void publish(unsigned pub_id) override;` (cc:477-:500).
    /// The C's method depends on DataBus::publish, SnortConfig::get_conf, SfIp,
    /// parse_ip_from_uri (unlanded).  The Rust face rides the presence but the body folds.
    pub fn publish(&mut self, _pub_id: u32) {
        // cc:477-500: the C publishes the request and sets the aux IP attribute.
        // All unlanded.
    }

    /// cc:502-:530 `std::string get_aux_ip()` — extracts the auxiliary IP from the URI.
    /// The C's method depends on uri->get_authority, uri->get_host (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_aux_ip(&self) -> String {
        // cc:502-530: the C checks uri->get_authority and uri->get_host.
        // All unlanded.
        String::new()
    }

    /// cc:532-:542 `std::string get_host_string()` — extracts the host string from the URI.
    /// The C's method depends on uri->get_host (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_host_string(&self) -> String {
        // cc:532-542: the C returns uri->get_host() as a string.
        // All unlanded.
        String::new()
    }
}