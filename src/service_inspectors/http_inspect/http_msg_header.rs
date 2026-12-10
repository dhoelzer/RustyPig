//! http_msg_header — ported from service_inspectors/http_inspect/http_msg_header.{h,cc}
//!
//! Ground: http_msg_header.h 93 L / 3406 B / md5 d49da9f4e828a9e20635ecb43152b5a4
//! Ground: http_msg_header.cc 1004 L / md5 08b111e78b1d52c54081ce6781ad945f
//!
//! Row 908. The header section: inherits HttpMsgHeadShared; gates http_msg_body
//! (via prepare_body).
//!
//! Faces landed:
//!   - HttpMsgHeader struct (h:28-:93) with:
//!     * base (HttpMsgHeadShared) (h:28)
//!     * mime_boundary_found, encoding_supported (h:54-:55)
//!     * host_name, true_ip, true_ip_addr (h:57-:59)
//!     * num_cookies (h:60)
//!     * multi_file_processing_id (h:62)
//!   - HttpMsgHeader base (h:28) : HttpMsgHeadShared
//!   - get_inspection_section (h:33)
//!   - detection_required (h:34)
//!   - has_mime_boundary (h:50)
//!   - has_supported_encoding (h:52)
//!   - set_multi_file_processing_id (h:56)
//!   - get_multi_file_processing_id (h:57)
//!   - get_host_header_field (h:59)
//!   - get_true_ip (h:39)
//!   - get_true_ip_addr (h:40)
//!   - get_num_cookies (h:41)
//!   - update_flow (h:35)
//!   - gen_events (h:36)
//!   - publish (h:37)
//!   - check_allowed_content_type (h:64)
//!   - content_type_allowed (h:65)
//!   - body_indicated (h:66)
//!   - prepare_body (h:67)
//!   - setup_mime (h:68)
//!   - setup_file_processing (h:69)
//!   - setup_encoding_decompression (h:70)
//!   - setup_utf_decoding (h:71)
//!   - setup_file_decompression (h:72)
//!
//! Deviations:
//!   - The C class uses virtual methods (update_flow, gen_events, publish).
//!     The Rust struct does not use virtual dispatch; the faces that depend on
//!     virtual methods are omitted or folded.
//!   - The C ctor (cc:56-:62) depends on HttpMsgHeadShared ctor (unlanded) and
//!     transaction->set_header, get_related_sections (unlanded).  The Rust face
//!     rides the presence but the body folds.
//!   - The C publish method depends on HttpEvent, DataBus::publish,
//!     DnsPayloadEvent, DnsDataStash, B64Decode, DetectionEngine (all unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C get_true_ip method depends on params->xff_headers,
//!     get_header_value_norm, is_sp_comma (all unlanded).  The Rust face rides
//!     the presence but the body folds.
//!   - The C get_true_ip_addr method depends on get_true_ip, SfIp, norm_decimal_integer
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C get_num_cookies method depends on num_headers, header_name_id,
//!     header_line, HEAD_SET_COOKIE, HEAD_COOKIE (all unlanded).  The Rust face
//!     rides the presence but the body folds.
//!   - The C update_flow method depends on session_data, HttpMsgRequest,
//!     DetectionEngine, DataBus::publish, HttpModule::increment_peg_counts
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C gen_events method depends on HttpTmpBufferCache, HttpContextData,
//!     add_infraction, create_event, get_header_value_norm, get_header_count
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C check_allowed_content_type method depends on content_type_allowed,
//!     body_indicated, HttpModule::increment_peg_counts, add_infraction,
//!     create_event (all unlanded).  The Rust face rides the presence but the
//!     body folds.
//!   - The C content_type_allowed method depends on HttpMsgHeadShared::content_type_is_list,
//!     content_type_media_type, content_type_matches, params->allowed_content_type
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C body_indicated method depends on session_data->for_httpx,
//!     hx_body_state, get_header_count, get_header_value_norm, norm_decimal_integer
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C prepare_body method depends on setup_mime, setup_file_processing,
//!     setup_encoding_decompression, setup_utf_decoding, setup_file_decompression,
//!     update_depth, DataBus::publish, HttpModule::increment_peg_counts
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C setup_mime method depends on MimeSession, DetectionEngine,
//!     params->mime_decode_conf, get_transaction_id (all unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C setup_file_processing method depends on FileService, FileFlows
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C setup_encoding_decompression method depends on HttpCompressStream,
//!     get_next_code, content_code_list, HttpModule::increment_peg_counts
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C setup_utf_decoding method depends on UtfDecodeSession, get_last_token,
//!     str_to_code, substr_to_code, charset_code_list, charset_code_opt_list
//!     (all unlanded).  The Rust face rides the presence but the body folds.
//!   - The C setup_file_decompression method depends on File_Decomp_New,
//!     File_Decomp_Init, HttpMsgBody::fd_event_callback (all unlanded).
//!     The Rust face rides the presence but the body folds.
//!   - The C set_multi_file_processing_id method depends on str_to_hash
//!     (unlanded).  The Rust face rides the presence but the body folds.

use crate::service_inspectors::http_inspect::http_msg_head_shared::HttpMsgHeadShared;
use crate::service_inspectors::http_inspect::http_field::Field;

/// h:28-:93 `class HttpMsgHeader : public HttpMsgHeadShared`.
pub struct HttpMsgHeader {
    /// h:28 base class
    pub base: HttpMsgHeadShared,
    /// h:54 `bool mime_boundary_found = false;`
    pub mime_boundary_found: bool,
    /// h:55 `bool encoding_supported = true;`
    pub encoding_supported: bool,
    /// h:57 `Field host_name;`
    pub host_name: Field,
    /// h:58 `Field true_ip;`
    pub true_ip: Field,
    /// h:59 `Field true_ip_addr;`
    pub true_ip_addr: Field,
    /// h:60 `int32_t num_cookies = HttpCommon::STAT_NOT_COMPUTE;`
    pub num_cookies: i32,
    /// h:62 `uint64_t multi_file_processing_id = 0;`
    pub multi_file_processing_id: u64,
}

impl HttpMsgHeader {
    /// h:32-:34 `HttpMsgHeader(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, HttpCommon::SourceId source_id_, bool buf_owner,
    /// snort::Flow* flow_, const HttpParaList* params_);` (cc:56-:62).
    /// The C's ctor depends on HttpMsgHeadShared ctor (unlanded) and
    /// transaction->set_header, get_related_sections (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgHeadShared) -> Self {
        Self {
            base,
            mime_boundary_found: false,
            encoding_supported: true,
            host_name: Field::default(),
            true_ip: Field::default(),
            true_ip_addr: Field::default(),
            num_cookies: -14,  // STAT_NOT_COMPUTE
            multi_file_processing_id: 0,
        }
    }

    /// h:33 `snort::PduSection get_inspection_section() const override
    /// { return snort::PS_HEADER; }`.
    pub fn get_inspection_section(&self) -> u32 {
        3  // PS_HEADER
    }

    /// h:34 `bool detection_required() const override { return true; }`.
    pub fn detection_required(&self) -> bool {
        true
    }

    /// h:50 `bool has_mime_boundary() const { return mime_boundary_found; }`.
    pub fn has_mime_boundary(&self) -> bool {
        self.mime_boundary_found
    }

    /// h:52 `bool has_supported_encoding() const;` (cc:157-:160).
    pub fn has_supported_encoding(&self) -> bool {
        self.encoding_supported
    }

    /// h:56 `void set_multi_file_processing_id(const uint64_t transaction_id, const uint32_t stream_id);`
    /// (cc:967-:977).
    /// The C's method depends on str_to_hash (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn set_multi_file_processing_id(&mut self, _transaction_id: u64, _stream_id: u32) {
        // cc:967-977: the C hashes source_id + transaction_id + stream_id.
        // All unlanded.
    }

    /// h:57 `uint64_t get_multi_file_processing_id() { return multi_file_processing_id; }`.
    pub fn get_multi_file_processing_id(&self) -> u64 {
        self.multi_file_processing_id
    }

    /// h:59 `std::string get_host_header_field() const;` (cc:253-:258).
    /// The C's method depends on host_name (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_host_header_field(&self) -> String {
        // cc:253-258: the C returns host_name as a string.
        // All unlanded.
        String::new()
    }

    /// h:39 `const Field& get_true_ip();` (cc:162-:192).
    /// The C's method depends on params->xff_headers, get_header_value_norm,
    /// is_sp_comma (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_true_ip(&mut self) -> &Field {
        // cc:162-192: the C parses X-Forwarded-For headers.
        // All unlanded.
        &self.true_ip
    }

    /// h:40 `const Field& get_true_ip_addr();` (cc:194-:229).
    /// The C's method depends on get_true_ip, SfIp, norm_decimal_integer
    /// (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_true_ip_addr(&mut self) -> &Field {
        // cc:194-229: the C parses the IP address.
        // All unlanded.
        &self.true_ip_addr
    }

    /// h:41 `int32_t get_num_cookies();` (cc:231-:251).
    /// The C's method depends on num_headers, header_name_id, header_line,
    /// HEAD_SET_COOKIE, HEAD_COOKIE (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_num_cookies(&mut self) -> i32 {
        // cc:231-251: the C counts cookies.
        // All unlanded.
        self.num_cookies
    }

    /// h:35 `void update_flow() override;` (cc:456-:684).
    /// The C's method depends on session_data, HttpMsgRequest, DetectionEngine,
    /// DataBus::publish, HttpModule::increment_peg_counts (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn update_flow(&mut self) {
        // cc:456-684: the C updates flow based on headers.
        // All unlanded.
    }

    /// h:36 `void gen_events() override;` (cc:323-:454).
    /// The C's method depends on HttpTmpBufferCache, HttpContextData,
    /// add_infraction, create_event, get_header_value_norm, get_header_count
    /// (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn gen_events(&mut self) {
        // cc:323-454: the C generates events based on headers.
        // All unlanded.
    }

    /// h:37 `void publish(unsigned pub_id) override;` (cc:64-:155).
    /// The C's method depends on HttpEvent, DataBus::publish, DnsPayloadEvent,
    /// DnsDataStash, B64Decode, DetectionEngine (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn publish(&mut self, _pub_id: u32) {
        // cc:64-155: the C publishes events.
        // All unlanded.
    }

    /// h:64 `void check_allowed_content_type();` (cc:285-:303).
    /// The C's method depends on content_type_allowed, body_indicated,
    /// HttpModule::increment_peg_counts, add_infraction, create_event
    /// (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn check_allowed_content_type(&mut self) {
        // cc:285-303: the C checks content-type.
        // All unlanded.
    }

    /// h:65 `bool content_type_allowed(const Field& content_type, bool& named_type) const;`
    /// (cc:305-:321).
    /// The C's method depends on HttpMsgHeadShared::content_type_is_list,
    /// content_type_media_type, content_type_matches, params->allowed_content_type
    /// (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn content_type_allowed(&self, _content_type: &Field, _named_type: &mut bool) -> bool {
        // cc:305-321: the C checks if content-type is allowed.
        // All unlanded.
        true
    }

    /// h:66 `bool body_indicated();` (cc:260-:270).
    /// The C's method depends on session_data->for_httpx, hx_body_state,
    /// get_header_count, get_header_value_norm, norm_decimal_integer
    /// (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn body_indicated(&self) -> bool {
        // cc:260-270: the C checks if body is indicated.
        // All unlanded.
        false
    }

    /// h:67 `void prepare_body();` (cc:686-:740).
    /// The C's method depends on setup_mime, setup_file_processing,
    /// setup_encoding_decompression, setup_utf_decoding, setup_file_decompression,
    /// update_depth, DataBus::publish, HttpModule::increment_peg_counts
    /// (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn prepare_body(&mut self) {
        // cc:686-740: the C prepares the body.
        // All unlanded.
    }

    /// h:68 `void setup_mime();` (cc:742-:795).
    /// The C's method depends on MimeSession, DetectionEngine,
    /// params->mime_decode_conf, get_transaction_id (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn setup_mime(&mut self) {
        // cc:742-795: the C sets up MIME.
        // All unlanded.
    }

    /// h:69 `void setup_file_processing();` (cc:797-:815).
    /// The C's method depends on FileService, FileFlows (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn setup_file_processing(&mut self) {
        // cc:797-815: the C sets up file processing.
        // All unlanded.
    }

    /// h:70 `void setup_encoding_decompression();` (cc:817-:882).
    /// The C's method depends on HttpCompressStream, get_next_code,
    /// content_code_list, HttpModule::increment_peg_counts (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn setup_encoding_decompression(&mut self) {
        // cc:817-882: the C sets up encoding decompression.
        // All unlanded.
    }

    /// h:71 `void setup_utf_decoding();` (cc:884-:930).
    /// The C's method depends on UtfDecodeSession, get_last_token, str_to_code,
    /// substr_to_code, charset_code_list, charset_code_opt_list (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn setup_utf_decoding(&mut self) {
        // cc:884-930: the C sets up UTF decoding.
        // All unlanded.
    }

    /// h:72 `void setup_file_decompression();` (cc:932-:947).
    /// The C's method depends on File_Decomp_New, File_Decomp_Init,
    /// HttpMsgBody::fd_event_callback (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn setup_file_decompression(&mut self) {
        // cc:932-947: the C sets up file decompression.
        // All unlanded.
    }
}

impl Drop for HttpMsgHeader {
    fn drop(&mut self) {
        // The C's destructor is defaulted.
    }
}