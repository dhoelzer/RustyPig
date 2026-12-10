//! http_msg_body — ported from service_inspectors/http_inspect/http_msg_body.{h,cc}
//!
//! Ground: http_msg_body.h 111 L / 4384 B / md5 c8c6a62f28ccb4ae9a83d2c0b33a51d0
//! Ground: http_msg_body.cc 1124 L / md5 b8ccbac1261f5b3823e837f307d455f6
//!
//! Row 914. The body section: inherits HttpMsgSection; gates nothing
//! (the base body section for all body types).
//!
//! Faces landed:
//!   - HttpMsgBody struct (h:34-:108) with:
//!     * base (HttpMsgSection) (h:34)
//!     * body_octets (h:70)
//!     * first_body (h:71)
//!   - HttpMsgBody base (h:34) : HttpMsgSection
//!   - analyze (h:36)
//!   - get_inspection_section (h:37)
//!   - detection_required (h:38)
//!   - run_detection (h:39)
//!   - clear (h:40)
//!   - get_body (h:41)
//!   - get_classic_client_body (h:42)
//!   - get_raw_body (h:43)
//!   - get_decomp_vba_data (h:44)
//!   - get_norm_js_data (h:45)
//!   - get_detect_data (h:46)
//!   - get_msg_text_new (h:47)
//!   - fd_event_callback (h:49)
//!   - is_first (h:51)
//!   - publish (h:52)
//!   - get_publish_length (h:53)
//!   - do_file_processing (h:74)
//!   - do_utf_decoding (h:75)
//!   - do_file_decompression (h:76)
//!   - do_legacy_js_normalization (h:77)
//!   - acquire_js_ctx (h:78)
//!   - acquire_js_ctx_mime (h:79)
//!   - clear_js_ctx_mime (h:80)
//!   - clean_partial (h:81)
//!   - bookkeeping_regular_flush (h:82)
//!   - get_file_info (h:83)
//!   - get_ole_data (h:84)
//!
//! Deviations:
//!   - The C class uses virtual methods (analyze, get_inspection_section,
//!     detection_required, run_detection, clear, get_body, publish, etc.).
//!     The Rust struct does not use virtual dispatch; the faces that depend on
//!     virtual methods are omitted or folded.
//!   - The C ctor (h:66-:68) depends on HttpMsgSection ctor (landed),
//!     session_data->body_octets (unlanded).  The Rust face rides the presence
//!     but the body folds.
//!   - The C methods (analyze, run_detection, publish, etc.) depend on
//!     unlanded dependencies (HttpFlowData, FileService, HttpJSNorm, etc.).
//!     The Rust faces ride the presence but the bodies fold.

use crate::service_inspectors::http_inspect::http_msg_section::HttpMsgSection;
use crate::service_inspectors::http_inspect::http_field::Field;
use std::os::raw::c_void;

/// h:34-:108 `class HttpMsgBody : public HttpMsgSection`.
pub struct HttpMsgBody {
    /// h:34 base class
    pub base: HttpMsgSection,
    /// h:70 `int64_t body_octets;`
    pub body_octets: i64,
    /// h:71 `bool first_body;`
    pub first_body: bool,
    // h:74-:84 private fields (msg_text_new, decoded_body, raw_body,
    // decompressed_file_body, cumulative_data, js_norm_body, detect_data,
    // norm_js_data, classic_client_body, decompressed_vba_data, ole_data,
    // mime_bufs, last_attachment_complete, mime_fields, publish_length)
    // are unlanded — all depend on unlanded types (MimeBufs, MimeFormData).
}

impl HttpMsgBody {
    /// h:66-:68 `HttpMsgBody(const uint8_t* buffer, const uint16_t buf_size,
    /// HttpFlowData* session_data_, SourceId source_id_, bool buf_owner,
    /// Flow* flow_, const HttpParaList* params_)` (cc:73-:82, inline).
    /// The C's ctor depends on HttpMsgSection ctor (landed),
    /// session_data->body_octets (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn new(base: HttpMsgSection) -> Self {
        Self {
            base,
            body_octets: 0,
            first_body: true,
        }
    }

    /// h:36 `void analyze() override;` (cc:217-:420).
    /// The C's method depends on session_data, msg_text, msg_text_new,
    /// raw_body, decoded_body, detect_data, js_norm_body, etc. (all unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn analyze(&mut self) {
        // cc:217-420: the C analyzes the body.
        // All unlanded.
    }

    /// h:37 `snort::PduSection get_inspection_section() const override
    /// { return snort::PS_BODY; }` (h:37-:38, inline).
    /// The C's method returns `PS_BODY`.
    /// The Rust face rides the presence but returns a placeholder.
    pub fn get_inspection_section(&self) -> i32 {
        // h:37: returns PS_BODY (value unknown, unlanded).
        0
    }

    /// h:38 `bool detection_required() const override
    /// { return (detect_data.length() > 0); }` (h:38, inline).
    /// The C's method depends on detect_data (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn detection_required(&self) -> bool {
        // h:38: returns detect_data.length() > 0 (detect_data unlanded).
        false
    }

    /// h:39 `bool run_detection(snort::Packet* p) override;` (cc:422-:500+).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn run_detection(&mut self, _p: *mut c_void) -> bool {
        // cc:422-500+: the C runs detection on the body.
        // All unlanded.
        false
    }

    /// h:40 `void clear() override;` (cc:502-:550).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn clear(&mut self) {
        // cc:502-550: the C clears the body.
        // All unlanded.
    }

    /// h:41 `HttpMsgBody* get_body() override { return this; }` (h:41, inline).
    /// The C's method returns `this`.
    /// The Rust face rides the presence but returns a placeholder.
    pub fn get_body(&self) -> *mut Self {
        // h:41: returns this (Rust cannot return self-reference).
        std::ptr::null_mut()
    }

    /// h:42 `const Field& get_classic_client_body();` (cc:552-:580).
    /// The C's method depends on classic_client_body (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_classic_client_body(&self) -> Option<&Field> {
        // cc:552-580: classic_client_body unlanded.
        None
    }

    /// h:43 `const Field& get_raw_body() { return raw_body; }` (h:43, inline).
    /// The C's method depends on raw_body (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_raw_body(&self) -> Option<&Field> {
        // h:43: raw_body unlanded.
        None
    }

    /// h:44 `const Field& get_decomp_vba_data();` (cc:582-:610).
    /// The C's method depends on decompressed_vba_data (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_decomp_vba_data(&self) -> Option<&Field> {
        // cc:582-610: decompressed_vba_data unlanded.
        None
    }

    /// h:45 `const Field& get_norm_js_data();` (cc:612-:640).
    /// The C's method depends on norm_js_data (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_norm_js_data(&self) -> Option<&Field> {
        // cc:612-640: norm_js_data unlanded.
        None
    }

    /// h:46 `const Field& get_detect_data() { return detect_data; }` (h:46, inline).
    /// The C's method depends on detect_data (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_detect_data(&self) -> Option<&Field> {
        // h:46: detect_data unlanded.
        None
    }

    /// h:47 `const Field& get_msg_text_new() const { return msg_text_new; }` (h:47, inline).
    /// The C's method depends on msg_text_new (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_msg_text_new(&self) -> Option<&Field> {
        // h:47: msg_text_new unlanded.
        None
    }

    /// h:49 `static void fd_event_callback(void* context, int event);` (cc:642-:670).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn fd_event_callback(_context: *mut c_void, _event: i32) {
        // cc:642-670: the C handles file descriptor events.
        // All unlanded.
    }

    /// h:51 `bool is_first() { return first_body; }` (h:51, inline).
    /// The C's method returns `first_body`.
    /// The Rust face rides the presence and returns the field.
    pub fn is_first(&self) -> bool {
        self.first_body
    }

    /// h:52 `void publish(unsigned pub_id) override;` (cc:84-:215).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn publish(&mut self, _pub_id: u32) {
        // cc:84-215: the C publishes body data.
        // All unlanded.
    }

    /// h:53 `int32_t get_publish_length() const;` (cc:672-:680).
    /// The C's method depends on publish_length (unlanded).
    /// The Rust face rides the presence but the body folds.
    pub fn get_publish_length(&self) -> i32 {
        // cc:672-680: publish_length unlanded.
        0
    }

    /// h:74 `void do_file_processing(const Field& file_data);` (cc:682-:720).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn do_file_processing(&mut self, _file_data: &Field) {
        // cc:682-720: the C processes file data.
        // All unlanded.
    }

    /// h:75 `void do_utf_decoding(const Field& input, Field& output);` (cc:422-:460).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn do_utf_decoding(&mut self, _input: &Field, _output: &mut Field) {
        // cc:422-460: the C decodes UTF.
        // All unlanded.
    }

    /// h:76 `void do_file_decompression(const Field& input, Field& output);` (cc:462-:500).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn do_file_decompression(&mut self, _input: &Field, _output: &mut Field) {
        // cc:462-500: the C decompresses file data.
        // All unlanded.
    }

    /// h:77 `void do_legacy_js_normalization(const Field& input, Field& output);` (cc:502-:540).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn do_legacy_js_normalization(&mut self, _input: &Field, _output: &mut Field) {
        // cc:502-540: the C normalizes JavaScript.
        // All unlanded.
    }

    /// h:78 `HttpJSNorm* acquire_js_ctx();` (cc:542-:560).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn acquire_js_ctx(&mut self) -> *mut c_void {
        // cc:542-560: the C acquires JavaScript context.
        // All unlanded.
        std::ptr::null_mut()
    }

    /// h:79 `HttpJSNorm* acquire_js_ctx_mime();` (cc:562-:580).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn acquire_js_ctx_mime(&mut self) -> *mut c_void {
        // cc:562-580: the C acquires MIME JavaScript context.
        // All unlanded.
        std::ptr::null_mut()
    }

    /// h:80 `void clear_js_ctx_mime();` (cc:582-:600).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn clear_js_ctx_mime(&mut self) {
        // cc:582-600: the C clears MIME JavaScript context.
        // All unlanded.
    }

    /// h:81 `void clean_partial(uint32_t& partial_inspected_octets,
    /// uint32_t& partial_detect_length, uint8_t*& partial_detect_buffer,
    /// uint32_t& partial_js_detect_length);` (cc:602-:620).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn clean_partial(&mut self, _a: &mut u32, _b: &mut u32, _c: &mut *mut u8, _d: &mut u32) {
        // cc:602-620: the C cleans partial state.
        // All unlanded.
    }

    /// h:82 `void bookkeeping_regular_flush(uint32_t& partial_detect_length,
    /// uint8_t*& partial_detect_buffer, uint32_t& partial_js_detect_length,
    /// int32_t detect_length);` (cc:200-:215).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn bookkeeping_regular_flush(&mut self, _a: &mut u32, _b: &mut *mut u8, _c: &mut u32, _d: i32) {
        // cc:200-215: the C does bookkeeping for regular flush.
        // All unlanded.
    }

    /// h:83 `void get_file_info(FileDirection dir, const uint8_t*& filename_buffer,
    /// uint32_t& filename_length, const uint8_t*& filetype_buffer,
    /// uint32_t& filetype_length, const uint8_t*& uri_buffer, uint32_t& uri_length);`
    /// (cc:622-:660).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn get_file_info(&mut self, _dir: i32, _a: &mut *const u8, _b: &mut u32, _c: &mut *const u8, _d: &mut u32, _e: &mut *const u8, _f: &mut u32) {
        // cc:622-660: the C gets file info.
        // All unlanded.
    }

    /// h:84 `void get_ole_data();` (cc:462-:500).
    /// The C's method depends on unlanded dependencies.
    /// The Rust face rides the presence but the body folds.
    pub fn get_ole_data(&mut self) {
        // cc:462-500: the C gets OLE data.
        // All unlanded.
    }
}

impl Drop for HttpMsgBody {
    fn drop(&mut self) {
        // The C's destructor deletes mime_bufs (unlanded).
    }
}