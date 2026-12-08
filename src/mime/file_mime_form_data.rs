//! Row 84 — port of snort3 `mime/file_mime_form_data.cc` (48 L / 1827 B,
//! md5 `8665c9f3d4e49cb7284677bbb9111a18`) +
//! `mime/file_mime_form_data.h` (90 L / 2756 B, md5
//! `048b4e48a6156f47e334472202a2122a`) — ONE module for the `.cc`+`.h`
//! pair; C names VERBATIM (the misc9 :461 naming-landmine law):
//! `MimeFormDataCollector`, `MAX_FORM_DATA_SIZE`, `FieldPair`,
//! `FieldVector`, every `set_*`/`get_*`/`take_fields`/`finalize_field`/
//! `reset_part` face. Row 84 opens the `mime/` sub-chapter's second
//! landing (row 48 landed decode_b64).
//!
//! Ground test: NONE dedicated (no MimeFormDataCollector unit test;
//! pub_sub/test/pub_sub_http_form_data_event_test.cc consumes the
//! HTTP form-data event, NOT this collector). The twin
//! tests/file_mime_form_data_parity_test.rs rides the ground-PAIR md5
//! identity + line counts + the collector faces.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 84):
//! - The h:43-:44 C deleted copy-ctor + copy-assignment (the C++
//!   non-copyable posture) ride the Rust DEFAULT (no `Copy`/`Clone`
//!   derive) — the non-copyable face is the Rust default, nothing to
//!   transcribe.
//! - The h:47 `FieldVector&& take_fields()` MOVE-return rides
//!   `pub fn take_fields(&mut self) -> Vec<FieldPair>` (the Rust
//!   move-out-the-field face; Rust moves on return by default, so the
//!   C++ `std::move` is implicit).
//! - The h:28 `#define MAX_FORM_DATA_SIZE 4096` rides
//!   `pub const MAX_FORM_DATA_SIZE: usize = 4096;` (the house
//!   enum-constant convention).
//! - The C `std::pair<std::string, std::string>` / `std::vector`
//!   typedefs ride `pub type FieldPair = (String, String);` and
//!   `pub type FieldVector = Vec<FieldPair>;`.
//! - The cc:5-:22 `finalize_field` body is a verbatim transcription;
//!   the C `is_size_exceeded` latch + the `accumulated_size` byte
//!   budget (the h:84 `size_t accumulated_size = 0;`) ride plain owned
//!   seats.

/// C h:28 `#define MAX_FORM_DATA_SIZE 4096` — the bound of the
/// form-data content collected for SQL injection analysis (the h:26
/// comment kept verbatim).
pub const MAX_FORM_DATA_SIZE: usize = 4096;

/// C h:38 `using FieldPair = std::pair<std::string, std::string>;`
pub type FieldPair = (String, String);

/// C h:39 `using FieldVector = std::vector<FieldPair>;`
pub type FieldVector = Vec<FieldPair>;

/// C `class MimeFormDataCollector` (h:36-:88). No C base class, so the
/// struct rides STANDALONE. The h:43-:44 deleted copy-ctor +
/// copy-assignment ride the Rust default (no `Copy`/`Clone`).
pub struct MimeFormDataCollector {
    form_fields: FieldVector,        // h:80 `FieldVector form_fields;`
    current_field_name: String,      // h:81 `std::string current_field_name;`
    current_field_value: String,     // h:82 `std::string current_field_value;`
    accumulated_size: usize,         // h:83 `size_t accumulated_size = 0;`
    is_form_data: bool,              // h:84 `bool is_form_data = false;`
    is_file_upload: bool,            // h:85 `bool is_file_upload = false;`
    is_size_exceeded: bool,          // h:86 `bool is_size_exceeded = false;`
}

impl MimeFormDataCollector {
    /// h:40 `MimeFormDataCollector() = default;` — the Rust `Default`
    /// face; every C member-default rides the `new()` initialiser.
    pub fn new() -> Self {
        Self {
            form_fields: Vec::new(),
            current_field_name: String::new(),
            current_field_value: String::new(),
            accumulated_size: 0,
            is_form_data: false,
            is_file_upload: false,
            is_size_exceeded: false,
        }
    }

    /// h:47-:48 `FieldVector&& take_fields() { return std::move
    /// (form_fields); }` — the Rust move-out face (move on return is
    /// implicit).
    pub fn take_fields(&mut self) -> FieldVector {
        std::mem::take(&mut self.form_fields)
    }

    /// h:49-:50 `void set_field_name(const std::string& name) {
    /// current_field_name = name; }`
    pub fn set_field_name(&mut self, name: &str) {
        self.current_field_name = name.to_string();
    }

    /// h:51-:52 `void set_field_value(const std::string& value) {
    /// current_field_value = value; }`
    pub fn set_field_value(&mut self, value: &str) {
        self.current_field_value = value.to_string();
    }

    /// h:53-:54 `void set_is_form_data(bool is_form) { is_form_data =
    /// is_form; }`
    pub fn set_is_form_data(&mut self, is_form: bool) {
        self.is_form_data = is_form;
    }

    /// h:55-:56 `void set_is_file_upload(bool is_file) {
    /// is_file_upload = is_file; }`
    pub fn set_is_file_upload(&mut self, is_file: bool) {
        self.is_file_upload = is_file;
    }

    /// h:57-:58 `bool get_is_form_data() const { return is_form_data; }`
    pub fn get_is_form_data(&self) -> bool {
        self.is_form_data
    }

    /// h:59-:60 `bool get_is_file_upload() const { return is_file_upload; }`
    pub fn get_is_file_upload(&self) -> bool {
        self.is_file_upload
    }

    /// cc:5-:22 `void MimeFormDataCollector::finalize_field(const
    /// std::string& filename)` — verbatim transcription. The h:26
    /// comment kept verbatim: "Maximum size of form-data content to
    /// collect for SQL injection analysis". STRUCTURALLY FORCED: the C
    /// `const std::string& value_to_use = (is_file_upload and
    /// !filename.empty()) ? filename : current_field_value;` reference
    /// rides an owned seat because Rust cannot borrow a conditional
    /// `&str` across the two source lifetimes without a temporary.
    pub fn finalize_field(&mut self, filename: &str) {
        if !self.is_form_data || self.current_field_name.is_empty() || self.is_size_exceeded {
            return;
        }
        let value_to_use: String = if self.is_file_upload && !filename.is_empty() {
            filename.to_string()
        } else {
            self.current_field_value.clone()
        };
        let field_total_len = self.current_field_name.len()
            + 1
            + value_to_use.len()
            + if self.form_fields.is_empty() { 0 } else { 1 };
        if self.accumulated_size + field_total_len > MAX_FORM_DATA_SIZE {
            self.is_size_exceeded = true;
            return;
        }
        self.form_fields
            .push((self.current_field_name.clone(), value_to_use));
        self.accumulated_size += field_total_len;
    }

    /// h:62-:67 `void reset_part() { current_field_name.clear();
    /// current_field_value.clear(); is_form_data = false;
    /// is_file_upload = false; }` — the five C clears ride verbatim
    /// (`form_fields` + `accumulated_size` + `is_size_exceeded` are NOT
    /// cleared by the C body).
    pub fn reset_part(&mut self) {
        self.current_field_name.clear();
        self.current_field_value.clear();
        self.is_form_data = false;
        self.is_file_upload = false;
    }
}

impl Default for MimeFormDataCollector {
    /// h:40 `MimeFormDataCollector() = default;` (the clippy
    /// new_without_default honest face, the
    /// memory_module.rs:378-382 precedent).
    fn default() -> Self {
        MimeFormDataCollector::new()
    }
}