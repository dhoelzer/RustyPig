// http_form_data_event — ported from pub_sub/http_form_data_event.h (62 L / 2139 B, md5 1639587fbefa6d9aa0032ad271424418)
//                                       + pub_sub/http_form_data_event.cc (76 L / 2289 B, md5 e5b2bbd911ad36e9d1a4d1f552a702e1)
//
// FACES LANDED (row 936):
//   HttpFormDataEvent struct (h :32-:56 — the HTTP form data event)
//     inherits DataEvent base (h :32 public snort::DataEvent)
//     FieldPair type alias (h :35 using FieldPair = std::pair<std::string, std::string>)
//     FieldVector type alias (h :36 using FieldVector = std::vector<FieldPair>)
//     HttpFormDataEvent(fields, method) ctor (h :38-:39; cc :34-:36 — initializes fields and method_id)
//     get_form_data_uri() -> &str (h :41-:45; cc :50-:76 — formats as URI if needed)
//     get_method_id() -> MethodId (h :47-:48 — returns method_id)
//     format_as_uri() (h :50 private; cc :50-:76 — the URI formatting implementation)
//     form_data_fields field (h :52 const FieldVector&)
//     form_data_uri field (h :53 mutable std::string)
//     method_id field (h :54 HttpEnums::MethodId)
//   normalize function (cc :25-:43 — the whitespace normalization)
//
// DEVIATIONS (row 936):
//   - DataEvent base folded — the C class inherits from snort::DataEvent; the Rust struct implements
//     the DataEvent trait (landed at framework::DataEvent) but does not include the base fields
//     directly (the trait is empty).
//   - FieldPair and FieldVector (h :35-:36) folded to (String, String) and Vec<(String, String)> —
//     the C face uses std::pair and std::vector; the Rust face uses tuples and Vec.
//   - HttpEnums::MethodId (h :39, :54) folded to MethodId — the type is landed as
//     http_inspect_impl.rs:49 `pub enum MethodId`.
//   - The C face uses mutable std::string for form_data_uri; the Rust face uses String.
//   - The C face uses isspace (cc :32); the Rust face uses char::is_ascii_whitespace.

use std::os::raw::c_void;

use crate::service_inspectors::http_inspect::http_inspect_impl::MethodId;

/// h :35 `using FieldPair = std::pair<std::string, std::string>;`
/// The Rust face uses a tuple.
pub type FieldPair = (String, String);

/// h :36 `using FieldVector = std::vector<FieldPair>;`
/// The Rust face uses a Vec.
pub type FieldVector = Vec<FieldPair>;

/// h :32-:56 — the HTTP form data event
pub struct HttpFormDataEvent {
    /// h :52 `const FieldVector& form_data_fields;`
    /// The Rust face stores the fields by value (the C face uses a const reference).
    pub form_data_fields: FieldVector,
    /// h :53 `mutable std::string form_data_uri;`
    /// The Rust face uses String.
    pub form_data_uri: String,
    /// h :54 `HttpEnums::MethodId method_id;`
    pub method_id: MethodId,
}

impl HttpFormDataEvent {
    /// h :38-:39 `HttpFormDataEvent(const FieldVector& fields, HttpEnums::MethodId method)
    ///               : form_data_fields(fields), method_id(method) { }`
    /// cc :34-:36 — the constructor
    /// The Rust face stores the fields by value.
    pub fn new(fields: FieldVector, method: MethodId) -> Self {
        HttpFormDataEvent {
            form_data_fields: fields,
            form_data_uri: String::new(),
            method_id: method,
        }
    }

    /// h :41-:45 `const std::string& get_form_data_uri() const`
    /// cc :50-:76 — the get_form_data_uri implementation
    /// The C face formats as URI if needed; the Rust face matches.
    pub fn get_form_data_uri(&mut self) -> &str {
        if self.form_data_uri.is_empty() && !self.form_data_fields.is_empty() {
            self.format_as_uri();
        }
        &self.form_data_uri
    }

    /// h :47-:48 `HttpEnums::MethodId get_method_id() const { return method_id; }`
    /// The Rust face matches.
    pub fn get_method_id(&self) -> MethodId {
        self.method_id
    }

    /// h :50 `void format_as_uri() const;`
    /// cc :50-:76 — the format_as_uri implementation
    /// The C face builds the URI by concatenating field pairs with `=` and `&` separators;
    /// the Rust face matches.
    fn format_as_uri(&mut self) {
        if self.form_data_fields.is_empty() {
            return;
        }

        // cc :54-:56 — estimate the size (the Rust face does not need this optimization)
        let mut uri = String::new();

        // cc :58-:61 — the first field pair
        let (key, value) = &self.form_data_fields[0];
        uri.push_str(key);
        uri.push('=');
        uri.push_str(&normalize(value));

        // cc :63-:69 — the remaining field pairs
        for (key, value) in self.form_data_fields.iter().skip(1) {
            uri.push('&');
            uri.push_str(key);
            uri.push('=');
            uri.push_str(&normalize(value));
        }

        self.form_data_uri = uri;
    }
}

/// cc :25-:43 — the normalize function
/// The C face normalizes whitespace by collapsing multiple spaces into a single space and
/// trimming leading/trailing spaces; the Rust face matches.
fn normalize(value: &str) -> String {
    let mut field = String::with_capacity(value.len());
    let mut in_space = true;

    for ch in value.chars() {
        if ch.is_ascii_whitespace() {
            in_space = true;
        } else {
            if in_space && !field.is_empty() {
                field.push(' ');
            }
            field.push(ch);
            in_space = false;
        }
    }

    field
}