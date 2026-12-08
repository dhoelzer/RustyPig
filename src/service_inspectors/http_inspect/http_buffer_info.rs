//! Row 88 — port of snort3
//! `service_inspectors/http_inspect/http_buffer_info.cc` (55 L / 1777 B,
//! md5 `ec024b0255d3a7d96c7babe853bdecbe`) +
//! `service_inspectors/http_inspect/http_buffer_info.h` (43 L / 1527 B,
//! md5 `44f8668b228dd6d93b9f2e3ae0a74be3`) — ONE module for the
//! `.cc`+`.h` pair; C names VERBATIM (the misc9 :461
//! naming-landmine law): `HttpBufferInfo`, `hash`, `operator==`,
//! `is_request`, `type`, `sub_id`, `form`. Row 88 is the SECOND
//! `http_inspect/` row (row 73 = http_str_to_code).
//!
//! Ground test: NONE dedicated (the ground http_inspect/test/ carries
//! no http_buffer_info test). The twin
//! tests/http_buffer_info_parity_test.rs rides the ground-pair md5
//! identity + line counts + the hash/operator==/is_request faces.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 88):
//! - The h:37 `const unsigned type;` rides `pub type: u32` (the C
//!   `unsigned` is platform 32-bit on the ground target; the house
//!   u32-width precedent is the codec.rs:449 `ptype: u32` seat).
//! - The cc:32-:43 `hash()` rides the landed `mix`/`finalize` faces
//!   (the hash/hash_key_operations.rs :24 mix / :53 finalize home; the
//!   detection_options.rs:1368-:1372 hash-ladder precedent). The C
//!   `uint32_t a = type;` truncation rides `as u32` (the C uint32_t
//!   narrowing; the house u32-width precedent).
//! - The h:33 `operator==` rides `pub fn eq(&self, rhs: &HttpBufferInfo)
//!   -> bool` (the C `operator==` has no Rust analog; the house
//!   eq-face precedent). The C `const` members ride `pub` fields (the
//!   house const-member precedent).
//! - The cc:52-:55 `is_request()` rides `pub fn is_request(&self) ->
//!   bool`; the ground `FORM_REQUEST = 0x1` (http_enum.h:46) rides
//!   `pub const FORM_REQUEST: u64 = 0x1;` (the house enum-constant
//!   convention).

use crate::hash::{finalize, mix}; // hash/hash_key_operations.rs (the re-export home; detection_options.rs:173 precedent)

/// The ground `FORM_REQUEST = 0x1` (http_enum.h:46) rides
/// `pub const FORM_REQUEST: u64 = 0x1;` (the house enum-constant
/// convention).
pub const FORM_REQUEST: u64 = 0x1;

/// C `class HttpBufferInfo` (h:25-:40). C names VERBATIM; the h:28-:29
/// ctor rides `pub fn new`; the h:37-:39 `const` members ride `pub`
/// fields (the house const-member precedent).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HttpBufferInfo {
    /// h:37 `const unsigned type;` — the C `unsigned` rides `u32` (the
    /// codec.rs:449 `ptype: u32` seat precedent).
    pub r#type: u32,
    /// h:38 `const uint64_t sub_id;`
    pub sub_id: u64,
    /// h:39 `const uint64_t form;`
    pub form: u64,
}

impl HttpBufferInfo {
    /// h:28-:29 `HttpBufferInfo(unsigned type_, uint64_t sub_id_ = 0,
    /// uint64_t form_ = 0) : type(type_), sub_id(sub_id_), form(form_)
    /// {}` — the Rust face takes the three C members.
    pub fn new(type_: u32, sub_id: u64, form: u64) -> Self {
        HttpBufferInfo {
            r#type: type_,
            sub_id,
            form,
        }
    }

    /// cc:32-:43 `uint32_t HttpBufferInfo::hash() const` — the C
    /// mix/finalize ladder rides the landed mix/finalize faces (the
    /// hash/hash_key_operations.rs :24 mix / :53 finalize home; the
    /// detection_options.rs:1368-:1372 hash-ladder precedent). The C
    /// `uint32_t a = type;` truncation rides `as u32` (the C uint32_t
    /// narrowing; the house u32-width precedent).
    pub fn hash(&self) -> u32 {
        let mut a = self.r#type; // :34 `uint32_t a = type;`
        let mut b = (self.sub_id >> 32) as u32; // :35 `uint32_t b = sub_id >> 32;`
        let mut c = (self.sub_id & 0xFFFF_FFFF) as u32; // :36 `uint32_t c = sub_id & 0xFFFFFFFF;`
        let mut d = (self.form >> 32) as u32; // :37 `uint32_t d = form >> 32;`
        let mut e = (self.form & 0xFFFF_FFFF) as u32; // :38 `uint32_t e = form & 0xFFFFFFFF;`
        mix(&mut a, &mut b, &mut c); // :39 `mix(a,b,c);`
        mix(&mut d, &mut e, &mut a); // :40 `mix(d,e,a);`
        finalize(&mut d, &mut e, &mut a); // :41 `finalize(d,e,a);`
        d // :42 `return d;`
    }

    /// h:33/cc:45-:50 `bool operator==(const HttpBufferInfo& rhs) const`
    /// (C `operator==` rides `eq_info` — the C name `eq` clashes `PartialEq::eq` per clippy)
    /// — the C `operator==` has no Rust analog; the house eq-face
    /// precedent rides `pub fn eq`.
    pub fn eq_info(&self, rhs: &HttpBufferInfo) -> bool {
        self.r#type == rhs.r#type
            && self.sub_id == rhs.sub_id
            && self.form == rhs.form // :47-:49
    }

    /// cc:52-:55 `bool is_request() const { return ((form & FORM_REQUEST)
    /// != 0); }` — the C face rides verbatim.
    pub fn is_request(&self) -> bool {
        (self.form & FORM_REQUEST) != 0
    }
}