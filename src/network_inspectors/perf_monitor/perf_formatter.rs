//! perf_formatter.{h,cc} port — the PerfFormatter base face.
//! Ground: /opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_formatter.h
//! (124 L, md5 8eed91bd88fedf988b99c74c943aff0f) +
//! perf_formatter.cc (72 L, md5 5578a38643d1fea4b03ea3a68f8bd3ce)
//! @ fe29cbe7403a. Row 109.
//!
//! Fidelity notes:
//! - C `union FormatterValue { PegCount* pc; const char* s;
//!   std::vector<PegCount>* ipc; }` (h :52-:57) rides the standard
//!   tagged-union posture: a `FormatterValue` enum with one variant per
//!   C arm. The C union is type-punned by the writer (the `FormatterType`
//!   tag selects the live arm); the Rust enum carries the same tag AND
//!   the value in ONE place — structurally forced (Rust enums are
//!   always tagged), cited here. The pointer arms ride borrowed
//!   `&PegCount` / `&[PegCount]` faces (the C pointers are "stable
//!   locations in memory" per h :31-:33; Rust borrows carry the same
//!   non-owning contract).
//! - `enum FormatterType : uint8_t { FT_PEG_COUNT, FT_STRING,
//!   FT_IDX_PEG_COUNT }` (h :59-:64) rides a `#[repr(u8)]` enum,
//!   declaration order preserved.
//! - `class PerfFormatter` (h :66-:102): the PURE virtual `write(FILE*,
//!   time_t)` (h :88) rides an explicit trait (`PerfFormatterVirt`, the
//!   house abstract-base posture — framework/module.rs:138 ModuleVirt
//!   law, framework/tracer.rs:108 TraceLogPlugVirt law). The C base is
//!   NOT instantiable; the trait makes that structural.
//! - `unsigned last_section = -1` (h :98) rides `u32::MAX` — the C
//!   `-1` in an unsigned is `UINT_MAX` verbatim; the post-increment
//!   faces (cc :36 `last_section++`) wrap the same way.
//! - The `#ifdef UNIT_TEST` MockFormatter (h :104-:121) is a TEST-ONLY
//!   seat; it rides as a `#[cfg(test)]` module in the twin, NOT here —
//!   the ground guard is a build-time test flag, never shipped.
//! - The FILE* / time_t faces ride `Option<&std::fs::File>` / `i64`
//!   read-faces (the C stdio FILE* and POSIX time_t are platform faces;
//!   the Rust side carries the same shapes without the C runtime).
//! - The register_field trio (cc :40-:70) is the THREE C overloads —
//!   Rust rides three named methods (`register_field_peg`,
//!   `register_field_str`, `register_field_idx_peg`), structurally
//!   forced (no overloading).

use crate::framework::counts::PegCount;

/// h :52-:57 `union FormatterValue` — the tagged-union posture. The
/// C arms are type-punned by the writer via the `FormatterType` tag;
/// the Rust enum carries the tag AND the value in one place. The
/// pointer arms ride borrowed faces (h :31-:33 "stable locations in
/// memory").
#[derive(Debug, Clone)]
pub enum FormatterValue {
    /// h :54 `PegCount* pc`
    Pc(&'static PegCount),
    /// h :55 `const char* s`
    S(&'static str),
    /// h :56 `std::vector<PegCount>* ipc`
    Ipc(&'static [PegCount]),
}

/// h :59-:64 `enum FormatterType : uint8_t`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FormatterType {
    FtPegCount = 0,
    FtString = 1,
    FtIdxPegCount = 2,
}

/// h :88 the PURE virtual `virtual void write(FILE*, time_t) = 0` —
/// the house abstract-base posture (framework/module.rs:138 ModuleVirt
/// law; framework/tracer.rs:108 TraceLogPlugVirt law). The C base is
/// NOT instantiable; the trait makes that structural. The FILE* face is a
/// MUTABLE write handle (h :88 writes through it; the U85-prep gap-2 seam
/// aligns this to the ground mutability AND the perf_tracker.rs
/// `PerfFormatterIo::write(Option<&mut File>, i64)` seam).
pub trait PerfFormatterVirt {
    fn write(&mut self, out: Option<&mut std::fs::File>, when: i64);
}

/// h :66-:102 `class PerfFormatter` — the performance-monitor
/// formatter base. The C virtuals land as: concrete methods for the
/// non-pure ones (allow_append/get_extension/get_tracker_name/
/// register_section/register_field trio/finalize_fields/init_output/
/// finalize_output) and the `PerfFormatterVirt` trait for the pure
/// `write()`. The protected vectors (h :92-:96) ride as pub fields
/// (Rust has no protected; the subclass seat is the twin's
/// `#[cfg(test)]` MockFormatter).
#[derive(Debug)]
pub struct PerfFormatter {
    /// h :92 `std::vector<std::vector<FormatterType>> types`
    pub types: Vec<Vec<FormatterType>>,
    /// h :93 `std::vector<std::vector<FormatterValue>> values`
    pub values: Vec<Vec<FormatterValue>>,
    /// h :95 `std::vector<std::string> section_names`
    pub section_names: Vec<String>,
    /// h :96 `std::vector<std::vector<std::string>> field_names`
    pub field_names: Vec<Vec<String>>,
    /// h :98 `unsigned last_section = -1` — the C `-1` in an unsigned
    /// is `UINT_MAX` verbatim.
    pub last_section: u32,
    /// h :101 `std::string tracker_name` (private in C; pub here for
    /// the twin's MockFormatter seat — Rust has no private-from-sibling).
    pub tracker_name: String,
}

impl PerfFormatter {
    /// h :69-:70 `PerfFormatter(const std::string& tracker_name)
    /// { this->tracker_name = tracker_name; }` + the h :92-:98 NSDMI
    /// cold defaults (last_section = -1).
    pub fn new(tracker_name: &str) -> Self {
        PerfFormatter {
            types: Vec::new(),
            values: Vec::new(),
            section_names: Vec::new(),
            field_names: Vec::new(),
            last_section: u32::MAX, // h :98 `unsigned last_section = -1`
            tracker_name: tracker_name.to_string(),
        }
    }

    /// h :73-:74 `virtual bool allow_append() { return true; }`
    pub fn allow_append(&self) -> bool {
        true
    }

    /// h :76-:77 `virtual const char* get_extension() { return ""; }`
    pub fn get_extension(&self) -> &str {
        ""
    }

    /// h :79-:80 `virtual std::string get_tracker_name() final
    /// { return tracker_name; }` — the `final` rides as a plain method
    /// (Rust has no virtual-final; the trait does not expose it).
    pub fn get_tracker_name(&self) -> &str {
        &self.tracker_name
    }

    /// cc :29-:37 `void PerfFormatter::register_section(const string&
    /// name)` — pushes empty inner vectors for types/values/field_names
    /// and the section name, then `last_section++`.
    pub fn register_section(&mut self, name: &str) {
        self.types.push(Vec::new());
        self.values.push(Vec::new());
        self.section_names.push(name.to_string());
        self.field_names.push(Vec::new());
        self.last_section = self.last_section.wrapping_add(1); // cc :36 `last_section++`
    }

    /// cc :40-:50 `void PerfFormatter::register_field(const string&
    /// name, PegCount* val)` — the FIRST C overload (the Rust side
    /// cannot overload; this is the `PegCount*` arm).
    pub fn register_field_peg(&mut self, name: &str, val: &'static PegCount) {
        self.values
            .last_mut()
            .expect("register_field before register_section")
            .push(FormatterValue::Pc(val));
        self.types
            .last_mut()
            .expect("register_field before register_section")
            .push(FormatterType::FtPegCount);
        self.field_names
            .last_mut()
            .expect("register_field before register_section")
            .push(name.to_string());
    }

    /// cc :52-:62 `void PerfFormatter::register_field(const string&
    /// name, const char* val)` — the SECOND C overload (`const char*`
    /// arm).
    pub fn register_field_str(&mut self, name: &str, val: &'static str) {
        self.values
            .last_mut()
            .expect("register_field before register_section")
            .push(FormatterValue::S(val));
        self.types
            .last_mut()
            .expect("register_field before register_section")
            .push(FormatterType::FtString);
        self.field_names
            .last_mut()
            .expect("register_field before register_section")
            .push(name.to_string());
    }

    /// cc :64-:70 `void PerfFormatter::register_field(const string&
    /// name, vector<PegCount>* val)` — the THIRD C overload
    /// (`vector<PegCount>*` arm).
    pub fn register_field_idx_peg(&mut self, name: &str, val: &'static [PegCount]) {
        self.values
            .last_mut()
            .expect("register_field before register_section")
            .push(FormatterValue::Ipc(val));
        self.types
            .last_mut()
            .expect("register_field before register_section")
            .push(FormatterType::FtIdxPegCount);
        self.field_names
            .last_mut()
            .expect("register_field before register_section")
            .push(name.to_string());
    }

    /// h :86 `virtual void finalize_fields() {}` — the C empty body.
    pub fn finalize_fields(&mut self) {}

    /// h :87 `virtual void init_output(FILE*) {}` — the C empty body;
    /// the FILE* face is a mutable write handle (gap-2, matches h :87).
    pub fn init_output(&mut self, _out: Option<&mut std::fs::File>) {}

    /// h :89 `virtual void finalize_output(FILE*) {}` — the C empty
    /// body; mutable FILE* face (gap-2, matches h :89).
    pub fn finalize_output(&mut self, _out: Option<&mut std::fs::File>) {}
}