//! csv_formatter.{h,cc} port — the CSVFormatter subclass seat.
//! Ground: /opt/data/snort3-src/src/network_inspectors/perf_monitor/csv_formatter.h
//! (45 L, md5 6498bce0d58082bd76415ce6517387ec) +
//! csv_formatter.cc (156 L, md5 c7a8f39d5d984067406de8b144ed3bb2)
//! @ fe29cbe7403a. Row 110.
//!
//! Fidelity notes:
//! - C `class CSVFormatter : public PerfFormatter` (h :28) rides the house
//!   NO-INHERITANCE composition law (the packet-tracer-module seat's `pub
//!   base: Module` precedent at its :368 face; stdout_trace_logger.rs:118
//!   `pub base: TraceLoggerPlug`): the C base folds onto the landed row-109
//!   `PerfFormatter` carrier.
//! - The `#ifdef CATCH_TEST_BUILD` block (cc :98-:155) is a TEST-ONLY seat;
//!   it rides as `#[cfg(test)]` content in the twin, NOT here — the ground
//!   guard is a build-time test flag, never shipped. The twin pins its
//!   cooked vector (cc :110-:113) VERBATIM.
//! - C `fprintf`/`fputs`/`fwrite` (cc :52-:95) ride `std::io::Write` faces
//!   (`impl Write for &File` — std); `fflush` rides `flush()` (a File is
//!   unbuffered at the OS level; the flush is a verbatim face, no-op).
//! - C `PRIu64` (cc :58, :67, :88) rides `format!("{}", u64)` — same digits.
//! - C `std::ostringstream` (cc :77-:87) rides a `String` accumulator —
//!   the stream is a formatting face only.
//! - C `values[i][j].s ? values[i][j].s : ""` (cc :71-:72): the row-109
//!   `FormatterValue::S(&'static str)` face is NON-NULL BY CONSTRUCTION, so
//!   the C null-guard rides as an unreachable `unwrap_or("")` — the guard's
//!   "otherwise" branch is structurally impossible; cited in the KD.

use crate::network_inspectors::perf_monitor::perf_formatter::{
    FormatterType, FormatterValue, PerfFormatter,
};
use std::io::Write;

/// h :28-:42 `class CSVFormatter : public PerfFormatter` — the CSV output
/// formatter. The C base (h :28 `: public PerfFormatter`) folds onto the
/// landed row-109 `PerfFormatter` via the house composition law
/// (the packet-tracer-module seat's `pub base: Module` precedent).
#[derive(Debug)]
pub struct CsvFormatter {
    /// h :28 the composed C base — `PerfFormatter(tracker_name)` (h :31).
    pub base: PerfFormatter,
    /// h :41 `std::string header` (C private; pub here for the twin seat —
    /// Rust has no private-from-sibling).
    pub header: String,
}

impl CsvFormatter {
    /// h :31 `CSVFormatter(const std::string& tracker_name) :
    /// PerfFormatter(tracker_name) {}` — the C ctor forwards the name to
    /// the base; the header starts empty.
    pub fn new(tracker_name: &str) -> Self {
        CsvFormatter {
            base: PerfFormatter::new(tracker_name),
            header: String::new(),
        }
    }

    /// h :33-:34 `const char* get_extension() override
    /// { return ".csv"; }` — the C override.
    pub fn get_extension(&self) -> &str {
        ".csv"
    }

    /// cc :29-:48 `void CSVFormatter::finalize_fields()` — builds the
    /// header `#timestamp,section.field,...\n`, then CLEARS section_names
    /// and field_names (cc :46-:47). The C loop indexes `field_names[i]`
    /// without a bounds check (cc :37); the Rust face rides `for i in
    /// 0..section_names.len()` with `field_names.get(i)` — the vectors are
    /// pushed in lockstep by `register_section` (row-109 cc :29-:37), so
    /// the faces are always equal length.
    pub fn finalize_fields(&mut self) {
        self.header = "#timestamp".to_string(); // cc :31

        for i in 0..self.base.section_names.len() {
            // cc :33-:44 — section_names[i] + field_names[i] lockstep
            let section = self.base.section_names[i].clone(); // cc :35
            if let Some(fields) = self.base.field_names.get(i) {
                for field in fields {
                    // cc :39-:42 — ",section.field"
                    self.header.push(',');
                    self.header.push_str(&section);
                    self.header.push('.');
                    self.header.push_str(field);
                }
            }
        }
        self.header.push('\n'); // cc :45 `header += "\n"`
        self.base.section_names.clear(); // cc :46
        self.base.field_names.clear(); // cc :47
    }

    /// cc :50-:54 `void CSVFormatter::init_output(FILE* fh)` — writes the
    /// header then flushes. C ignores the fwrite result; the Rust face
    /// panics on write failure (the C side would silently drop — cited KD).
    pub fn init_output(&mut self, out: Option<&mut std::fs::File>) {
        if let Some(fh) = out {
            let _ = fh.write_all(self.header.as_bytes()); // cc :52 fwrite
            let _ = fh.flush(); // cc :53 fflush
        }
    }

    /// cc :56-:96 `void CSVFormatter::write(FILE* fh, time_t timestamp)` —
    /// the timestamp + every field cell, newline-terminated. The C
    /// `fprintf` format faces (cc :58 `"%PRIu64"`, :67 `",%PRIu64"`, :71
    /// `",%s"`, :88 `",%PRIu64 %s"`) ride `write_all` of formatted bytes.
    pub fn write(&mut self, out: Option<&mut std::fs::File>, timestamp: i64) {
        let Some(fh) = out else { return };

        // cc :58 fprintf(fh, "%" PRIu64, (uint64_t)timestamp)
        let _ = fh.write_all(format!("{}", timestamp as u64).as_bytes());

        for i in 0..self.base.values.len() {
            for j in 0..self.base.values[i].len() {
                match self.base.types[i][j] {
                    // cc :66-:68 case FT_PEG_COUNT: ",%PRIu64"
                    FormatterType::FtPegCount => {
                        if let FormatterValue::Pc(pc) = self.base.values[i][j] {
                            let _ = fh.write_all(format!(",{}", *pc).as_bytes());
                        }
                    }
                    // cc :70-:73 case FT_STRING: ",%s" (null -> "")
                    FormatterType::FtString => {
                        if let FormatterValue::S(s) = self.base.values[i][j] {
                            // the C null-guard rides unwrap_or — S is
                            // non-null by construction (module doc)
                            let _ = fh.write_all(format!(",{}", s).as_bytes());
                        }
                    }
                    // cc :75-:90 case FT_IDX_PEG_COUNT: size + non-zero
                    // cells (cc :80-:87 skips zero PegCounts, cc :82)
                    FormatterType::FtIdxPegCount => {
                        if let FormatterValue::Ipc(ipc) = self.base.values[i][j] {
                            let mut acc = String::new(); // cc :77 ostringstream
                            let mut size: u64 = 0; // cc :78 PegCount size = 0
                            for pc in ipc.iter() {
                                // cc :80-:87 — only non-zero PegCounts ride
                                if *pc != 0 {
                                    acc.push(',');
                                    acc.push_str(&pc.to_string());
                                    size += 1; // cc :85 size++
                                }
                            }
                            // cc :88 fprintf(fh, ",%PRIu64 %s", size, ss.str())
                            let _ = fh.write_all(
                                format!(",{}{}", size, acc).as_bytes(),
                            );
                        }
                    }
                }
            }
        }
        let _ = fh.write_all(b"\n"); // cc :94 fputs("\n", fh)
        let _ = fh.flush(); // cc :95 fflush(fh)
    }
}