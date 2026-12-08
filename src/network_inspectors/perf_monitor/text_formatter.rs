//! text_formatter.{h,cc} port — the TextFormatter subclass seat.
//! Ground: /opt/data/snort3-src/src/network_inspectors/perf_monitor/text_formatter.h
//! (38 L, md5 9a25db5742c96c037091addab94f9621) +
//! text_formatter.cc (160 L, md5 9885a7dd4ae6ba029d4aa516c97807d9)
//! @ fe29cbe7403a. Row 112.
//!
//! Fidelity notes:
//! - C `class TextFormatter : public PerfFormatter` (h :26) rides the
//!   house NO-INHERITANCE composition law (the packet-tracer-module
//!   seat's `pub base: Module` precedent): the C base folds onto the
//!   landed row-109 `PerfFormatter` carrier. The C ctor (h :29
//!   `TextFormatter(const std::string&) : PerfFormatter(tracker_name)`)
//!   is an explicit DELEGATING ctor — structurally the same as the
//!   json seat's `using` face, it only copies tracker_name into the base.
//! - h :31-:32 `get_extension() override { return ".txt"; }` rides a
//!   concrete method (the base faces are NOT trait hooks). The C header
//!   does NOT override allow_append/init_output/finalize_fields/
//!   finalize_output — those ride the base's bodies (allow_append true,
//!   the rest empty).
//! - STRUCTURAL DISTINCTION from the json/csv seats: the C `write`
//!   (cc :42-:96) does NOT `fwrite` to the FILE* directly — every emission
//!   routes through the landed log faces LogLabel/LogCount/LogValue
//!   (log/log_stats.cc), which in C go through LogfRespond(s_ctrlcon, fh,
//!   ...). In the Rust landed world those faces ride `&mut LogEngine` +
//!   `Phase` (log_stats.rs), so the Rust `write` carries BOTH: the C
//!   `FILE* fh` rides as the `Phase` routing face, and the C thread-local
//!   `s_ctrlcon` static (log_stats.cc :33) rides as the `&mut LogEngine`
//!   (the parse_rule.rs pattern: the engine is external, borrowed).
//! - C `fflush(fh)` (cc :95) has NO counterpart — the landed LogEngine
//!   emits directly to an accumulated transcript Vec (messages.rs emit),
//!   there is no stdio buffer to flush (cited in the KD).
//! - C `if( *values[i][j].s )` (cc :62) is the non-empty string test; the
//!   Rust `FormatterValue::S(&'static str)` rides `!s.is_empty()`. The C
//!   second write zeroes the buffers in place (cc :142-:144) — impossible
//!   with `&'static` faces; the twin rides a continuation formatter that
//!   emits no second record (same first-write state).
//! - The `#ifdef UNIT_TEST` block (cc :98-:160) is a TEST-ONLY seat; it
//!   rides as `#[cfg(test)]` content in the twin, NOT here. The twin pins
//!   its cooked vector (cc :106-:116) VERBATIM.

use crate::log::log_stats::{log_count, log_label, log_value};
use crate::log::messages::{LogEngine, Phase};
use crate::network_inspectors::perf_monitor::perf_formatter::{
    FormatterType, FormatterValue, PerfFormatter,
};

/// h :26-:35 `class TextFormatter : public PerfFormatter` — the human-
/// readable text output formatter. The C base (h :26 `: public
/// PerfFormatter`) folds onto the landed row-109 `PerfFormatter` via the
/// house composition law. The C header declares NO extra members, so the
/// Rust carrier holds only the composed base.
#[derive(Debug)]
pub struct TextFormatter {
    /// h :26 the composed C base — the delegating ctor (h :29) copies
    /// tracker_name into it (module doc).
    pub base: PerfFormatter,
}

impl TextFormatter {
    /// h :29 `TextFormatter(const std::string& tracker_name) :
    /// PerfFormatter(tracker_name) {}` — the C delegating ctor rides the
    /// base constructor with the tracker name.
    pub fn new(tracker_name: &str) -> Self {
        TextFormatter {
            base: PerfFormatter::new(tracker_name),
        }
    }

    /// h :31-:32 `const char* get_extension() override { return ".txt";
    /// }` — the C override (the base returns "").
    pub fn get_extension(&self) -> &str {
        ".txt"
    }

    /// cc :42-:96 `void TextFormatter::write(FILE* fh, time_t)` — the
    /// per-tracker text report. Every emission routes through the landed
    /// log faces (module doc): the C `FILE* fh` rides as `fh: Phase`, the
    /// C `s_ctrlcon` static rides as `e: &mut LogEngine`. The C `time_t`
    /// param is unnamed (unused) and rides `_when: i64`.
    pub fn write(&mut self, e: &mut LogEngine, fh: Phase, _when: i64) {
        for i in 0..self.base.values.len() {
            let mut head = false; // cc :46 bool head = false (PER-SECTION)

            for j in 0..self.base.values[i].len() {
                match self.base.types[i][j] {
                    // cc :52-:59 case FT_PEG_COUNT — the head label fires
                    // only when !head && the count is nonzero (cc :53);
                    // LogCount (cc :58) is UNCONDITIONAL but skips zero.
                    FormatterType::FtPegCount => {
                        if let FormatterValue::Pc(pc) = self.base.values[i][j] {
                            // cc :53 if( !head && *values[i][j].pc != 0 )
                            if !head && *pc != 0 {
                                // cc :55 LogLabel(section_names[i].c_str(), fh)
                                log_label(e, &self.base.section_names[i], fh);
                                head = true; // cc :56
                            }
                            // cc :58 LogCount(field_names[i][j].c_str(),
                            //      *values[i][j].pc, fh) — unconditional
                            log_count(e, &self.base.field_names[i][j], *pc, fh);
                        }
                    }
                    // cc :61-:71 case FT_STRING — the label+value fire only
                    // for a NON-EMPTY string (cc :62 `if( *values[i][j].s )`).
                    FormatterType::FtString => {
                        if let FormatterValue::S(s) = self.base.values[i][j] {
                            // cc :62 the non-empty test (module doc)
                            if !s.is_empty() {
                                // cc :64 if( !head )
                                if !head {
                                    // cc :66 LogLabel(section_names[i].c_str(), fh)
                                    log_label(e, &self.base.section_names[i], fh);
                                    head = true; // cc :67
                                }
                                // cc :69 LogValue(field_names[i][j].c_str(),
                                //      values[i][j].s, fh)
                                log_value(e, &self.base.field_names[i][j], s, fh);
                            }
                        }
                    }
                    // cc :73-:91 case FT_IDX_PEG_COUNT — the vector face;
                    // zero PegCounts are SKIPPED (cc :78-:79), and each
                    // surviving element rides a "<field>.<k>" count.
                    FormatterType::FtIdxPegCount => {
                        if let FormatterValue::Ipc(ipc) = self.base.values[i][j] {
                            for (k, pc) in ipc.iter().enumerate() {
                                if *pc == 0 {
                                    continue; // cc :78-:79 if( !vals->at(k) ) continue
                                }

                                // cc :81-:85 if( !head ) LogLabel(...); head = true;
                                if !head {
                                    log_label(e, &self.base.section_names[i], fh);
                                    head = true; // cc :84
                                }
                                // cc :86-:88 std::ostringstream ss;
                                //      ss << field_names[i][j] << "." << k;
                                //      LogCount(ss.str().c_str(), vals->at(k), fh);
                                let field = format!("{}.{}", self.base.field_names[i][j], k);
                                log_count(e, &field, *pc, fh);
                            }
                        }
                    }
                }
            }
        }
        // cc :95 fflush(fh) — NO counterpart: the landed LogEngine emits
        // directly to an accumulated transcript (messages.rs emit); there
        // is no stdio buffer to flush (cited in the KD).
    }
}