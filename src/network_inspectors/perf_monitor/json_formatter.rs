//! json_formatter.{h,cc} port — the JSONFormatter subclass seat.
//! Ground: /opt/data/snort3-src/src/network_inspectors/perf_monitor/json_formatter.h
//! (47 L, md5 b3b7f9b07d60bc0b972145ab9b820edd) +
//! json_formatter.cc (192 L, md5 5c6ef0c242a9c0f565813af8a433255d)
//! @ fe29cbe7403a. Row 111.
//!
//! Fidelity notes:
//! - C `class JSONFormatter : public PerfFormatter` (h :26) rides the house
//!   NO-INHERITANCE composition law (the packet-tracer-module seat's `pub
//!   base: Module` precedent at its :368 face): the C base folds onto the
//!   landed row-109 `PerfFormatter` carrier. The C delegating ctor
//!   (h :29 `using PerfFormatter::PerfFormatter`) is STRUCTURALLY INERT —
//!   the only member the base declares is the private `tracker_name`, and
//!   the base `init_output`/`write` are non-pure virtuals the subclass
//!   overrides; nothing else is inherited (cited in the KD).
//! - C `std::ostringstream` (cc :38-:122) rides a `String` accumulator —
//!   the stream is a formatting face only; the single `fwrite` (cc :123)
//!   rides `write_all` + `flush` (cc :124 `fflush` — a File is unbuffered
//!   at the OS level; the flush is a verbatim face, no-op).
//! - C `fwrite("[", 1, 1, fh)` (cc :31) and `fwrite("]\n", 2, 1, fh)`
//!   (cc :131) ride `write_all` — same bytes.
//! - C `values[i][j].s` truth test (cc :70) — `FormatterValue::S(&'static
//!   str)` is non-null by construction, so the guard rides as the empty
//!   test, dead-branch preserved (cited in the KD).
//! - The `#ifdef CATCH_TEST_BUILD` block (cc :136-:192) is a TEST-ONLY
//!   seat; it rides as `#[cfg(test)]` content in the twin, NOT here — the
//!   ground guard is a build-time test flag, never shipped. The twin pins
//!   its cooked vector (cc :140-:141) VERBATIM.

use crate::network_inspectors::perf_monitor::perf_formatter::{
    FormatterType, FormatterValue, PerfFormatter,
};
use std::io::Write;

/// h :26-:44 `class JSONFormatter : public PerfFormatter` — the JSON
/// output formatter. The C base (h :26 `: public PerfFormatter`) folds
/// onto the landed row-109 `PerfFormatter` via the house composition law
/// (the packet-tracer-module seat's `pub base: Module` precedent).
#[derive(Debug)]
pub struct JsonFormatter {
    /// h :26 the composed C base — the delegating ctor (h :29) is
    /// structurally inert (module doc).
    pub base: PerfFormatter,
    /// h :42 `bool first_write = true` (C private; pub here for the
    /// twin seat — Rust has no private-from-sibling).
    pub first_write: bool,
    /// h :43 `bool initialized = false` (C private; pub here for the
    /// twin seat).
    pub initialized: bool,
}

impl JsonFormatter {
    /// h :29 `using PerfFormatter::PerfFormatter;` — the C delegating
    /// ctor is structurally inert; the Rust face constructs the base
    /// with the tracker name (the same value the C ctor would have
    /// copied into the private base member).
    pub fn new(tracker_name: &str) -> Self {
        JsonFormatter {
            base: PerfFormatter::new(tracker_name),
            first_write: true, // h :42
            initialized: false, // h :43
        }
    }

    /// h :31-:32 `const char* get_extension() override { return
    /// ".json"; }` — the C override.
    pub fn get_extension(&self) -> &str {
        ".json"
    }

    /// h :34-:35 `bool allow_append() override { return false; }` — the
    /// C override (the row-109 base returns true).
    pub fn allow_append(&self) -> bool {
        false
    }

    /// cc :29-:34 `void JSONFormatter::init_output(FILE* fh)` — writes
    /// the opening `[` and arms the two state faces.
    pub fn init_output(&mut self, out: Option<&mut std::fs::File>) {
        if let Some(fh) = out {
            let _ = fh.write_all(b"["); // cc :31 fwrite("[", 1, 1, fh)
            self.first_write = true; // cc :32
            self.initialized = true; // cc :33
        }
    }

    /// cc :36-:125 `void JSONFormatter::write(FILE* fh, time_t cur_time)`
    /// — the per-tracker JSON object: the comma-between-records guard
    /// (cc :40-:43), the `"timestamp"` face (cc :45), then the
    /// section/field emission (cc :47-:120). The C `head` flag (cc :49)
    /// is PER-SECTION (reset at the top of every outer iteration) and
    /// the C `vec_head` flag (cc :85) is PER-FIELD.
    pub fn write(&mut self, out: Option<&mut std::fs::File>, cur_time: i64) {
        let Some(fh) = out else { return };

        let mut ss = String::new(); // cc :38 std::ostringstream

        // cc :40-:43 — the comma BETWEEN records
        if self.first_write {
            self.first_write = false; // cc :41
        } else {
            ss.push(','); // cc :43 ss << ","
        }

        // cc :45 ss << "{\"timestamp\":" << cur_time
        ss.push_str("{\"timestamp\":");
        ss.push_str(&cur_time.to_string());

        for i in 0..self.base.values.len() {
            let mut head = false; // cc :49 bool head = false

            for j in 0..self.base.values[i].len() {
                match self.base.types[i][j] {
                    // cc :55-:67 case FT_PEG_COUNT — only NON-ZERO
                    // PegCounts ride (cc :56 `if( *...pc != 0 )`)
                    FormatterType::FtPegCount => {
                        // The nested if rides the literal C guard chain
                        // (cc :56-:57); the suppression is attached at the
                        // if face (row-108 posture, the literal guard chain).
                        #[allow(clippy::collapsible_if)]
                        if let FormatterValue::Pc(pc) = self.base.values[i][j] {
                            if *pc != 0 {
                                if !head {
                                    // cc :60 ss << ",\"" << section_names[i]
                                    //      << "\":{";
                                    ss.push_str(",\"");
                                    ss.push_str(&self.base.section_names[i]);
                                    ss.push_str("\":{");
                                    head = true; // cc :61
                                } else {
                                    ss.push(','); // cc :64
                                }
                                // cc :65 ss << "\"" << field_names[i][j]
                                //      << "\":" << *values[i][j].pc;
                                ss.push('"');
                                ss.push_str(&self.base.field_names[i][j]);
                                ss.push_str("\":");
                                ss.push_str(&pc.to_string());
                            }
                        }
                    }
                    // cc :69-:81 case FT_STRING — only NON-EMPTY strings
                    // ride (cc :70 `if( *values[i][j].s )`)
                    FormatterType::FtString => {
                        // Same literal-C-guard-chain posture as the peg arm.
                        #[allow(clippy::collapsible_if)]
                        if let FormatterValue::S(s) = self.base.values[i][j] {
                            if !s.is_empty() {
                                if !head {
                                    ss.push_str(",\"");
                                    ss.push_str(&self.base.section_names[i]);
                                    ss.push_str("\":{");
                                    head = true; // cc :75
                                } else {
                                    ss.push(','); // cc :78
                                }
                                // cc :79 ss << "\"" << field_names[i][j]
                                //      << "\":\"" << values[i][j].s << "\""
                                ss.push('"');
                                ss.push_str(&self.base.field_names[i][j]);
                                ss.push_str("\":\"");
                                ss.push_str(s);
                                ss.push('"');
                            }
                        }
                    }
                    // cc :83-:115 case FT_IDX_PEG_COUNT — the vector
                    // face; the C `vec_head` (cc :85) opens the nested
                    // object, zero PegCounts are SKIPPED (cc :90-:91)
                    FormatterType::FtIdxPegCount => {
                        if let FormatterValue::Ipc(ipc) = self.base.values[i][j] {
                            let mut vec_head = false; // cc :85

                            for (k, pc) in ipc.iter().enumerate() {
                                if *pc == 0 {
                                    continue; // cc :90-:91
                                }

                                if !vec_head {
                                    if !head {
                                        ss.push_str(",\"");
                                        ss.push_str(&self.base.section_names[i]);
                                        ss.push_str("\":{");
                                        head = true; // cc :98
                                    } else {
                                        ss.push(','); // cc :101
                                    }
                                    // cc :103 ss << "\"" << field_names[i][j]
                                    //      << "\":{";
                                    ss.push('"');
                                    ss.push_str(&self.base.field_names[i][j]);
                                    ss.push_str("\":{");
                                    vec_head = true; // cc :104
                                } else {
                                    ss.push(','); // cc :107
                                }
                                // cc :109 ss << "\"" << k << "\":"
                                //      << vals->at(k);
                                ss.push('"');
                                ss.push_str(&k.to_string());
                                ss.push_str("\":");
                                ss.push_str(&pc.to_string());
                            }
                            if vec_head {
                                ss.push('}'); // cc :111-:112
                            }
                        }
                    }
                }
            }
            if head {
                ss.push('}'); // cc :118-:119
            }
        }
        ss.push('}'); // cc :121
        let _ = fh.write_all(ss.as_bytes()); // cc :123 fwrite(out.c_str(), ...)
        let _ = fh.flush(); // cc :124 fflush(fh)
    }

    /// cc :127-:134 `void JSONFormatter::finalize_output(FILE* fh)` —
    /// writes the closing `]\n` iff the stream was initialized.
    pub fn finalize_output(&mut self, out: Option<&mut std::fs::File>) {
        if self.initialized {
            if let Some(fh) = out {
                let _ = fh.write_all(b"]\n"); // cc :131 fwrite("]\n", 2, 1, fh)
            }
            self.initialized = false; // cc :132 — the C reset rides
                                      // UNCONDITIONALLY (fwrite result
                                      // ignored in C; the Option face
                                      // mirrors that control flow)
        }
    }
}