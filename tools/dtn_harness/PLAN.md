# row 19m PLAN — the de-tec-t-trace pair (ground cc + h @ the snort3 ground)

## the row

- the pair: the de-tec-t-trace cc (203 L) + h (63 L) = the 266-line ledger
- the SIXTH zero-gate control row: the TEST-family dialects ride ZERO posts
  on BOTH ground files — NO dialect post, NO tie arms, NO `gate.txt`, NO
  `gate_main.cc`, NO `witness_row.cc` (19d shipped one; THIS row forbids it)
- THE-EMPTY-LADDER-NUANCE (the shipped arm): the real bodies ride
  `#ifdef DEBUG_MSGS` (cc :44-:191) and the shipped build posts ZERO
  DEBUG_MSGS, so the compiling arm is cc :193-:203 — the SEVEN empty stubs
  (`clear_trace_cursor_info` / `print_pkt_info` / `print_pattern` /
  `dump_buffer` / `node_eval_trace` / `ips_variables_trace` /
  `print_option_tree`). This is VACUOUS-BY-GUARD, NOT the 19l
  VACUOUS-BY-ABSENCE.
- THE-SYMMETRIC-NUANCE (the bare regime): BOTH probes die the SAME fatal at
  h :26:10 — the h :26 ``#include "framework/cursor.h"`` head is ABSENT from
  the bare tree, and the cc pulls the same h, so the HEADER probe dies TOO.
  The 19l bare regime was ASYMMETRIC (h SILENT / cc died at cc :43:10); THIS
  row's h is NOT self-contained.
- the walked statics face: cc column-0 statics EXACTLY-2 at `:46` `:47`
  (the `cursor_name` + `cursor_pos` THREAD_LOCAL seats — BOTH INSIDE the
  DEBUG_MSGS arm); h column-0 statics ZERO, h static WORD face ONE at `:35`
  (the `extern THREAD_LOCAL detection_trace` decl)
- the walked TLS face: cc TWO `THREAD_LOCAL` seats at `:46` `:47` / h ONE at
  `:35` — the cc seats ride ONLY the DEBUG_MSGS arm, so the SHIPPED object
  carries ZERO tls seat (the FACE2 cc probe is VACUOUS-BY-ABSENCE, the 19j ro
  precedent; the DEBUG_MSGS object is the THIRD face, carrying
  `_ZL11cursor_name` b / `_ZL10cursor_pos` d)
- the walked daq face: cc ZERO / h ZERO (BUT the trio swap is a CLOSURE
  REQUIREMENT: the donor `daq.h` stub's `DAQ_PktHdr_t` has NO `ts` member and
  the grafted `detection_options.h` :74 reads `ts = p.pkth->ts;`, so the
  closure STALLS until the three REAL libdaq heads ride in — from
  `/opt/data/libdaq/api/`, NOT the 19l template's `src/` face)
- the guard seats: h `#ifndef` :21 / `#define DETECT_TRACE_H` :22 / `#endif`
  :62; cc `#if` seats at `:21` (`#ifdef HAVE_CONFIG_H`), `:44` (`#ifdef
  DEBUG_MSGS` — the REAL-BODY gate), `:193` (`#else` — the shipped empty
  ladder), `:203` (`#endif`); the ut object face is VACUOUS-BY-GUARD
  byte-identical
- the CMake seats: `detection/CMakeLists.txt` cc :25 / h :26 — ADJACENT (the
  shared CMake md5 2e4be693735024fe80025f491cb3e0fc); `main/CMakeLists.txt`
  detect_trace count ZERO
- the object witness: plain == ut VACUOUS-BY-GUARD, object md5
  640b35bff2cd3c296b9eb25b1462ee07; nm census app-undef=0 _ZL-def=4
  _ZL-undef=0 b=0 d=1 (the empty ladder posts NO external calls); the
  DEBUG_MSGS face md5 b1cd7996d3bc5e3bb2fd51f75ccea0d3 app-undef=13 + the two
  tls seats; the E9 dup-link receipt rc=1
- the trace-sink contract: the row's computed message strings ride the
  fp_create.rs :1905-:1930 `TraceSink` / `set_trace_sink` / `trace_logf` law
  (the string lands COMPUTED and is HANDED to the sink, which DROPS it at the
  walked None-trace seat); the shipped-empty legs ride fp_detect.rs
  :1586-:1588 + detection_options.rs :1035-:1036 + :2663
- the landing face: `src/detection/dtn.rs` — the debug-trace owner TU; the
  mod.rs wiring rides 20 -> 21 (the [19m cascade flip]). THE-STEM-LAW: the
  stem is `dtn`, NOT `dtc` — `dtc` is already claimed by the 19f row's
  registered md5-locked vector marker
- the tracked set: EXACTLY-7 faces (.gitignore + build.sh + probe.cc +
  probe_faceA.cc + vectors.txt + vectors_faceA.txt + PLAN.md); NO gate.txt
  EVER (the walked gate census STAYS 33/9/25/1 UNMOVED)

## the law

ONE commit ONE push; the vectors*.txt are first-run registered seeds (NEVER
edited after); scratch ONLY under the absolute /opt/data/cache/scratch/
dtn_h19m/; the repo tree NEVER holds a run artifact. NO amend-after-push,
NO force EVER.