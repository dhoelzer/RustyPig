# row 19j PLAN — the regex-offload pair (ground cc + h @ the snort3 ground)

## the row

- the pair: the regex-offload cc (332 L) + h (95 L) = the 427-line ledger
- the THIRTEENTH zero-gate control row: the TEST-family dialects ride ZERO posts
  on BOTH ground files — NO dialect post, NO tie arms, NO `gate.txt`, NO
  `gate_main.cc`, NO `witness_row.cc` (19d shipped one; THIS row forbids it)
- THE ONE MEASURED NUANCE: the cc rides EXACTLY-3 `#ifdef REG_TEST` PREPROCESSOR
  seats (`:57`, `:234`, `:318`) around the test-determinism `sync_mutex` /
  `sync_cond` scaffolding. These are NOT dialect macros — the plain build leaves
  them dark, so the plain-vs-ut object face stays VACUOUS (md5-identical). The
  19f precedent recorded `REG_TEST cc=0 h=0 seats=NONE` because `tag.cc` GENUINELY
  had ZERO; THIS row records the MEASURED 3 seats, NOT a blanket zero.
- the walked statics face: cc column-0 statics ZERO (the cc `static` WORD face is
  ALSO ZERO — the factory + worker are declared in the h, never a cc static);
  h column-0 statics ZERO, h static WORD face EXACTLY-2 (the `:46` `get_offloader`
  factory + the `:91` `worker` decl)
- the walked THREAD_LOCAL face: cc ZERO / h ZERO (the pair carries ZERO thread-
  local storage — the ts-less-donor-graft FACE2 is VACUOUS for THIS row)
- the walked daq face: cc ZERO / h ZERO (the cc is daq-free — the real-libdaq
  trio swap is a VACUOUS byte-identical face)
- the guard seats: h `#ifndef` :21 / `#define REGEX_OFFLOAD_H` :22 / `#endif` :94;
  cc `#if` seats `:21` (HAVE_CONFIG_H) + the THREE REG_TEST seats `:57/:234/:318`
- the CMake seats: `detection/CMakeLists.txt` cc :43 / h :44 — ADJACENT (the
  19e pair sat at :4/:20, NON-adjacent; the walk CONFIRMS the adjacency here)
- the md5 face: cc `56adc9db16c11c334522b8167ac47a42` / h
  `8f4253adfb7c7844ee3cd9f6f2a44b10`; the CMake md5
  `2e4be693735024fe80025f491cb3e0fc` (63 L)

## the three compile faces

1. **FACE1 bare-die (cc only)**: the bare donor tree (the pair cp'd in,
   `fp_detect.h` ABSENT) — the cc :36 include line dies `fatal error:
   fp_detect.h: No such file or directory` at `:36:10`. THE HEADER IS SELF-
   CONTAINED (only `<condition_variable>/<list>/<thread>` std heads + forward
   decls; NO `fp_detect.h` include), so the header probe is SILENT rc0 — the
   bare regime dies on the cc face ONLY, NOT the h. The walked faces: FACE1
   h-silent / FACE1 cc-die.
2. **FACE2 ts-less-donor-graft (VACUOUS)**: the full closure hull (140 donor +
   16 fresh heads + 2 pair = 158 non-`.o`) — the pair carries ZERO thread-local
   storage, so NO ts die seats anywhere. BOTH probe TUs compile SILENT rc0. The
   19f tag pair DIED 9 ts errors here (the `DAQ_PktHdr_t::ts` member); THIS row
   has NO ts seats, so the FACE2 face is VACUOUS. The brief's ts-die walk is
   recorded + FLAGGED as a measured zero.
3. **FACE3 real-libdaq swap (VACUOUS)**: the real trio cp'd from `/opt/data/libdaq`
   — the cc compiles SILENT rc0. The object md5 `4dce69bf199b8b476284ef7c35429400`
   (plain == ut, VACUOUS — ZERO dialect posts => the ut post is a 0-delta no-op;
   the cc is daq-free so the daq trio swap is ALSO byte-identical).

## the closure hull

- the donor face: 140 non-`.o` (the `ipheavy_harness` copy)
- the SIXTEEN fresh heads (the regex-offload pair's real include closure beyond
  the donor): `detection/regex_offload.cc`, `detection/regex_offload.h`,
  `detection/fp_detect.h`, `detection/ips_context.h`, `detection/detection_buf.h`,
  `framework/mpse.h`, `framework/mpse_batch.h`, `latency/packet_latency.h`,
  `latency/rule_latency.h`, `main/analyzer_command.h`,
  `managers/module_manager.h`, `profiler/memory_defs.h`,
  `profiler/memory_profiler_defs.h`, `profiler/profiler_defs.h`,
  `profiler/rule_profiler_defs.h`, `profiler/time_profiler_defs.h`,
  `search_engines/search_common.h`, `time/stopwatch.h`
- the closure face: 158 non-`.o` (140 + 16 + 2 pair); rc0 after 14 grafts

## the E9 dup-link face

- the plain + ut objects linked together FAIL rc=1 (as expected)
- the census: `multiple definition` EXACTLY-21 / `undefined reference` EXACTLY-53
- the byte face: 11,831 B (the 19e/19f values are for a DIFFERENT TU and must
  NOT be carried over)
- the E9 objects ride a SEPARATE concat (`E9MN`) from `MN` so the joined own
  token NEVER rides the object-name byte seats

## the vectors

- `vectors.txt` — the DEC deterministic TEXT-face transcript (10 lines: Q +
  D1..D8 + fin). NO compiled witness for THIS row (the 19d witness_row.cc is
  FORBIDDEN here — the vectors ARE the walked faces).
- `vectors_faceA.txt` — the FACE-A md5 + nm witness set (11 lines: Q + A1..A9
  + finA).
- the FIRST-RUN-SEED law: if the seed is ABSENT, generate it from the walked
  faces; on LATER runs cmp-refuse drift. The walk is DETERMINISTIC (no clock,
  no heap ptr, no randomness) + VERSION/path-independent.

## the tracked-set

- EXACTLY-7 tracked faces INCLUDING the PLAN face (the 19e shape):
  `.gitignore`, `build.sh`, `probe.cc`, `probe_faceA.cc`, `vectors.txt`,
  `vectors_faceA.txt`, `PLAN.md`
- THE THIRTEENTH ZERO-GATE CONTROL ROW: NO `gate.txt` EVER ships HERE (the walked
  census STAYS 33/9/25/1 — the controls walk it UNMOVED); NO `gate_main.cc`;
  NO `witness_row.cc`.

## the census tripwires

- `gates=33 legacy=9 lineages=25 tracked=1` (the UNMOVED control face)
- the object witness `4dce69bf199b8b476284ef7c35429400` (plain == ut VACUOUS)
- the nm faces: `_ZL` defined 8 / undef 0 / b 1 / d 2 / app-undef 19 (19/19
  plain vs ut, delta 0)
