# row 19i PLAN — the ips-context owner pair (ground cc + h @ the snort3 ground)

## the row

- the pair: the ips-context cc (339 L) + h (191 L) = the 530-line ledger
- the TWENTY-FIFTH row of the chapter-19 detection-option campaign, and the
  THIRD TEST-CARRYING row since the 19h context-switcher row: the cc rides
  EXACTLY-5 Catch2 TEST_CASEs (seats 187/228/244/266/291) + EXACTLY-2
  UNIT_TEST posts + EXACTLY-2 SECTIONs (:198/:207) + EXACTLY-55 CHECKs. The
  plain-vs-UT object md5 face is therefore NON-VACUOUS (the UT closure pulls
  the Catch framework in); the E9 dup-link face is the thin one (7,687 B /
  12 multidef / 26 undefref — the pair is a LEAF owner, so the dup-link wall
  is far smaller than the 19h switcher's 54,120 B); the app-undef wall walks
  25 (plain) vs 62 (UT).
- the OWN-OWNER model (the ONE-HOME edict): the 19h context-switcher carrier
  (context_switcher.rs) is the SWITCHER-SIDE SEAM — the per-flow chain, the
  id-counter, the analyzed-pkt counters. THIS row OWNS the IpsContext BODY
  itself (the field set, the context-data vector + ids_in_use, the
  post-callbacks, the link/unlink/abort splicing). The C's IpsContextData
  id-counter statics (get_ips_id / clear_ips_id) landed at 19h inside the
  switcher carrier; THIS row RE-EXPORTS them (ONE-HOME) — the twin's p09
  re-asserts the re-export face.
- NO gate.txt ships HERE — the walked gate census STAYS 33/9/25/1 UNMOVED (the
  19b gate row landed the 33/25 face IN-COMMIT; the controls walk it unmoved;
  the 19f zero-gate control set the EXACTLY-7 tracked-face contract this row
  mirrors). NO gate_main.cc; NO witness_row.cc (19d shipped one; THIS row
  forbids it — the vectors ARE the walked faces).
- the walked statics face: cc column-0 statics EXACTLY-2, seats `224,225` (the
  `post_val` + `test_post` UT helpers; the cc :182 `static int count` is
  INDENTED inside TestData and is NOT a col-0 seat); h column-0 statics ZERO,
  static WORD face 2 (seats :173/:177 — the buf_size + max_ips_id constants)
- the walked THREAD_LOCAL face: cc EXACTLY-0 / h EXACTLY-0 (THIS row carries NO
  thread-local seat — the 19h cc :43 global_context_num static does NOT ride here)
- the walked daq face: cc EXACTLY-1 (seat :58) / h EXACTLY-1 (the DAQ_PktHdr_t
  pkth member, h :58) — the pair DOES carry a DAQ dependency (unlike the 19h
  switcher pair, which was DAQ-free)
- the guard seats: h `#ifndef` :21 / `#define` :22 / `#endif` :191; cc `#if`
  seats `21,37,172` (the HAVE_CONFIG_H + the 2 UNIT_TEST posts)
- the CMake seats: `detection/CMakeLists.txt` cc :38 / h :6 — ADJACENT-STYLE
  (the head at :6, the source at :38; the walk CONFIRMS the 19f-style adjacent
  pair, the 19h pair sat at :15/:16)
- the md5 face: cc `6b141584caeab669e57ffbcdcf98eede` / h
  `c216e1a5a97e1b9f33c17597bbd84267`; the CMake md5
  `2e4be693735024fe80025f491cb3e0fc` (63 L)

## the three compile faces

1. **FACE1 bare-die**: the bare donor tree (the pair cp'd in, the framework/
   heads ABSENT) — the h :30 include line pulls detection_buf.h, which dies
   `fatal error: detection/detection_buf.h: No such file or directory` at
   `:30:10`. The ips-context types ride THOSE heads, NEVER the h standalone
   (the h is the field/API face; the heads are the closure). The probe.cc pins
   the die seat in the face1/ scope.
2. **FACE2 donor-graft**: the full closure hull (the iterative fresh-head walk
   cp's the plain fresh heads: detection_buf.h, framework/mpse.h,
   search_engines/search_common.h, framework/mpse_batch.h, fp_detect.h,
   profiler/profiler_defs.h, memory_defs.h, memory_profiler_defs.h,
   rule_profiler_defs.h, time/stopwatch.h, time_profiler_defs.h,
   ips_context_data.h, events/event_queue.h, events/sfeventq.h, then the
   GROUND detection/detection_engine.h — the donor's is STALE — no
   get_data/set_data) -> the PLAIN face reaches SILENT rc0. The 19h closure-walk
   outcome is NON-transferable (the per-TU closure-hull law).
3. **FACE3 real-libdaq**: the ut closure (the iterative fresh-head walk with
   -DUNIT_TEST + the authority's src/catch/snort_catch.h) -> the UT face
   reaches SILENT rc0; the object md5 face is NON-VACUOUS (plain != ut). The
   FACE3 real-libdaq recipe rides the libdaq api/src/streams/reassemble/
   detect includes.

## the object faces (the coldrun scope — CANONICAL)

- PLAIN: md5 `5d5002e7686d8132ea1bcab542a30186`, app-undef 25, `_ZL` 4. The
  plain object is the LEAF-owner face (the pair has NO chain dependency), so
  the app-undef wall is the small one.
- UT: app-undef 62, `Catch::` in undef 16, snort_test T-cases 5, plain != ut
  => NON-VACUOUS. The UT md5 is COMPILER-NONDETERMINISTIC across include-path
  recipes — NEVER seed it (the 19g PLAN law); seed only the UT COUNTS.
- E9 dup-link: g++ -std=c++17 -w .plain.o .plain.o -o .e9bin -> rc=1, 7,687 B,
  12 multiple definition, 26 undefined reference, no binary.

## the vectors

- `vectors.txt` (the DEC seed): the D1-D8 walked faces (the ground identity +
  the TEST-CARRYING dialect + the statics/THREAD_LOCAL/daq/CMake census).
  md5 `09ae2a2aef0ec3ba9d815034e45809fb`, 10 L, fin=PASS.
- `vectors_faceA.txt` (the fa-ce-A seed): the A1-A9 object-witness faces (the
  ground identity + the dialect census + the guard seats + the CMake seats +
  the object-witness md5/nm/E9 faces). md5
  `2900a0ad7c10dabc9b6d17ec4111b5f6`, 11 L, finA=PASS. A9 carries NO UT md5
  (the 19g PLAN law: "NEVER the UT md5") and pins `e9=7687B/12/26` from the
  coldrun recipe.

## the landing gate faces (the twin re-asserts)

- the landing: src/detection/ips-context.rs (the wc/md5 pinned by the twin
  WALK in p02 — the twin READS its own face from the disk).
- the mod.rs cascade face: POST-IN-ST-ALL 17 L (16 + ONE wir-ing li-ne; the
  si-x RED bi-nar-ies de-ng/detx/dtag/fpcs/fprd/o-tr-ee flip 16 -> 17 IN-COMMIT
  with the 19i lan-ding — the row-land-ing-cas-ca-de law).
- the ZERO-allow / ZERO-un-safe laws: the lan-ding car-ries ZE-R-O re-al #[al-low]
  at-tr-i-bu-tes + ZE-R-O re-al un-safe bloc-s (the un-safe wo-rd ri-des ON-L-Y as
  //! PRO-SE doc sea-ts). The twi-n re-com-pu-tes re-al_un-safe = grep -cw un-safe
  - grep -cE '//.*\bun-safe\b'.

## the harness dir token (the carrier law)

- the harness dir token rides PATHS by the carrier law (the dir token and the
  ground name are DIFFERENT by construction). The own joined dir token NEVER
  rides joined — the run-time concat clones the harness's split-MN law exactly.
  The twin's dir_tok() builds the token at run time so the twin file itself
  never carries the joined literal.
