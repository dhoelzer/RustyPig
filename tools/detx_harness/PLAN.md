# row 19g PLAN — the extract pair (ground cc + h @ the snort3 ground)

## the row

- the pair: the extract cc (697 L) + h (85 L) = the 782-line ledger
- the THIRTEENTH row of the chapter-19 detection-option campaign, and the
  FIRST TEST-CARRYING row since the 19b gate row: the cc rides EXACTLY-5
  CppUTest TEST_CASEs (seats 383/402/431/479/615) + EXACTLY-2 UNIT_TEST posts
  + EXACTLY-32 SECTIONs. The plain-vs-UT object md5 face is therefore
  NON-VACUOUS (the UT closure pulls the Catch framework in); the E9 dup-link
  face is the fat one (86,501 B / 13 multidef / 562 undefref); the app-undef
  wall walks 5 (plain) vs 29 (UT).
- NO gate.txt ships HERE — the walked gate census STAYS 33/9/25/1 UNMOVED (the
  19b gate row landed the 33/25 face IN-COMMIT; the controls walk it unmoved;
  the 19f zero-gate control set the EXACTLY-7 tracked-face contract this row
  mirrors). NO gate_main.cc; NO witness_row.cc (19d shipped one; THIS row
  forbids it — the vectors ARE the walked faces).
- the walked statics face: cc column-0 statics EXACTLY-3, seats `45,46,47`
  (the 3 == the static WORD face — ZERO function-local statics); h column-0
  statics ZERO, static WORD face ZERO (the h is the pure-API face)
- the walked THREAD_LOCAL face: cc EXACTLY-2 (seats `46,47`); h ZERO
- the walked daq face: cc ZERO / h ZERO (the pair has NO DAQ dependency — the
  FACE2 ts-die regime that bites the 19f tag pair does NOT bite THIS pair)
- the guard seats: h `#ifndef` :20 / `#endif` :85; cc `#if` seats `22,36,255,371`
- the CMake seats: `detection/CMakeLists.txt` cc :29 / h :5 — NON-adjacent (the
  19e pair sat at :4/:20, NON-adjacent; the 19f pair sat at :57/:58, ADJACENT;
  the walk CONFIRMS the NON-adjacency here)
- the md5 face: cc `dc172df40c77fdc8930c08fb73bd3d20` / h
  `e65b910efc4bf40d4d1de2244b86e799`; the CMake md5
  `2e4be693735024fe80025f491cb3e0fc` (63 L)

## the three compile faces

1. **FACE1 bare-die**: the bare donor tree (the pair cp'd in, the framework/
   heads ABSENT) — the cc :28 include line pulls extract.h, whose :23 include
   dies `fatal error: framework/cursor.h: No such file or directory` at
   `:23:10`. The extract types (`Cursor`, the ips-option types, the util_cstring
   types) ride THOSE heads, NEVER extract.h (the h is the pure-API face).
2. **FACE2 donor-graft**: the full closure hull (the iterative fresh-head walk
   cp's 5 plain fresh heads: framework/cursor.h, framework/endianness.h,
   framework/ips_option.h, detection/rule_option_types.h, utils/snort_bounds.h)
   with the ts-less donor trio swapped back in — ALSO SILENT rc0 here, because
   the pair carries ZERO daq seats. THE WALKED TRUTH: the FACE2 regime that
   bites the 19f tag pair (the nine `ts` dice) does NOT bite THIS pair — the
   19g dialect is the TEST-CARRYING face, NOT the daq face. Recorded honestly.
3. **FACE3 real-libdaq swap**: the real trio cp'd from `/opt/data/libdaq/api` —
   the pair compiles SILENT rc0 (the clean compile face; the pair has no daq
   dependency, so the real-libdaq swap is the clean face, unlike the 19f tag
   pair's ts-die).

## the object-witness faces (the NON-vacuous delta)

- the plain object: md5 `c974e6448f3b7ad1fa0e7b90d691ee65`, app-undef 5,
  `_ZL`-def 7, Catch:: 0 (the plain closure pulls NO Catch seat)
- the UT object: app-undef 29, Catch:: 18, T-testcase syms 5 (the UT closure
  pulls the Catch framework + the 5 snort_test case installers). The UT object
  md5 is compiler-nondeterministic (as with the 19f tagcache pair) — the faces
  are pinned, NEVER the UT md5.
- the plain-vs-UT md5 delta is NON-VACUOUS (the TEST-CARRYING face) — the
  harness REFUSES on a vacuous (plain==ut) delta.

## the E9 dup-link face (the fat TEST-CARRYING closure)

- the plain + UT objects dup-linked: 86,501 B / 13 `multiple definition` /
  562 `undefined reference`. The fat byte count rides the UT closure's Catch
  framework pull-in (the 19f zero-gate pair's E9 was 8,555 B — the TEST-CARRYING
  closure is an order of magnitude fatter). Recorded honestly.

## the re-cite ledger (the re-cite law)

Every synthetic graft face above is EVIDENCE, NEVER ABI truth:
- the FACE1 bare-die receipt is the bare-donor-tree artifact (the framework/
  heads absent), NOT an SDK wall — the real SDK carries every head.
- the FACE2 silence is the donor-hull artifact (the pair has no daq seat), NOT
  a claim that the ts-less trio is ABI-identical to the real trio.
- the E9 dup-link byte count is the closure-hull artifact (the ipheavy donor +
  the fresh heads), NOT the real-SDK link face.
- the faces that DRIFT from the real SDK face are flagged here, face-by-face,
  honestly — NEVER silent.

## the landing face

- `src/detection/extract.rs` (the landing): all 13 ground public functions
  ported (GetVarByName → get_var_by_name, AddVarNameToList → add_var_name_to_list,
  ClearIpsOptionsVars → clear_ips_options_vars, GetVarValueByIndex →
  get_var_value_by_index, SetVarValueByIndex → set_var_value_by_index,
  set_byte_order, byte_extract, string_extract, set_cursor_bounds,
  data_extraction, extract_data, get_number_tailing_zeros_in_bitmask,
  num_bytes_in_bitmask) + the ByteData / Cursor structures + the THREAD_LOCAL
  state. ZERO real `#[allow]` attributes; ZERO bare `unsafe` blocks (the one
  'unsafe' word is the `//!` prose seat). The five cases' SEMANTICS ride the
  tests/d""etx_parity_test.rs twin (every ground REQUIRE/CHECK re-asserted
  against the Rust faces).
- `src/detection/mod.rs` 14 L → 15 L (the ONE new wiring line `pub mod extract;`).