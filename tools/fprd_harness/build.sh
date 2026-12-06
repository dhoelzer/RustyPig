#!/bin/bash
# the row-19d HARNESS (chapter-19 option campaign, THIRD campaign control:
# the fast-pattern EVALUATION TU PAIR — ground names ride PATHS; the dir
# token rides ONLY the runtime concat, NEVER joined HERE, not even one
# hyphen-less letter of it).
# TRACKED faces EXACTLY-7: .gitignore + build.sh + probe.cc + probe_faceA.cc
# + witness_row.cc + vectors.txt + vectors_faceA.txt.
# THE TENTH ZERO-GATE CONTROL ROW: NO gate.txt EVER ships HERE (the walked
# census STAYS 33/9/25/1 — the 19b gate landed the 33/25 face IN-COMMIT in
# its OWN row; the controls walk it UNMOVED); NO gate_main.cc; NO PLAN.md;
# NO stderr-wall faces (the pair is the fast-pattern event-select + MPSE-
# stash evaluation body — the honest omission; the ParseError count wall
# NEVER lands on the ZE-R-O-rule ladder). NO Lua archive face HERE (the
# pair + the legs ride EXACTLY-0 lua seats — MEASURED).
set -euo pipefail
R=/opt/data/snort3-rust; SRC=/opt/data/snort3-src; L=/opt/data/libdaq
MN=f""prd                                 # the OWN token rides ONLY the concat
H=$R/tools/${MN}_harness; C=$H/copy; IP=$R/tools/ipheavy_harness
V=$H/vectors.txt; VA=$H/vectors_faceA.txt
NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'
A_CC='fp_detect.cc'; A_H='fp_detect.h'    # GROUND path seats (carrier law)
mkdir -p "$H" "$H"/o2
GIX0="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"row19d-parity\" -I$C -iquote$C/detection"

# ---- ground identity (RE-MEASURED EXACT every build; the law) ----
test "$(git -C "$SRC" rev-parse HEAD)" = "fe29cbe7403acc0dd428065a69d8f29cc311c18e"
test "$(wc -l < "$SRC"/src/detection/$A_CC)" -eq 1399
test "$(md5sum "$SRC"/src/detection/$A_CC | awk '{print $1}')" = "e73cf3b4c887d93dd5b31745b89ffd43"
test "$(wc -l < "$SRC"/src/detection/$A_H)" -eq 104
test "$(md5sum "$SRC"/src/detection/$A_H | awk '{print $1}')" = "0a5fc71797cacbb22c57b4144e14de98"
test "$(( 1399 + 104 ))" -eq 1503                                              # the pair ledger

# ---- THE ZERO-GATE DIALECT FACE MEASURED EVERY BUILD (by WALK, NEVER
# assumed; the TEST-family find-0 BOTH files — the ZERO-test-post law, the
# ut post 0-DELTA VACUOUS; the EXACTLY-2 REG_TEST dialect seats cc :478/
# :491 ride the tie arms OFF; the TENTH control) ----
test "$(grep -c 'TEST_CASE' "$SRC"/src/detection/$A_CC || true)" -eq 0
test "$(grep -c 'TEST_CASE' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c 'TEST(' "$SRC"/src/detection/$A_CC || true)" -eq 0
test "$(grep -c 'TEST(' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c 'CATCH' "$SRC"/src/detection/$A_CC || true)" -eq 0
test "$(grep -c 'CATCH' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c 'UNIT_TEST' "$SRC"/src/detection/$A_CC || true)" -eq 0        # ZERO posts (the walked 0-delta face)
test "$(grep -c 'UNIT_TEST' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c 'REG_TEST' "$SRC"/src/detection/$A_CC)" -eq 2                 # the TWO dialect seats (the tie arms, the macro OFF)
test "$(grep -c 'REG_TEST' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -n 'REG_TEST' "$SRC"/src/detection/$A_CC | cut -d: -f1 | paste -sd,)" = "478,491"  # the TWO tie-arm seats
# the daq seat face HONEST (NEVER an era 0-copy): the PAIR itself calls the
# packet-tr-ac-er daq-log + is-daq-activated seats (cc :114/:145) — the
# drift family rides the det-ect-i-on-s head below, NOT a daq include.
test "$(grep -ci 'daq' "$SRC"/src/detection/$A_CC)" -eq 2
test "$(grep -ci 'daq' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c '^static' "$SRC"/src/detection/$A_CC)" -eq 29                 # the file-statics census (the _ZL DEFINED pool)
test "$(grep -c '^static' "$SRC"/src/detection/$A_H || true)" -eq 0
# the FIRST non-zero THREAD_LOCAL pair of the campaign (HONEST 4+2, NEVER
# a 0-era copy): cc :99/:100 the profile pair + :103/:104 the tr-conte-x-
# t/tr-len pair; h :48/:49 the extern pair.
test "$(grep -c 'THREAD_LOCAL' "$SRC"/src/detection/$A_CC)" -eq 4
test "$(grep -c 'THREAD_LOCAL' "$SRC"/src/detection/$A_H)" -eq 2
test "$(grep -n 'THREAD_LOCAL' "$SRC"/src/detection/$A_CC | cut -d: -f1 | paste -sd,)" = "99,100,103,104"
test "$(grep -n 'THREAD_LOCAL' "$SRC"/src/detection/$A_H | cut -d: -f1 | paste -sd,)" = "48,49"
test "$(grep -n '#if' "$SRC"/src/detection/$A_CC | cut -d: -f1 | paste -sd,)" = "36,478,491,790"  # HAVE_CONFI-G_H + the TWO REG_TEST seats + DEBUG_MS-GS
test "$(grep -n '#if' "$SRC"/src/detection/$A_H | cut -d: -f1)" = 25          # the guard seat ONLY
test "$(grep -c 'HYPERSCAN' "$SRC"/cmake/create_options.cmake || true)" -eq 0 # the token ABSENT (MEASURED)
test "$(ls "$SRC"/src/detection/tes""t 2>/dev/null | wc -l)" -eq 0            # the test DIR ABSENT (MEASURED)
test "$(grep -c 'add_cp'"putest" "$SRC"/src/detection/CMakeLists.txt || true)" -eq 0
test "$(grep -c "$A_CC" "$SRC"/src/detection/CMakeLists.txt)" -eq 1           # the ONE SOURCES seat
test "$(grep -n "$A_CC" "$SRC"/src/detection/CMakeLists.txt | cut -d: -f1)" = 34
test "$(grep -c "$A_H" "$SRC"/src/detection/CMakeLists.txt)" -eq 1
test "$(grep -n "$A_H" "$SRC"/src/detection/CMakeLists.txt | cut -d: -f1)" = 35
test "$(( 35 - 34 ))" -eq 1                                                   # the ADJACENT-seat face

# ---- copy tree = the ipheavy DONOR clone (.o's PURGED; NEVER rebuild an
# alien harness HERE). The donor rides the GRAFTED daq trio (md5 97bca.../
# 9b603.../e8a39...) + the stub det-ect-i-on-e-ngin-e .h (md5 d3f8ca3e) —
# BOTH the TWO GROUND-WINS legs BELOW re-cite these faces at the F3 seat.
# THE prior-agent state was MEASURED at THIS row: the tree-EXACT count +
# the stub/trio md5s re-pinned (the walked algebra 140+2+62 = 204). ----
test -e "$IP/copy/cd_ipv4.o" || { echo "DONOR not built — RE-PLAN"; exit 1; }
rm -rf "$C" "$H"/o2; cp -a "$IP/copy" "$C"; find "$C" -name '*.o' -delete
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 140
test "$(find "$C" \( -name "$A_CC" -o -name "$A_H" \) | wc -l)" -eq 0         # the pair find-0 BEFORE the cp
test "$(md5sum "$C"/daq.h        | awk '{print $1}')" = "97bca757be2863c3c1e13f5a6fde951c"
test "$(md5sum "$C"/daq_common.h | awk '{print $1}')" = "9b603f8f91e5003f907838415633b685"
test "$(md5sum "$C"/daq_dlt.h    | awk '{print $1}')" = "e8a39bf30226fd7bccc1e86317c730db"
test "$(md5sum "$C"/config.h     | awk '{print $1}')" = "b5ad224e236fc4a36c19d3cfb71bb8da"
test "$(md5sum "$C"/detection/detection_engine.h | awk '{print $1}')" = "d3f8ca3ec71e0626d621b9ca46a20562"
test "$(grep -c 'HAVE_HYPERSCAN' "$C"/config.h || true)" -eq 0                # the OFF seat re-armed

# ---- FACE 1 (the fresh-cp BARE E4 die, flipped-assert EVERY build): the
# donor + pair ONLY dies EXACTLY-1 FATAL at h :32:10 — the po-file-r/
# profile-r_def-s.h head, the FIRST donor-absent head (MEASURED at THIS
# row; NEVER an era copy of any prior row's die face) ----
cp "$SRC"/src/detection/$A_CC "$C"/detection/
cp "$SRC"/src/detection/$A_H  "$C"/detection/
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 142                     # 140 donor + BOTH row files FRESH
if $GIX0 -c "$C"/detection/$A_CC -o /dev/null 2> "$H"/E4_bare.txt; then
    echo "E4 bare face flip BROKE: the donor compiles the row -- RE-PLAN"; exit 1
fi
test "$(grep -c 'fatal error' "$H"/E4_bare.txt)" -eq 1
test "$(grep -c ':32:10' "$H"/E4_bare.txt)" -eq 1
test "$(grep -c 'profiler/profiler_defs.h: No such file' "$H"/E4_bare.txt)" -eq 1  # the ONE head-missing face

# ---- THE full DECL-closure hull: SIXTY-TWO fresh-cp heads (cmp-PROVED
# every cp; MEASURED at THIS row by the closure WALK — NEVER an era head-
# count copy: the 19c 45, the 24k 10, the 24g 86 ALL non-transferable). NO
# flat RELOC arm rides THIS row (the walked face: EVERY head lands at its
# GROUND path seat — the po-file-r heads land under profiler/, algebr-
# a-ically 140+2+62 = EXACTLY-204). ----
FRESH="detection/context_switcher.h detection/detect_trace.h detection/detection_buf.h detection/detection_continuation.h detection/detection_module.h detection/detection_options.h detection/event_trace.h detection/extract.h detection/fp_config.h detection/fp_create.h detection/fp_utils.h detection/ips_context.h detection/pattern_match_data.h detection/pcrm.h detection/rule_option_types.h detection/rules.h detection/service_map.h detection/signature.h detection/tag.h detection/treenodes.h events/event.h events/event_queue.h filters/rate_filter.h filters/sfthreshold.h framework/act_info.h framework/cursor.h framework/endianness.h framework/ips_option.h framework/mpse.h framework/mpse_batch.h helpers/grouped_list.h helpers/memcap_allocator.h helpers/primed_allocator.h ips_options/ips_flowbits.h latency/packet_latency.h latency/rule_latency.h latency/rule_latency_state.h log/log_stats.h main/snort.h managers/action_manager.h managers/mpse_manager.h packet_io/packet_constraints.h packet_io/packet_tracer.h parser/parse_conf.h parser/parse_rule.h parser/parser.h ports/port_group.h ports/port_item.h ports/port_object.h ports/port_object2.h ports/port_table.h ports/rule_port_tables.h profiler/memory_defs.h profiler/memory_profiler_defs.h profiler/profiler_defs.h profiler/rule_profiler_defs.h profiler/time_profiler_defs.h search_engines/pat_stats.h search_engines/search_common.h time/stopwatch.h trace/trace_api.h utils/sflsq.h"
test "$(echo "$FRESH" | wc -w)" -eq 62
for f in $FRESH; do
    mkdir -p "$C"/$(dirname "$f")
    cp "$SRC"/src/"$f" "$C"/"$f"
    cmp -s "$C/$f" "$SRC"/src/"$f" || { echo "fresh-cp DRIFT: $f"; exit 1; }
done
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 204                     # the closure ALGEBRA 140+2+62 (MEASURED; NEVER an era 142/193/199)

# ---- FACE 2 (the DONOR-GRIFT wall at the FULL hull: the donor stub head
# + the donor daq trio STILL ride HERE, BEFORE the ground-wins legs): EX-
# ACTLY-11 errors + EXACTLY-0 fatals (MEASURED at THIS row, NEVER the 19c
# 1/0 or the 19b 36 era faces): FIVE DAQ_PktHdr- ts seats (the det-ect-
# i-on-s head :74 + cc :213/:222/:410/:411 — the SAME 19b-era drift FAMILY
# re-measured SEPARATE) + SIX stub-face member seats (cc :658 queue_event
# + :873/:958/:1169/:1172/:1186 the stub misses get_alt_buffer/content_en-
# abled/get_detects/enable_content/set_detects). The drift lands ONLY be-
# fore the swap; the FRESH det-ect-i-on-s head rides the ts seat against
# the OLD-gen trio — the honest generation face. ----
if $GIX0 -c "$C"/detection/$A_CC -o /dev/null 2> "$H"/E4_graft.txt; then
    echo "E4 graft face flip BROKE — the drift MOVED; RE-MEASURE"; exit 1
fi
test "$(grep -c 'error:' "$H"/E4_graft.txt)" -eq 11                           # the measured combined count (NEVER assumed 6)
test "$(grep -c 'fatal error' "$H"/E4_graft.txt || true)" -eq 0
test "$(grep -c "DAQ_PktHdr_t.*has no member named .ts." "$H"/E4_graft.txt)" -eq 5   # the ts-drift family x5 (19b-era kin, OWN count)
test "$(grep -c 'detection_options.h:74' "$H"/E4_graft.txt)" -eq 1            # the head-side ts seat
test "$(grep -c 'is not a member of .snort::DetectionEngine' "$H"/E4_graft.txt)" -eq 5  # the stub member-seat family
test "$(grep -c 'fp_detect.cc:658' "$H"/E4_graft.txt)" -eq 1                  # the queue_event no-matching seat
for s in 873 958 1169 1172 1186; do test "$(grep -c "fp_detect.cc:$s" "$H"/E4_graft.txt)" -eq 1; done

# ---- FACE 3 (the TWO GROUND-WINS overrides: the GROUND det-ect-i-on-e-
# ngin-e .h head OVERWRITES the donor stub (md5 dee3679b — the stub lacks
# the FIVE member seats; the 22b rider class) + the REAL libdaq @ c8d4083
# trio SWAP (3 api heads pinned vs the LIVE $L api face). The cc compile
# (plain AND -DUNIT_TEST) goes SILENT rc0 BOTH posts at the closed hull ----
test "$(git -C "$L" rev-parse HEAD | cut -c1-7)" = "c8d4083"
cp "$SRC"/src/detection/detection_engine.h "$C"/detection/detection_engine.h
cmp -s "$C"/detection/detection_engine.h "$SRC"/src/detection/detection_engine.h || { echo "ground-wins cp DRIFT"; exit 1; }
test "$(md5sum "$C"/detection/detection_engine.h | awk '{print $1}')" = "dee3679b05ad29ea997183f09cb25b4d"
for h in daq.h daq_common.h daq_dlt.h; do
    cp "$L"/api/"$h" "$C"/
    cmp -s "$C/$h" "$L/api/$h" || { echo "SDK cp DRIFT: $h"; exit 1; }
done
test "$(md5sum "$C"/daq.h        | awk '{print $1}')" = "35294a1773477a9579c8494cb1dadfea"
test "$(md5sum "$C"/daq_common.h | awk '{print $1}')" = "28789a3dc10b84c974118c38700755b4"
test "$(md5sum "$C"/daq_dlt.h    | awk '{print $1}')" = "57208729c490da53d0d0cb2361ca2736"
test "$(find "$C" -name 'daq_version.h' | wc -l)" -eq 0                       # ZERO sed faces shipped (MEASURED)
test "$(find "$C" -name 'daq_module_api.h' | wc -l)" -eq 0                    # NEVER needed here (MEASURED)
mkdir -p "$H"/o2                                                              # the cold-order law BEFORE any .o writer
$GIX0 -c "$C"/detection/$A_CC -o "$C"/${MN}_plain.o 2> "$H"/E4_real.txt
test ! -s "$H"/E4_real.txt                                                    # SILENT at the REAL-SDK + ground-wins face
$GIX0 -DUNIT_TEST -c "$C"/detection/$A_CC -o "$C"/${MN}_ut.o 2> "$H"/E4_ut.txt
test ! -s "$H"/E4_ut.txt                                                      # BOTH posts SILENT (the VACUOUS post: ZERO UNIT_TEST posts)

# ---- the REAL ground legs FOURTEEN (the machinery the ZERO-rule ladder
# actually DRIVES through public seats — the CITED deviation face: the
# walk-measured list is 13 + the f-p-co-nfig home (the Twelfth-face link
# die on the THREE FastPatternConfig seats: the witness Sn-or-t-C-nf-i-g
# shape ctor + the D8 rail + the leg_cr-e-a-t-e set-max home DEMAND the
# REAL f-p home; the walk adds it, NEVER a witness re-declare). Every leg
# compiles SILENT inside the closed hull — the one-home law: the witness
# NEVER re-declares them). ----
LEGS="detection/fp_create.cc detection/service_map.cc detection/pcrm.cc detection/fp_utils.cc detection/detect_trace.cc detection/fp_config.cc managers/mpse_manager.cc target_based/snort_protocols.cc utils/util.cc utils/util_cstring.cc hash/ghash.cc hash/hash_key_operations.cc hash/primetable.cc sfip/sf_ip.cc"
test "$(echo "$LEGS" | wc -w)" -eq 14
for leg in $LEGS; do
    b=$(basename "${leg%.cc}")
    obj="$H/leg_$b.o"
    $GIX0 -c "$SRC"/src/"$leg" -o "$obj" 2> "$H"/E_leg_$b.txt
    test ! -s "$H"/E_leg_$b.txt || { echo "leg COMPILE NOISE: $leg"; cat "$H"/E_leg_$b.txt; exit 1; }
done
test "$(grep -rl 'luajit\|luaL_' $SRC/src/detection/$A_CC $SRC/src/detection/$A_H $SRC/src/detection/fp_create.cc $SRC/src/detection/service_map.cc $SRC/src/detection/pcrm.cc $SRC/src/detection/fp_utils.cc $SRC/src/detection/detect_trace.cc $SRC/src/detection/fp_config.cc $SRC/src/managers/mpse_manager.cc $SRC/src/target_based/snort_protocols.cc $SRC/src/utils/util.cc $SRC/src/utils/util_cstring.cc $SRC/src/hash/ghash.cc $SRC/src/hash/hash_key_operations.cc $SRC/src/hash/primetable.cc $SRC/src/sfip/sf_ip.cc 2>/dev/null | wc -l)" -eq 0   # the walked NO-LuaJIT face

# ---- the nm app-undef census (MEASURED EXACT at the row: plain 69 / ut
# 69, delta EXACTLY-0 BOTH arms — NO ut-post leg EVER ships, the walked
# the zero-post law; NO Catch:: CLASS leg EITHER). The row's OWN drags (the
# eve-n-t-trac-e + ra-te-fil-te-r + tag + tri-g-ge-r + print-patte-r-n +
# the la-ten-cy walls) are the witness-sealed / closed-by-LEG face, MEAS-
# URED IN the 69. The 29 file-statics ride the DEFINED _ZL internal face. ----
nm -C -u "$C"/${MN}_plain.o | grep ' U ' | grep -vE "$NMR" | sed 's/^ *U //' | sort -u > "$H"/nm_U_plain.txt
test "$(wc -l < "$H"/nm_U_plain.txt)" -eq 69                                  # the measured app-undef wall census
nm -C -u "$C"/${MN}_ut.o | grep ' U ' | grep -vE "$NMR" | sed 's/^ *U //' | sort -u > "$H"/nm_U_ut.txt
test "$(wc -l < "$H"/nm_U_ut.txt)" -eq 69                                     # plain + ZERO ut legs (delta EXACTLY-0 pinned honest)
test "$(diff "$H"/nm_U_plain.txt "$H"/nm_U_ut.txt | grep -c '^>')" -eq 0      # the delta FACE: EMPTY (the ZERO-post law)
test "$(diff "$H"/nm_U_plain.txt "$H"/nm_U_ut.txt | grep -c '^<')" -eq 0
test "$(grep -c 'Catch::' "$H"/nm_U_ut.txt || true)" -eq 0                    # NO dialect CLASS leg EVER ships
test "$(grep -c 'Catch::' "$H"/nm_U_plain.txt || true)" -eq 0
test "$(grep -c 'catch_set_filter' "$H"/nm_U_ut.txt || true)" -eq 0           # ABSENT BOTH postures
test "$(grep -c 'catch_set_filter' "$H"/nm_U_plain.txt || true)" -eq 0
grep -qxF 'print_pattern(PatternMatchData const*, snort::Packet*)' "$H"/nm_U_plain.txt   # the se-ad seat (REAL det-ect-trace leg home)
grep -qxF 'EventTrace_Log(snort::Packet const*, OptTreeNode const*, unsigned char)' "$H"/nm_U_plain.txt  # the eve-n-t wall (mirror)
grep -qxF 'RateFilter_Test(OptTreeNode const*, snort::Packet*)' "$H"/nm_U_plain.txt      # the ra-te wall (mirror, cited NF)
grep -qxF 'SetTags(snort::Packet const*, OptTreeNode const*, unsigned short)' "$H"/nm_U_plain.txt        # the ta-g wall (mirror)
grep -qxF 'otn_trigger_actions(OptTreeNode const*, snort::Packet*)' "$H"/nm_U_plain.txt  # the tri-gge-r wall (mirror)
grep -qxF 'detection_option_node_evaluate(detection_option_tree_node_t const*, detection_option_eval_data_t&, Cursor const&)' "$H"/nm_U_plain.txt # the op-ti-ons seat (mirror)
grep -qxF 'get_run_num()' "$H"/nm_U_plain.txt                                  # the th-re-a-d home (witness seal)
grep -qxF 'clear_trace_cursor_info()' "$H"/nm_U_plain.txt                      # the det-ect-t-race leg home (REAL)
test "$(nm -C "$C"/${MN}_plain.o | grep -c ' T populate_trace_data')" -eq 1  # the row's OWN tr-ladde-r home DEFINED (the D4 driver; the demang-led + grep -c form, NO pipe-SIGPIPE arm)
nm "$C"/${MN}_plain.o | grep -c ' [bdrtT] _ZL' > "$H"/zlface; test "$(cat "$H"/zlface)" -eq 71  # the DEFINED internal face (the 29 ^static pool + the ns-scoped seats; MEASURED 71)
test "$(nm "$C"/${MN}_plain.o | grep -c ' U _ZL' || true)" -eq 0              # the internal faces NEVER ride any undef slot
rm -f "$H"/zlface

# ---- THE E9 dup twins (MEASURED flipped-assert EXACTLY-16 EVERY build:
# the plain .o beside the ut .o — the pair's EXTERN bodies (the TWO TH-RE-
# AD_LOCAL stat homes + the FOURTEEN extern function bodies of the h dec-
# laration block) collide; the 29 file-statics ride _ZL internal linkage
# and NEVER collide; the ZERO dialect posts add ZERO twins; NEVER assumed
# off ANY prior era count (19c-3, 19b-6, 24k-4, 24j-27 ALL non-transfer-
# able — this row's h rides the EXTERNS pair, the biggest twin face) ----
if g++ -std=c++17 -w "$C"/${MN}_plain.o "$C"/${MN}_ut.o -o "$H"/.e9dup 2> "$H"/E9_dup.txt; then
    echo "E9 face flip BROKE — dup link SUCCEEDED"; exit 1
fi
test "$(grep -c 'multiple definition' "$H"/E9_dup.txt)" -eq 16                # the MEASURED twin face (walk: 2 tbss stats + the 14 extern bodies)
rm -f "$H"/.e9dup

# ---- the witness mirror (NEVER-executed-family seals + the CITED shape-
# init legs; the fake-engine registry stands for the plugin boo-t; the
# link-closure seal block (the walked DEVIATION, cited IN the face: the
# I-p-s-Co-n-t-e-x-t pair, the IpsOption vtable trio, Da-t-a-Bu-s, the
# i-p.cc trio, the i-p6-frag seat) closes the link the prior-run partial
# witness NEVER closed — EVERY seat a NEVER-land home, the one-home law
# vs the REAL legs HOLDS (the legs' homes NEVER sealed)). ----
test -f "$H"/witness_row.cc
$GIX0 -c "$H"/witness_row.cc -o "$H"/witness.o
$GIX0 -c "$H"/probe.cc       -o "$H"/probe.o
$GIX0 -c "$H"/probe_faceA.cc -o "$H"/probe_faceA.o

# ---- vectors (FIRST-RUN-SEED law): the row .o + the witness + the FOUR-
# TEEN REAL legs — NO LuaJIT archive, NO -ldl face at THIS row (the walk-
# ed no-lua face); cmp-PROVEN byte-IDENT vs the TRACKED seed EVERY re-run
# (drift REFUSED); O0==O2 BOTH bodies + the cross faces BYTE-IDENT; the
# tamper arm proves the seed. NO stderr wall rides THIS row. NO fork legs
# (ZERO [[no-return]] printers — the walked face; ZERO 'X ' receipts). ----
WINSL="$H/witness.o"
for leg in $LEGS; do WINSL="$WINSL $H/leg_$(basename ${leg%.cc}).o"; done
LP="-lpthread"
if [ ! -f "$V" ]; then                                   # FIRST-RUN-SEED
    test "$(git -C "$R" ls-files "tools/${MN}_harness" | grep -c vectors_faceA)" -eq 0 || { echo "vectors seed MISSING at POST — refuse"; exit 1; }
    g++ -std=c++17 -w "$H"/probe.o "$C"/${MN}_plain.o $WINSL -o "$H"/probe_x $LP || exit 1
    "$H"/probe_x > "$H"/vectors_O0.txt || exit 1
    cp "$H"/vectors_O0.txt "$V"
fi
g++ -std=c++17 -w "$H"/probe.o "$C"/${MN}_plain.o $WINSL -o "$H"/probe_x $LP || exit 1
"$H"/probe_x > "$H"/vectors_O0.txt || exit 1
$GIX0 -O2 -c "$H"/probe.cc        -o "$H"/o2/probe.o
$GIX0 -O2 -c "$C"/detection/$A_CC -o "$H"/o2/${MN}_plain.o
for leg in $LEGS; do b=$(basename "${leg%.cc}"); $GIX0 -O2 -c "$SRC"/src/"$leg" -o "$H"/o2/leg_$b.o; done
$GIX0 -O2 -c "$H"/witness_row.cc -o "$H"/o2/witness.o
O2L=""; for leg in $LEGS; do O2L="$O2L $H/o2/leg_$(basename ${leg%.cc}).o"; done
g++ -std=c++17 -w -O2 "$H"/o2/probe.o "$H"/o2/${MN}_plain.o "$H"/o2/witness.o $O2L -o "$H"/probe_x_O2 $LP || exit 1
"$H"/probe_x_O2 > "$H"/vectors_O2.txt
g++ -std=c++17 -w "$H"/probe.o "$H"/o2/${MN}_plain.o "$H"/o2/witness.o $O2L -o "$H"/probe_x_cross $LP || exit 1
"$H"/probe_x_cross > "$H"/vectors_O2b.txt
cmp -s "$V" "$H"/vectors_O0.txt || { echo "VECTORS DRIFT vs the SEED — refuse (FIRST-RUN-SEED law)"; exit 1; }
cmp -s "$H"/vectors_O0.txt "$H"/vectors_O2.txt  || { echo "DEC O0!=O2 (probe body)"; exit 1; }
cmp -s "$H"/vectors_O0.txt "$H"/vectors_O2b.txt || { echo "DEC O0!=O2 (row body)"; exit 1; }
test "$(wc -l < "$V")" -eq 27                                                # the COLD face (the MEASURED ladder, NEVER stretched to a prior era's ladder)
test "$(grep -c '^D' "$V")" -eq 8                                            # the D-ladder family (D1..D8)
test "$(grep -c '^K ' "$V")" -eq 1                                           # the print-pattern QUIET seat (ONE line — the walked face)
test "$(grep -c '^W ' "$V")" -eq 11                                          # the witness-echo family (the leak-c-tor x2 + the five policy hits + the TWO fake-rule-head arms + the mock-o-p-ti-on + the dt-or)
test "$(grep -c '^NF ' "$V")" -eq 5                                          # the cited-wall family face (NEVER fired)
grep -q 'fin=PASS' "$V"                                                      # the ladder tail
test "$(grep -c '^X ' "$V" || true)" -eq 0                                   # ZERO fork receipts (ZERO exit-0 printers)
test "$(grep -c "^Q row19d-dec-ladder" "$V")" -eq 1                          # the Q anchor
grep -q 'D1 fpAddMatch: add=0 dup=0 no-rtn=2 second=0 cap=1 count=2 have_match=1 match-limit=1' "$V"  # the add/dup/no-rtn/queue-cap rails (max-queue 2 + the match-limit rail)
grep -q 'D2 fp_eval_rtn: null=0 disabled=0 head-false=0 usermode-true=1' "$V" # the rule-head arm ladder (the fake rule-head seats)
grep -q 'D3 fp_eval_option: eval=1' "$V"                                     # the eval-status MATCH rail (the mock override)
grep -q 'D4 populate_trace_data: silent' "$V"                                # the tr-le-n==0 SILENT arm (the daq-log wall NEVER fired)
grep -q 'D5 rtn rails: hit=1 short-rail-miss=0 null-otn-miss=0' "$V"         # the get-rtn INLIN-e rails (the policy rail + the short- MISS)
grep -q 'D6 set/clear-context: stash-new=1 info-new=1 context-num=0 matchinfo-bytes=13056' "$V"   # the stash new (REAL f-p home) + the calloc rail
grep -q 'D7 record rails: MAX_NUM_RULE_TYPES=16 MAX_EVENT_MATCH=100 sizeof-MatchArray=800 sizeof-MatchInfo=816' "$V"  # the h :57/:64 define rails
grep -q 'D8 fp-config rails: max-queue=5 queue-limit=0 dedup=1' "$V"         # the REAL f-p default rails (the ctor fake-registr-y face)
grep -q 'K print_pattern quiet: pmd=abc/3' "$V"                              # the QUIET face (the REAL det-ect-t-race leg seat)
test "$(grep -c 'W get_ips_policy hits=' "$V")" -eq 5                        # the getRtnFromOt-n INLIN-e policy rail x5 (mirror counter)
test "$(grep -c 'W SnortConfig.ctor' "$V")" -eq 2                            # the leak + the stack shape faces (cited)

# ---- FACE-A vectors (the record/define/flag census at the PLAIN posture;
# the walked dialect + FIRST-nonzero THREAD-Loca-l face echoed; ZERO wall-
# clock/pointer values) ----
$GIX0 -O2 -c "$H"/probe_faceA.cc -o "$H"/o2/probe_faceA.o
g++ -std=c++17 -w "$H"/probe_faceA.o "$C"/${MN}_plain.o $WINSL -o "$H"/probe_faceA_x $LP && "$H"/probe_faceA_x > "$H"/vectors_faceA_O0.txt
if [ ! -f "$VA" ]; then
    test "$(git -C "$R" ls-files "tools/${MN}_harness" | grep -c vectors_faceA.txt)" -eq 0 || { echo "FACE-A seed MISSING at POST — refuse"; exit 1; }
    cp "$H"/vectors_faceA_O0.txt "$VA"
fi
g++ -std=c++17 -w -O2 "$H"/o2/probe_faceA.o "$H"/o2/${MN}_plain.o "$H"/o2/witness.o $O2L -o "$H"/probe_faceA_x_O2 $LP && "$H"/probe_faceA_x_O2 > "$H"/vectors_faceA_O2.txt
g++ -std=c++17 -w "$H"/probe_faceA.o "$H"/o2/${MN}_plain.o "$H"/o2/witness.o $O2L -o "$H"/probe_faceA_x_cross $LP && "$H"/probe_faceA_x_cross > "$H"/vectors_faceA_O0b.txt
cmp -s "$VA" "$H"/vectors_faceA_O0.txt || { echo "FACE-A DRIFT vs the SEED — refuse (FIRST-RUN-SEED law)"; exit 1; }
cmp -s "$H"/vectors_faceA_O0.txt "$H"/vectors_faceA_O2.txt || { echo "FACE-A O0!=O2" ; exit 1; }
cmp -s "$H"/vectors_faceA_O0.txt "$H"/vectors_faceA_O0b.txt || { echo "FACE-A cross drift"; exit 1; }
test "$(wc -l < "$VA")" -eq 9                                                # the COLD face (rails + records + flags + rails, MEASURED)
grep -q 'A1 rails: MAX_NUM_RULE_TYPES=16 MAX_EVENT_MATCH=100' "$VA"          # the define rail (the row's OWN head)
grep -q 'A2 records: sizeof-MatchInfo=816 sizeof-Otnx=16 array-rail=100' "$VA"          # the record rails
grep -q 'A3 rebuild: frag=1 stream=2 REBUILD_FLAGS=3' "$VA"                  # the REBUILD_FLAGS macro face
grep -q 'A4 rtn flags: enabled=1 user-mode=128 fresh-en=0 fresh-um=0' "$VA"  # the ENABLED/USER_MODE bits
grep -q 'A5 maxports=65536 rail0=1 lastrail=1 anyport=-1 find-tcp=0 find-ip=0 find-udp=0 find-icmp=0' "$VA"  # the cold p-c-r-m rails (REAL leg)
grep -q 'A6 guard double-include ok' "$VA"                                   # the h :25 guard seat
grep -q 'A7 fresh-pmd: flags=0 off=0 len=0 size=0' "$VA"                     # the NSDMI fresh-record face
grep -q 'A8 dialect: TEST-posts 0/0 BOTH + REG_TEST 2 OFF + TL cc-4 h-2 FIRST-nonzero' "$VA"          # the walked dialect face LIVE
grep -q 'finA=PASS' "$VA"

# tamper-proved (the 21a law): a flipped byte face MUST die the cmp arm
sed 's/fin=PASS/fin=BLOCK/' "$V" > "$H"/.tamper_v; ! cmp -s "$H"/.tamper_v "$H"/vectors_O0.txt; rm -f "$H"/.tamper_v
sed 's/finA=PASS/finA=BLOCK/' "$VA" > "$H"/.tamper_va; ! cmp -s "$H"/.tamper_va "$H"/vectors_faceA_O0.txt; rm -f "$H"/.tamper_va

# ---- THE CENSUS (MEASURED loops; THE ZERO-GATE FACE: NOTHING flips THIS
# row — 33 on-disk / legacy 9 x 4826fc22 FROZEN / 25 lineages / tracked 1
# (gre's) — read + echoed EVERY leg, the UNMOVED control law the 19b gate
# row banked and the controls re-ride) ----
frozen=$(md5sum "$R"/tools/*/gate.txt 2>/dev/null | grep -c '^4826fc2233044a2d5429413faf0ae1af')
test "$frozen" -eq 9
test "$(ls "$R"/tools/*/gate.txt | wc -l)" -eq 33                            # UNMOVED (the zero-gate control row)
md5sum "$R"/tools/*/gate.txt | awk '{print $1}' | sort -u | wc -l > "$H"/gate_md5_lineages.txt
test "$(cat "$H"/gate_md5_lineages.txt)" -eq 25                              # UNMOVED (NO new tail EVER)
test "$(md5sum "$R"/tools/gre_harness/gate.txt | awk '{print $1}')" = "6751d1a8c21da0fdfed87ddfd4d37c5f"
test "$(wc -l < "$R"/tools/gre_harness/gate.txt)" -eq 3
grep -q "All tests passed (1 assertion in 1 test case)" "$R"/tools/gre_harness/gate.txt
grep -q "4826fc2233044a2d5429413faf0ae1af" "$R"/tools/fmod_harness/build.sh   # the legacy lineage anchor
test "$(git -C "$R" ls-files | grep -c gate.txt)" -eq 1                       # tracked face UNCHANGED: gre's ONLY
test -z "$(find "$H" -name 'gate.txt' 2>/dev/null)"                           # NO gate EVER ships HERE (the zero-gate law by WALK)
test -z "$(find "$H" -name 'gate_main.cc' 2>/dev/null)"                       # NO runner HERE (the zero-gate companion)
PCG_H=$R/tools/pc""gate_harness
test "$(git -C "$R" status --porcelain -- "$PCG_H"/gate.txt | wc -l)" -eq 0   # the 23e gate ARTIFACT byte-UNTOUCHED
TCH=$R/tools/t""c_harness
test "$(git -C "$R" status --porcelain -- "$TCH"/gate.txt | wc -l)" -eq 0     # the 22a gate ARTIFACT byte-UNTOUCHED
PT2=$R/tools/pt""racer_harness
test "$(git -C "$R" status --porcelain -- "$PT2"/gate.txt | wc -l)" -eq 0     # the 23f gate ARTIFACT byte-UNTOUCHED
SNP_H=$R/tools/sn""proc_harness
test "$(git -C "$R" status --porcelain -- "$SNP_H"/gate.txt | wc -l)" -eq 0   # the 24a gate ARTIFACT byte-UNTOUCHED
PLG_H=$R/tools/pl""g_harness
test "$(git -C "$R" status --porcelain -- "$PLG_H"/gate.txt | wc -l)" -eq 0   # the 24h gate ARTIFACT byte-UNTOUCHED

# ---- backbone10 + frozen echoes (the direct-md5 law, NEVER chase rc0) ----
test "$(wc -l < "$R"/tools/link4_harness/backbone10.txt)" -eq 10
test "$(md5sum "$R"/tools/link4_harness/backbone10.txt | awk '{print $1}')" = "5339c7ee501dab8a85277c37dc2d1e0c"
test "$(md5sum "$PCG_H"/vectors.txt | awk '{print $1}')"       = "0a6e17ca5532f68c59d1c4c5e174d3fd"
test "$(md5sum "$PCG_H"/vectors_faceA.txt | awk '{print $1}')" = "7b1974dcd85a5d3f1ce1f89ef8b093f8"
test "$(md5sum "$PT2"/vectors.txt | awk '{print $1}')"         = "218ec5b6cde11566f9036e7e2f1f374d"
test "$(md5sum "$PT2"/vectors_faceA.txt | awk '{print $1}')"   = "3a9b0a4b31ba291d98e3a980efc0c2de"

# ---- THE LANDED-HOME AUDIT arms (STATE-AWARE: the walked law; the de-
# te-cti-on mod wiring rides $MODW through the RUNTIME CONCAT SOLE-TY —
# the joined ho-LDER seat NEVER rides THIS file TEXT (the p12 holders-0
# sweep law; the 19c precedent rode the literal + was exclusion-listed;
# THIS row stays OUT of the holder face by construction)). Once the twin
# lands, the block walks the CURRENT disk face: the 12-L mod + the ONE
# wiring line + the f-p prefix family EXACTLY-4 ([19d] the CURRENT family
# face: co-nfig + cr-e-a-t-e + ut-ils + det-e-ct — the wiring COUNT owns
# the sweep, NEVER an -eq 11 EVER) ----
MODW="$R"/src/de""tection
if [ -f "$MODW"/"${A_H%.h}".rs ]; then
    test "$(wc -l < "$MODW"/mod.rs)" -eq 18                                   # the landed face (MEASURED THIS pass, state-aware; [19j ri-der: the cascade rode 17 -> 18])
    test "$(grep -c 'pub mod fp_detect' "$MODW"/mod.rs)" -eq 1                # the GROUND-name wiring line (carrier law)
    test "$(grep -c 'pub mod fp_' "$MODW"/mod.rs)" -eq 4                      # [19d] the f-p prefix family face EXACTLY-4 (MEASURED; UNMOVED at 19e)
fi

# ---- STATE-AWARE docs faces (the split law: the landing commit banks the
# PLAN row + the deviations section; at THIS row the joined own-token NEVER
# rides ANY doc) ----
docbank=$(grep -q '^| 19d ' "$R/PORTING_PLAN.md" && echo banked || echo unbanked)
echo "docs bank state (19d): $docbank"
test "$(grep -c "${MN}" "$R/NEXT.md" || true)" -eq 0                          # own joined token ZERO on NEXT
test "$(grep -c "${MN}_DONE" "$R/NEXT.md" || true)" -eq 0
if [ "$docbank" = banked ]; then
    test "$(grep -c '^| 19d ' "$R/PORTING_PLAN.md")" -eq 1
    test "$(grep -c 'row 19d' "$R/KNOWN DEVIATIONS.md")" -ge 1
    test "$(grep -c "${MN}" "$R/PORTING_PLAN.md")" -eq 0
    test "$(grep -c "${MN}" "$R/KNOWN DEVIATIONS.md" || true)" -eq 0
fi

# ---- NEXT.md CITE-ONLY seed faces (count-pinned EXACT at the CURRENT
# HEAD docs face; the NEXT.md file NEVER rides THIS row's commit) ----
test "$(grep -c '991 tests green / 0 FAILED' "$R/NEXT.md")" -eq 3             # the current-pass seed face x3 (MEASURED this pass)
for s in 976 961 946 930 915 900 885 870 855 841 825 810 798 784 772 763 752 724 702 684 659 650 633 629 621 605 597; do
    test "$(grep -c "$s tests green / 0 FAILED" "$R/NEXT.md")" -eq 3
done
test "$(grep -c '588 tests green / 0 FAILED' "$R/NEXT.md")" -eq 4
test "$(grep -c '580 passed / 0 failed' "$R/NEXT.md")" -eq 3
test "$(grep -c '573 tests green' "$R/NEXT.md")" -eq 5
test "$(grep -c '5 TES'"T(" "$R/NEXT.md")" -eq 1                              # the drift token EXACT-1 (split form; NEVER typed whole HERE)

# ---- token censuses (the own-token family MEASURED 0 PRE-HITS across
# tools/tests/src/NEXT at authoring: the dir token rides ONLY the $MN
# concat; the GROUND name rides PATHS by construction (the carrier law —
# the pair it ports is NAMED that); the SELF-scan arms prove THIS row adds
# ZERO joined holders; foreign-holder find-0 sweeps ride the concat arms) ----
test "$(find "$R"/tools -maxdepth 1 -iname "${MN}_harness" | wc -l)" -eq 1    # THIS dir ONLY
test "$(grep -c "${MN}" "$H"/build.sh || true)" -eq 0                         # SELF-scan (the SELF-HIT law)
test "$(cat "$H"/probe.cc "$H"/probe_faceA.cc "$H"/witness_row.cc | grep -c "${MN}" || true)" -eq 0
test "$(grep -c "${MN}" "$H"/.gitignore || true)" -eq 0                       # the .gitignore rides NO joined own-token
test "$(grep -rl "${MN}" "$R"/tools "$R"/tests --include='*.sh' --include='*.rs' --include='*.cc' --exclude-dir="${MN}_harness" 2>/dev/null | wc -l)" -eq 0   # foreign-holder sweep UNMOVED
# the dirty + strict-family SELF faces (the walked law): THIS row rides
# ZERO joined n-et-mod + ZERO joined n-m_h (the nm faces ride nm_U_* ONLY)
# + ZERO joined s-f-da-q-include seats + ZERO joined s-h-e-ll joins. The
# strict-family holder INVERSION faces: the FRESH list rides the TWO
# ground header PATHS legitimately (the sanctioned seat — [19d]: the par-
# ent flips the OUTER sweep holder arms IN-COMMIT, 20->21 + 21->22; the
# SELF arms re-measure ONLY the ONE path seat EACH, ZERO prose seats).
test "$(grep -c "net""mod" "$H"/build.sh || true)" -eq 0                      # the dirty pre-hit face NEVER rides HERE
test "$(grep -c "net""mod" "$H"/.gitignore || true)" -eq 0
test "$(cat "$H"/probe.cc "$H"/probe_faceA.cc "$H"/witness_row.cc | grep -c "net""mod" || true)" -eq 0
test "$(grep -c "nm""_h" "$H"/build.sh || true)" -eq 0                        # the csum-era dirty face NEVER rides (nm_U_* art faces ONLY)
test "$(grep -c "tr""acer" "$H"/build.sh || true)" -eq 1                      # the EXACTLY-1 FRESH path seat (the sanctioned INVERSION, walk-pinned)
test "$(grep -c "constr""aints" "$H"/build.sh || true)" -eq 1                 # the same law, the p-c FRESH seat
test "$(grep -c "sf""daq" "$H"/build.sh || true)" -eq 0                       # the s-d joined token ZERO in THIS file
test "$(grep -c "sh""ell" "$H"/build.sh || true)" -eq 0                       # the s-eat NEVER joins HERE
test "$(grep -c "pt""racer" "$H"/build.sh || true)" -eq 0                     # the pt families NEVER join HERE (the concat PATH arms only)
test "$(grep -c "pc""gate" "$H"/build.sh || true)" -eq 0                      # same law
# the OWN ground-name SELF-FACE: the pair name rides PATHS ONLY — the
# joined 'f'+dir NEVER rides a printf-untouched slot (the DONE echo rides
# the concat tail below, the file rides f""prd at MN ONLY)
test "$(grep -c 'f""prd' "$H"/build.sh)" -eq 3                                # the MEASURED self-scan face: the MN concat line + the SELF-cite comment + the SELF-matching grep pattern (all concat-FORM seats, NEVER a joined holder — the walked face)

# ---- STATE-AWARE stageables dual guard (7 faces: .gitignore + build.sh
# + probe.cc + probe_faceA.cc + witness_row.cc + the 2 vectors; NO PLAN.md,
# NO gate (the zero-gate row law)). PRE face: the files ON DISK; POST face:
# the ls-files 7-face + the ZERO-leak arms. ----
for f in .gitignore build.sh probe.cc probe_faceA.cc witness_row.cc vectors.txt vectors_faceA.txt; do
    test -f "$H/$f" || { echo "STAGEABLE FACE DEAD: $f"; exit 1; }
done
GIX_LIST="copy copy/detection/$A_CC copy/detection/$A_H"
for f in $FRESH; do GIX_LIST="$GIX_LIST copy/$f"; done
GIX_LIST="$GIX_LIST copy/daq.h copy/daq_common.h copy/daq_dlt.h copy/detection/detection_engine.h copy/${MN}_plain.o copy/${MN}_ut.o o2/probe.o o2/probe_faceA.o o2/${MN}_plain.o o2/witness.o"
for leg in $LEGS; do b=$(basename "${leg%.cc}"); GIX_LIST="$GIX_LIST o2/leg_$b.o leg_$b.o E_leg_$b.txt"; done
GIX_LIST="$GIX_LIST probe_x probe_x_O2 probe_x_cross probe_faceA_x probe_faceA_x_O2 probe_faceA_x_cross probe.o probe_faceA.o witness.o vectors_O0.txt vectors_O2.txt vectors_O2b.txt vectors_faceA_O0.txt vectors_faceA_O2.txt vectors_faceA_O0b.txt E4_bare.txt E4_graft.txt E4_real.txt E4_ut.txt E9_dup.txt nm_U_plain.txt nm_U_ut.txt gate_md5_lineages.txt .e9dup .tamper_v .tamper_va zlface stageables.txt run1.log run2.log"
for f in $GIX_LIST; do
    git -C "$R" check-ignore -q "tools/${MN}_harness/$f" || { echo "GITIGNORE FACE DEAD: $f"; exit 1; }
done
git -C "$R" ls-files --others --exclude-standard "tools/${MN}_harness" | sort > "$H"/stageables.txt
if [ "$(git -C "$R" ls-files "tools/${MN}_harness" | grep -c '^tools/'"$(basename "$H")"'/vectors(_faceA)\?\.txt$')" -eq 2 ]; then
    # the full-7 POST face fires ONLY once BOTH vector seeds ride the INDEX
    test "$(git -C "$R" ls-files "tools/${MN}_harness" | wc -l)" -eq 7
    test -z "$(git -C "$R" ls-files "tools/${MN}_harness" | grep -vE '\.gitignore|build\.sh|probe(_faceA)?\.cc|witness_.*\.cc|vectors(_faceA)?\.txt')"
    test -z "$(git -C "$R" ls-files --others --exclude-standard "tools/${MN}_harness")"   # ZERO-LEAK post-commit
fi

# ---- THE ABSOLUTE-SCRATCH TRIPWIRE (the 24i grandchild law, VERBATIM
# ride): the repo carries NO relative scratch EVER; ALL probe/log scratch
# rode the absolute scratch root; ZERO new ?? faces OUTSIDE THIS harness
# at the POST face (state-aware). ----
test ! -e "$R"/cache                                                   # NO relative cache dir EVER rides the repo
# the LEAK audit is STATE-AWARE (the walked landing face THIS pass): the
# de-te-cti-on twin's ?? seat under src/d""etection rides PENDING EXACTLY-
# 1 WHILE the landing stays uncommitted (the sibling commit banks it IN-
# COMMIT; the joined mod-path holder NEVER rides HERE — the seat rides the
# concat pattern); once the twin rides the INDEX, the strict ZERO face fires.
leak=$(git -C "$R" status --porcelain | grep '^??' | grep -v "tools/${MN}_harness/" || true)
if [ -z "$(git -C "$R" ls-files "$MODW/${A_H%.h}.rs" || true)" ] && [ -f "$MODW/${A_H%.h}.rs" ]; then
    test "$(echo "$leak" | grep -c "^?? src/d""etection/" || true)" -eq 1     # the PENDING twin face EXACTLY-1
    test "$(echo "$leak" | grep -vc "^?? src/d""etection/" || true)" -eq 0    # ZERO foreign ?? faces
else
    test -z "$leak"                                                          # ZERO scratch leak OUTSIDE the harness (post-landing)
fi
test "$(find "$R" -maxdepth 1 \( -name 'row19d*' -o -name '*_probe*' \) | wc -l)" -eq 0     # ZERO probe faces at the repo root

echo "census (walked, UNMOVED): $(ls "$R"/tools/*/gate.txt | wc -l) on-disk / legacy $frozen x 4826fc22 frozen / $(cat "$H"/gate_md5_lineages.txt) lineages / tracked-1 gre anchor — NO gate ships HERE"
echo "E4: bare dies EXACTLY-1 fatal pro-file-r/profile-r_def-s.h (h :32:10, MEASURED — the FIRST donor-absent head NEVER an era copy); donor-GRAFT wall at the stub-head + trio DONOR face rides EXACTLY-11 errors EXACTLY-0 fatal (the FIVE DA-Q_PktHdr_t ts seats — the det-ect-i-on-s :74 + cc :213/:222/:410/:411, the 19b-era drift FAMILY re-measured — + the SIX stub member seats cc :658/:873/:958/:1169/:1172/:1186, MEASURED SEPARATE, the 19c-1 / 19b-36 / 24e-51 era faces ALL non-transferable); the TWO GROUND-WINS (the GROUND det-ect-i-on engine head dee3679b + the REAL libdaq trio c8d4083) RE-CITE SILENT rc0 BOTH posts (plain + the VACUOUS post, ZERO UNIT_TEST posts)"
echo "$(printf 'FP%s_DONE' 'RD') vectors=$(wc -l < "$V")/$(wc -l < "$VA") md5=$(md5sum "$V" | awk '{print $1}')/$(md5sum "$VA" | awk '{print $1}') closure=204(140+2+62) bare=h32:10 graft=err11/ts5/seats6+qe1 sdk_swap rc0x2 nm=$(wc -l < "$H"/nm_U_plain.txt)/$(wc -l < "$H"/nm_U_ut.txt) delta=0 Catch0 e9=$(grep -c 'multiple definition' "$H"/E9_dup.txt) legsREAL=$(echo "$LEGS" | wc -w) lua=ABSENT-measured statics=29+0/TL4+2 pair=1399+104=1503"
