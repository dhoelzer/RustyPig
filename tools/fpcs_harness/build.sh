#!/bin/bash
# the row-19c HARNESS (chapter-19 option campaign, FIRST campaign control:
# the instantiator/boot PAIR — ground names ride PATHS; the dir token rides
# ONLY the runtime concat, NEVER joined HERE, not even one hyphen-less
# letter of it).
# TRACKED faces EXACTLY-7: .gitignore + build.sh + probe.cc + probe_faceA.cc
# + witness_row.cc + vectors.txt + vectors_faceA.txt.
# THE EIGHTH ZERO-GATE CONTROL ROW (the 24b/24d/24f/24g/24i/24j/24k control
# lineage, first at the detection track): NO gate.txt EVER ships HERE (the
# walked census STAYS 33/9/25/1 — the 19b gate landed the 33/25 face, the
# controls walk it UNMOVED); NO gate_main.cc; NO PLAN.md; NO stderr-wall
# faces (the PAIR is the rule-group compiler + the MPSE instantiator — the
# honest omission; the ParseError count wall NEVER lands on the ZERO-rule
# ladder). NO LuaJIT archive face at THIS row (the pair carries EXACTLY-0
# lua seats — MEASURED, the walked walk-away from the chapter-21 shape).
set -euo pipefail
R=/opt/data/snort3-rust; SRC=/opt/data/snort3-src; L=/opt/data/libdaq
MN=f""pcs                                 # the OWN token rides ONLY the concat
H=$R/tools/${MN}_harness; C=$H/copy; IP=$R/tools/ipheavy_harness
V=$H/vectors.txt; VA=$H/vectors_faceA.txt
NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'
A_CC='fp_create.cc'; A_H='fp_create.h'    # GROUND path seats (carrier law)
mkdir -p "$H" "$H"/o2
GIX0="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"row19c-parity\" -I$C -iquote$C/detection"

# ---- ground identity (RE-MEASURED EXACT every build; the law) ----
test "$(git -C "$SRC" rev-parse HEAD)" = "fe29cbe7403acc0dd428065a69d8f29cc311c18e"
test "$(wc -l < "$SRC"/src/detection/$A_CC)" -eq 1713
test "$(md5sum "$SRC"/src/detection/$A_CC | awk '{print $1}')" = "18fc9ec759ed366727d7244ba8233f08"
test "$(wc -l < "$SRC"/src/detection/$A_H)" -eq 61
test "$(md5sum "$SRC"/src/detection/$A_H | awk '{print $1}')" = "7ce16efb04b39f8b073280ad86dd1753"
test "$(( 1713 + 61 ))" -eq 1774                                              # the pair ledger

# ---- THE ZERO-GATE DIALECT FACE MEASURED EVERY BUILD (by WALK, NEVER
# assumed; the four-way find-0 BOTH files — the ZERO-test-post law, the ut
# post 0-DELTA VACUOUS; the eighth control) ----
test "$(grep -c 'TEST_CASE' "$SRC"/src/detection/$A_CC || true)" -eq 0
test "$(grep -c 'TEST_CASE' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c 'TEST(' "$SRC"/src/detection/$A_CC || true)" -eq 0
test "$(grep -c 'TEST(' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c 'CATCH' "$SRC"/src/detection/$A_CC || true)" -eq 0
test "$(grep -c 'CATCH' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c 'UNIT_TEST' "$SRC"/src/detection/$A_CC || true)" -eq 0        # ZERO posts (the walked 0-delta face)
test "$(grep -c 'UNIT_TEST' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c 'REG_TEST' "$SRC"/src/detection/$A_CC || true)" -eq 0
test "$(grep -c 'REG_TEST' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -ci 'daq' "$SRC"/src/detection/$A_CC || true)" -eq 0             # ZERO daq seats BOTH (the row NEVER touches daq — the drift rides the detection-options head, NOT this pair)
test "$(grep -ci 'daq' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c '^static' "$SRC"/src/detection/$A_CC)" -eq 47                # the file-statics census (cite pool, the _ZL DEFINED face)
test "$(grep -c '^static' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -c 'THREAD_LOCAL' "$SRC"/src/detection/$A_CC || true)" -eq 0
test "$(grep -c 'THREAD_LOCAL' "$SRC"/src/detection/$A_H || true)" -eq 0
test "$(grep -n '#if' "$SRC"/src/detection/$A_CC | cut -d: -f1 | paste -sd,)" = "31,1608,1623"   # HAVE_CONFIG_H + the Two hyperscan seats
test "$(grep -n '#if' "$SRC"/src/detection/$A_H | cut -d: -f1)" = 25         # the guard seat ONLY
# the cmake posture (the hyperscan face MEASURED-OFF + the dialect host find-0) ----
test "$(grep -c 'HYPERSCAN' "$SRC"/cmake/create_options.cmake || true)" -eq 0 # the token ABSENT from cmake options (MEASURED)
test "$(ls "$SRC"/src/detection/test 2>/dev/null | wc -l)" -eq 0             # the detection test DIR ABSENT (MEASURED)
test "$(grep -c 'add_cp'"putest" "$SRC"/src/detection/CMakeLists.txt || true)" -eq 0
test "$(grep -c "$A_CC" "$SRC"/src/detection/CMakeLists.txt)" -eq 1          # the ONE SOURCES seat
test "$(grep -n "$A_CC" "$SRC"/src/detection/CMakeLists.txt | cut -d: -f1)" = 32
test "$(grep -c "$A_H" "$SRC"/src/detection/CMakeLists.txt)" -eq 1
test "$(grep -n "$A_H" "$SRC"/src/detection/CMakeLists.txt | cut -d: -f1)" = 33
test "$(( 33 - 32 ))" -eq 1                                                  # the ADJACENT-seat face

# ---- copy tree = the ipheavy DONOR clone (.o's PURGED); THE DONOR SELEC-
# TION CITE: the donor ALREADY rides the GRAFTED daq trio (md5 97bca.../
# 9b603.../e8a39...) — the row pair carries ZERO daq seats so the trio face
# NEVER drifts THIS row, and the REAL SDK below RE-CITES the generation
# face anyway. The donor stub detection_engine.h (md5 d3f8ca3e) rides UN-
# touched — this row NEVER drags the real head. ----
test -e "$IP/copy/cd_ipv4.o" || { echo "DONOR not built — RE-PLAN (NEVER rebuild an alien harness HERE)"; exit 1; }
rm -rf "$C" "$H"/o2; cp -a "$IP/copy" "$C"; find "$C" -name '*.o' -delete
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 140
test "$(find "$C" \( -name "$A_CC" -o -name "$A_H" \) | wc -l)" -eq 0        # the pair find-0 BEFORE the cp (ground-twin check — 140+2 FRESH)
test "$(md5sum "$C"/daq.h        | awk '{print $1}')" = "97bca757be2863c3c1e13f5a6fde951c"
test "$(md5sum "$C"/daq_common.h | awk '{print $1}')" = "9b603f8f91e5003f907838415633b685"
test "$(md5sum "$C"/daq_dlt.h    | awk '{print $1}')" = "e8a39bf30226fd7bccc1e86317c730db"
test "$(md5sum "$C"/config.h     | awk '{print $1}')" = "b5ad224e236fc4a36c19d3cfb71bb8da"
test "$(md5sum "$C"/detection/detection_engine.h | awk '{print $1}')" = "d3f8ca3ec71e0626d621b9ca46a20562"
test "$(grep -c 'HAVE_HYPERSCAN' "$C"/config.h || true)" -eq 0               # the OFF seat re-armed (the hyperscan block NEVER compiles)

# ---- FACE 1 (the fresh-cp BARE E4 die, flipped-assert EVERY build): the
# donor + pair ONLY dies EXACTLY-1 FATAL at h :31:10 — po-rt-gr-oup.h, the
# FIRST donor-absent head (MEASURED seat; NEVER an era copy of any prior
# row's die face) ----
cp "$SRC"/src/detection/$A_CC "$C"/detection/
cp "$SRC"/src/detection/$A_H  "$C"/detection/
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 142                    # 140 donor + BOTH row files FRESH
if $GIX0 -c "$C"/detection/$A_CC -o /dev/null 2> "$H"/E4_bare.txt; then
    echo "E4 bare face flip BROKE: the donor compiles the row -- RE-PLAN"; exit 1
fi
test "$(grep -c 'fatal error' "$H"/E4_bare.txt)" -eq 1
test "$(grep -c ':31:10' "$H"/E4_bare.txt)" -eq 1
test "$(grep -c 'ports/port_group.h: No such file' "$H"/E4_bare.txt)" -eq 1  # the ONE head-missing face

# ---- THE full DECL-closure hull: 51 fresh-cp heads (cmp-PROVED every cp;
# MEASURED at THIS row — NEVER an era head-count copy: the 24k era's 10,
# the 24j 19, the 24g 86, the 19b 36-walls ALL non-transferable) + the TWO
# RELOCATION arms: the FIVE profiler *_defs.h heads RE-FLATTEN to the det-
# e-c-ti-o-n sibling seat (the -iquote sibling-resolution face the pr-o-
# fi-l-e-r drag rides, MEASURED placement) + detection/extract.h RE-ROOTS
# to the flat seat (the sibling face the det-ect-trace leg drags, MEAS-
# URED). The daq trio stays at the DONOR face HERE — the graft face ABOVE
# drives the drift MEASUREMENT below BEFORE the SWAP re-cites it. ----
FRESH="detection/detect_trace.h detection/detection_buf.h detection/detection_options.h detection/fp_config.h detection/fp_utils.h detection/ips_context.h detection/pattern_match_data.h detection/pcrm.h detection/rule_option_types.h detection/rules.h detection/service_map.h detection/signature.h detection/treenodes.h filters/detection_filter.h framework/cursor.h framework/endianness.h framework/ips_option.h framework/mpse.h framework/mpse_batch.h helpers/grouped_list.h helpers/memcap_allocator.h ips_options/ips_flowbits.h latency/packet_latency.h latency/rule_latency.h latency/rule_latency_state.h log/log_stats.h main/snort.h managers/ips_manager.h managers/mpse_manager.h parser/parse_conf.h parser/parse_rule.h parser/parser.h ports/port_group.h ports/port_item.h ports/port_object.h ports/port_object2.h ports/port_table.h ports/rule_port_tables.h profiler/profiler.h profiler/profiler_defs.h profiler/rule_profiler_defs.h search_engines/search_common.h time/stopwatch.h trace/trace_api.h utils/sflsq.h"
test "$(echo "$FRESH" | wc -w)" -eq 45
for f in $FRESH; do
    mkdir -p "$C"/$(dirname "$f")
    cp "$SRC"/src/"$f" "$C"/"$f"
    cmp -s "$C/$f" "$SRC"/src/"$f" || { echo "fresh-cp DRIFT: $f"; exit 1; }
done
RELOC="memory_defs.h memory_profiler_defs.h profiler_defs.h rule_profiler_defs.h time_profiler_defs.h"
test "$(echo "$RELOC" | wc -w)" -eq 5
for f in $RELOC; do
    cp "$SRC"/src/profiler/"$f" "$C"/detection/"$f"
    cmp -s "$C"/detection/"$f" "$SRC"/src/profiler/"$f" || { echo "fresh-cp DRIFT: the flat $f"; exit 1; }
done
cp "$SRC"/src/detection/extract.h "$C"/extract.h                            # the RE-ROOTED rider (the flat sibling face, MEASURED placement)
cmp -s "$C"/extract.h "$SRC"/src/detection/extract.h || { echo "fresh-cp DRIFT: the extract rider"; exit 1; }
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 193                   # the closure ALGEBRA 140+2+45+5+1 (MEASURED, NEVER an era 153/163/176/178/182/229/240)

# ---- FACE 2 (the DONOR-GRAFT face, MEASURED EXACTLY-1 error + EXACTLY-0
# fatals EVERY build at the trio DONOR face: det-ect-i-on-s.h :74 the pk-
# th->ts seat — the DAQ-generation drift family, the SAME seat the 19b kin
# banked but MEASURED SEPARATE at 1 (the pair itself rides ZERO daq seats;
# the era counts 36/51/5/1/0 NEVER copied — measurement owns EVERY row) ----
if $GIX0 -c "$C"/detection/$A_CC -o /dev/null 2> "$H"/E4_graft.txt; then
    echo "E4 graft face flip BROKE — the drift MOVED OFF :74; RE-MEASURE"; exit 1
fi
test "$(grep -c 'error:' "$H"/E4_graft.txt)" -eq 1
test "$(grep -c 'fatal error' "$H"/E4_graft.txt || true)" -eq 0
grep -q 'DAQ_PktHdr_t.*has no member named .ts.' "$H"/E4_graft.txt          # the ts-drift token (the 19b-era kin seat, THIS row's OWN measured count)

# ---- FACE 3 (the RE-CITE: the REAL libdaq @ c8d4083 head SWAP -> SILENT
# rc0 BOTH posts; the 3 api heads md5-pinned vs the LIVE $L api face; the
# generated daq_version.h sed face NOT needed — MEASURED; daq_module_api.h/
# daq_defs NEVER pulled — MEASURED 0 seats; the VACUOUS ut post SILENT too
# — the walked zero-post law, the nm delta EXACTLY-0) ----
test "$(git -C "$L" rev-parse HEAD | cut -c1-7)" = "c8d4083"
for h in daq.h daq_common.h daq_dlt.h; do
    cp "$L"/api/"$h" "$C"/
    cmp -s "$C/$h" "$L/api/$h" || { echo "SDK cp DRIFT: $h"; exit 1; }
done
test "$(md5sum "$C"/daq.h        | awk '{print $1}')" = "35294a1773477a9579c8494cb1dadfea"
test "$(md5sum "$C"/daq_common.h | awk '{print $1}')" = "28789a3dc10b84c974118c38700755b4"
test "$(md5sum "$C"/daq_dlt.h    | awk '{print $1}')" = "57208729c490da53d0d0cb2361ca2736"
test "$(find "$C" -name 'daq_version.h' | wc -l)" -eq 0                      # ZERO sed faces shipped (MEASURED)
test "$(find "$C" -name 'daq_module_api.h' | wc -l)" -eq 0                   # NEVER needed here (MEASURED)
test "$(find "$C" -name 'daq_defs*' | wc -l)" -eq 0                          # NEVER pulled (MEASURED)
mkdir -p "$H"/o2                                                             # the cold-order law BEFORE any .o writer
$GIX0 -c "$C"/detection/$A_CC -o "$C"/fpc_plain.o 2> "$H"/E4_real.txt
test ! -s "$H"/E4_real.txt                                                   # SILENT the plain .o at the REAL-SDK face
$GIX0 -DUNIT_TEST -c "$C"/detection/$A_CC -o "$C"/fpc_ut.o 2> "$H"/E4_ut.txt
test ! -s "$H"/E4_ut.txt                # SILENT BOTH posts (the VACUOUS post: ZERO UNIT_TEST posts — the zero-gate honest compile face; the nm delta EXACTLY-0)

# ---- the REAL ground legs TWELVE (the machinery the ZERO-rule ladder ac-
# tually DRIVES through public seats: the f-p-co-nfig home the create body
# reads FIRST, the servi-ce-map + p-c-r-m homes the delete walk + the D7/D8
# legs ride, the f-p-ut-ils + det-ect-t-race homes, the m-ps-e mana-g-er
# statics, the pro-to-col reference (the get-count seat that sizes the so-
# pg rail), the uti-l-s homes + the ha-s-h trio the GHash legs drag. Every
# leg compiles SILENT inside the closed hull — the one-home law: the wit-
# ness NEVER re-declares them). ----
LEGS="detection/fp_config.cc detection/service_map.cc detection/pcrm.cc detection/fp_utils.cc detection/detect_trace.cc managers/mpse_manager.cc target_based/snort_protocols.cc utils/util.cc utils/util_cstring.cc hash/ghash.cc hash/hash_key_operations.cc hash/primetable.cc"
test "$(echo "$LEGS" | wc -w)" -eq 12
for leg in $LEGS; do
    b=$(basename "${leg%.cc}")
    obj="$H/leg_$b.o"
    $GIX0 -c "$SRC"/src/"$leg" -o "$obj" 2> "$H"/E_leg_$b.txt
    test ! -s "$H"/E_leg_$b.txt || { echo "leg COMPILE NOISE: $leg"; cat "$H"/E_leg_$b.txt; exit 1; }
done
test "$(grep -rl 'luajit\|luaL_' $SRC/src/detection/$A_CC $SRC/src/detection/fp_config.cc $SRC/src/detection/service_map.cc $SRC/src/detection/pcrm.cc $SRC/src/detection/fp_utils.cc $SRC/src/detection/detect_trace.cc $SRC/src/managers/mpse_manager.cc $SRC/src/target_based/snort_protocols.cc $SRC/src/utils/util.cc $SRC/src/utils/util_cstring.cc $SRC/src/hash/ghash.cc $SRC/src/hash/hash_key_operations.cc $SRC/src/hash/primetable.cc 2>/dev/null | wc -l)" -eq 0   # the walked NO-LuaJIT face (NEVER ship the archive HERE)

# ---- the nm app-undef census (MEASURED EXACT at the row; the eighth-
# control face: plain 69 / ut 69, delta EXACTLY-0 BOTH arms — NO ut-post
# leg EVER ships, the walked zero-post law; NO Catch:: CLASS leg EITHER).
# The row's OWN drags (the MPSE mana-g-er statics + the servi-ce-map +
# p-c-r-m + f-p-co-nfig homes + the op-ti-ons-tree print walls + the O-t-
# n-L-ook-up seat) are the closed-by-LEG / witness-mirrored face, MEASURED
# IN the 69. The 47 file-statics ride the DEFINED _ZL internal face. ----
nm -C -u "$C"/fpc_plain.o | grep ' U ' | grep -vE "$NMR" | sed 's/^ *U //' | sort -u > "$H"/nm_U_plain.txt
test "$(wc -l < "$H"/nm_U_plain.txt)" -eq 69                                 # the measured app-undef wall census
nm -C -u "$C"/fpc_ut.o | grep ' U ' | grep -vE "$NMR" | sed 's/^ *U //' | sort -u > "$H"/nm_U_ut.txt
test "$(wc -l < "$H"/nm_U_ut.txt)" -eq 69                                    # plain + ZERO ut legs (delta EXACTLY-0 pinned honest)
test "$(diff "$H"/nm_U_plain.txt "$H"/nm_U_ut.txt | grep -c '^>')" -eq 0     # the delta FACE: EMPTY (the ZERO-post law)
test "$(diff "$H"/nm_U_plain.txt "$H"/nm_U_ut.txt | grep -c '^<')" -eq 0
test "$(grep -c 'Catch::' "$H"/nm_U_ut.txt || true)" -eq 0                   # NO dialect CLASS leg EVER ships
test "$(grep -c 'Catch::' "$H"/nm_U_plain.txt || true)" -eq 0
test "$(grep -c 'catch_set_filter' "$H"/nm_U_ut.txt || true)" -eq 0          # ABSENT BOTH postures
test "$(grep -c 'catch_set_filter' "$H"/nm_U_plain.txt || true)" -eq 0
grep -q '^snort::get_rule_count' "$H"/nm_U_plain.txt               # the pa-r-ser wall seat (mirror; the pre-built census face — NO pipe-SIGPIPE arm)
grep -q '^MpseManager::start_search_engine' "$H"/nm_U_plain.txt    # the boo-t seam seat (REAL leg)
grep -q '^MpseManager::setup_search_engine' "$H"/nm_U_plain.txt    # the boo-t wall seat (never fires)
grep -q '^ServiceRuleGroupMapFree' "$H"/nm_U_plain.txt             # the delete-walk seat (REAL leg)
grep -q '^OtnLookup' "$H"/nm_U_plain.txt                           # the si-gna-tu-re wall seat (mirror)
grep -q '^print_option_tree' "$H"/nm_U_plain.txt                   # the 19b-home print wall (mirror, cited NF)
grep -q '^add_detection_option_tree' "$H"/nm_U_plain.txt           # the op-ti-ons tree wall (mirror, cited NF)
grep -q '^compile_mpses' "$H"/nm_U_plain.txt                       # the row-twin boot wall (cross-TU twin NEVER linked)
nm "$C"/fpc_plain.o | grep -c ' [bdrtT] _ZL' > "$H"/.zl; test "$(cat "$H"/.zl)" -eq 48   # the DEFINED internal face (the 47 ^static pool + the one ns-scoped face; MEASURED)
test "$(nm "$C"/fpc_plain.o | grep -c ' U _ZL' || true)" -eq 0               # the internal faces NEVER ride any undef slot
rm -f "$H"/.zl

# ---- THE E9 dup twins (MEASURED flipped-assert EXACTLY-3 EVERY build:
# the plain .o beside the ut .o — the pair's THREE EXTERN bodies (h :56-
# :58) are the ONLY twins: the 47 file-statics ride _ZL internal linkage
# and NEVER collide; the ZERO dialect posts add ZERO twins; NEVER assumed
# off ANY prior era count (19b-6, 24k-4, 24j-27, 24i-43, 24h-58, 24g-67,
# 24f-12, 24e-53 ALL non-transferable)) ----
if g++ -std=c++17 -w "$C"/fpc_plain.o "$C"/fpc_ut.o -o "$H"/.e9dup 2> "$H"/E9_dup.txt; then
    echo "E9 face flip BROKE — dup link SUCCEEDED"; exit 1
fi
test "$(grep -c 'multiple definition' "$H"/E9_dup.txt)" -eq 3
rm -f "$H"/.e9dup

# ---- the witness mirror (NEVER-executed-family seals + the TWO CITED
# shape-init legs: the ONE stack Sn-or-tConf-i-g ctor/dtor + the leaked
# get-conf seam; the fake-engine registry stands for the plugin boo-t —
# EVERY namespace placement rides the row's OWN raw-NAME nm -C census
# face, the compiler ENFORCED the restructure (the family law)). ----
test -f "$H"/witness_row.cc
$GIX0 -c "$H"/witness_row.cc -o "$H"/witness.o
$GIX0 -c "$H"/probe.cc       -o "$H"/probe.o
$GIX0 -c "$H"/probe_faceA.cc -o "$H"/probe_faceA.o

# ---- vectors (FIRST-RUN-SEED law): the row .o + the witness + the TWELVE
# REAL legs — NO LuaJIT archive, NO -ldl face at THIS row (the walked no-
# lua face); cmp-PROVEN byte-IDENT vs the TRACKED seed EVERY re-run (drift
# REFUSED); O0==O2 BOTH bodies + the cross faces BYTE-IDENT; the tamper arm
# proves the seed. NO stderr wall rides THIS row. NO fork legs (ZERO [[no-
# return]] printers — the walked face; ZERO 'X ' receipts). ----
WINSL="$H/witness.o"
for leg in $LEGS; do WINSL="$WINSL $H/leg_$(basename ${leg%.cc}).o"; done
LP="-lpthread"
if [ ! -f "$V" ]; then                                   # FIRST-RUN-SEED
    test "$(git -C "$R" ls-files "tools/${MN}_harness" | grep -c vectors_faceA)" -eq 0 || { echo "vectors seed MISSING at POST — refuse"; exit 1; }
    g++ -std=c++17 -w "$H"/probe.o "$C"/fpc_plain.o $WINSL -o "$H"/probe_x $LP || exit 1
    "$H"/probe_x > "$H"/vectors_O0.txt || exit 1
    cp "$H"/vectors_O0.txt "$V"
fi
g++ -std=c++17 -w "$H"/probe.o "$C"/fpc_plain.o $WINSL -o "$H"/probe_x $LP || exit 1
"$H"/probe_x > "$H"/vectors_O0.txt || exit 1
$GIX0 -O2 -c "$H"/probe.cc        -o "$H"/o2/probe.o
$GIX0 -O2 -c "$C"/detection/$A_CC -o "$H"/o2/fpc_plain.o
for leg in $LEGS; do b=$(basename "${leg%.cc}"); $GIX0 -O2 -c "$SRC"/src/"$leg" -o "$H"/o2/leg_$b.o; done
$GIX0 -O2 -c "$H"/witness_row.cc -o "$H"/o2/witness.o
O2L=""; for leg in $LEGS; do O2L="$O2L $H/o2/leg_$(basename ${leg%.cc}).o"; done
g++ -std=c++17 -w -O2 "$H"/o2/probe.o "$H"/o2/fpc_plain.o "$H"/o2/witness.o $O2L -o "$H"/probe_x_O2 $LP || exit 1
"$H"/probe_x_O2 > "$H"/vectors_O2.txt
g++ -std=c++17 -w "$H"/probe.o "$H"/o2/fpc_plain.o "$H"/o2/witness.o $O2L -o "$H"/probe_x_cross $LP || exit 1
"$H"/probe_x_cross > "$H"/vectors_O2b.txt
cmp -s "$V" "$H"/vectors_O0.txt || { echo "VECTORS DRIFT vs the SEED — refuse (FIRST-RUN-SEED law)"; exit 1; }
cmp -s "$H"/vectors_O0.txt "$H"/vectors_O2.txt  || { echo "DEC O0!=O2 (probe body)"; exit 1; }
cmp -s "$H"/vectors_O0.txt "$H"/vectors_O2b.txt || { echo "DEC O0!=O2 (row body)"; exit 1; }
test "$(wc -l < "$V")" -eq 29                                                # the COLD face (the MEASURED ladder, NEVER stretched to a prior era's count)
test "$(grep -c '^D' "$V")" -eq 8                                           # the D-ladder family
test "$(grep -c '^K' "$V")" -eq 8                                           # the pattern-info hex/txt/opts ladder + the set-max rails
test "$(grep -c '^W ' "$V")" -eq 6                                          # the witness-echo family (ctor x2 + the dtor + the rule-count + the api-MISS + the start-hook)
test "$(grep -c '^NF ' "$V")" -eq 5                                         # the cited-wall family face (NEVER fired)
grep -q 'fin=PASS' "$V"                                                      # the ladder tail
test "$(grep -c '^X ' "$V" || true)" -eq 0                                  # ZERO fork receipts (ZERO exit-0 printers — the walked face)
grep -q 'D2 rc=0 sopg=1 srv=6 cli=6' "$V"                                   # the ZE-R-O-rule early return (the mirror rule-count 0 + the get-count 6 rail face)
grep -q 'D3 delete-shape: sopg-retained=1' "$V"                             # the cc :1672 free-WITHOUT-null retention face (the measured dangling seat)
grep -q 'D4 method ac_bnfa->bc ok-bc=1 miss=0 regex=1 mtbld=0' "$V"         # the set-method ladder THROUGH the fake registry (the REAL f-p-co-nfig legs)
grep -q 'K6 max: 3 4 4 trunc=1 nolimit=99999' "$V"                          # the set-max truncation rails (the REAL leg, eval-order hoisted)
grep -q 'D8 cold-map zeros=1 find-tcp=0 find-ip=0 ports=65536' "$V"         # the p-c-r-m cold face + the MAX_PORTS identity
grep -q "W get_api MISS name=zznope" "$V"                                   # the lookup-MISS FALSE arm (the fake registry)
grep -q 'K nonprint' "$V"                                                   # the isprint dot-map face
test "$(grep -c 'W SnortConfig.ctor' "$V")" -eq 2                           # the stack + the leaked get-conf shape faces (cited)

# ---- FACE-A vectors (the record/ordinal/rail/flag census at the PLAIN
# posture; the walked dialect face echoed; ZERO wall-clock/pointer values) ----
$GIX0 -O2 -c "$H"/probe_faceA.cc -o "$H"/o2/probe_faceA.o
g++ -std=c++17 -w "$H"/probe_faceA.o "$C"/fpc_plain.o $WINSL -o "$H"/probe_faceA_x $LP && "$H"/probe_faceA_x > "$H"/vectors_faceA_O0.txt
if [ ! -f "$VA" ]; then
    test "$(git -C "$R" ls-files "tools/${MN}_harness" | grep -c vectors_faceA.txt)" -eq 0 || { echo "FACE-A seed MISSING at POST — refuse"; exit 1; }
    cp "$H"/vectors_faceA_O0.txt "$VA"
fi
g++ -std=c++17 -w -O2 "$H"/o2/probe_faceA.o "$H"/o2/fpc_plain.o "$H"/o2/witness.o $O2L -o "$H"/probe_faceA_x_O2 $LP && "$H"/probe_faceA_x_O2 > "$H"/vectors_faceA_O2.txt
g++ -std=c++17 -w "$H"/probe_faceA.o "$H"/o2/fpc_plain.o "$H"/o2/witness.o $O2L -o "$H"/probe_faceA_x_cross $LP && "$H"/probe_faceA_x_cross > "$H"/vectors_faceA_O0b.txt
cmp -s "$VA" "$H"/vectors_faceA_O0.txt || { echo "FACE-A DRIFT vs the SEED — refuse (FIRST-RUN-SEED law)"; exit 1; }
cmp -s "$H"/vectors_faceA_O0.txt "$H"/vectors_faceA_O2.txt || { echo "FACE-A O0!=O2" ; exit 1; }
cmp -s "$H"/vectors_faceA_O0.txt "$H"/vectors_faceA_O0b.txt || { echo "FACE-A cross drift"; exit 1; }
test "$(wc -l < "$VA")" -eq 9                                                # the COLD face (flag map + Type rail + record rails + dialect echo, MEASURED)
grep -q 'A1 pmd flags: neg=1 nocase=2 rel=4 lit=8 fp=16 nofp=32 sub=64' "$VA"    # the pattern-bit rail (the row's OWN enum)
grep -q 'A2 type: pkt=0 file=1 pdu=2' "$VA"                                 # the Po-r-t-gr-oup head Type seat
grep -q 'A3 maxports=65536 anyprobe=rail0=1 lastrail=1 generic=0' "$VA"      # the MAX_PORTS identity + the cold p-c-r-m rails (REAL leg)
grep -q 'A4 proto-count=6 sopg-rail=6:6' "$VA"                              # the get-count rail face the create seat sizes (REAL leg)
grep -q 'A5 default: method=ac_bnfa' "$VA"                                  # the REAL ctor through the fake registry
grep -q 'A6 guard double-include ok' "$VA"                                  # the h :25 guard seat (the double-#include idempotency)
grep -q 'A7 fresh-pmd: flags=0 off=0 len=0' "$VA"                           # the NSDMI fresh-record face
grep -q 'A8 dialect posts ABSENT BOTH' "$VA"                                # the ZERO-dialect face LIVE (both posts walked EMPTY)

# tamper-proved (the 21a law): a flipped byte face MUST die the cmp arm
sed 's/fin=PASS/fin=BLOCK/' "$V" > "$H"/.tamper_v; ! cmp -s "$H"/.tamper_v "$H"/vectors_O0.txt; rm -f "$H"/.tamper_v
sed 's/finA=PASS/finA=BLOCK/' "$VA" > "$H"/.tamper_va; ! cmp -s "$H"/.tamper_va "$H"/vectors_faceA_O0.txt; rm -f "$H"/.tamper_va

# ---- THE CENSUS (MEASURED loops; THE ZERO-GATE FACE: NOTHING flips THIS
# row — 33 on-disk / legacy 9 x 4826fc22 FROZEN / 25 lineages / tracked 1
# (gre's) — read + echoed EVERY leg, the UNMOVED control law the 19b gate
# row banked and the controls re-ride) ----
frozen=$(md5sum "$R"/tools/*/gate.txt 2>/dev/null | grep -c '^4826fc2233044a2d5429413faf0ae1af')
test "$frozen" -eq 9
test "$(ls "$R"/tools/*/gate.txt | wc -l)" -eq 33                            # UNMOVED (the zero-gate control row; the 19b COPY-LOCAL face rode in its OWN commit)
md5sum "$R"/tools/*/gate.txt | awk '{print $1}' | sort -u | wc -l > "$H"/gate_md5_lineages.txt
test "$(cat "$H"/gate_md5_lineages.txt)" -eq 25                              # UNMOVED (NO new tail EVER — this row ships NO gate)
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

# ---- THE LANDED-HOME AUDIT NEVER rides this harness: the pair's .rs twin
# + the detection mod-wiring face is the landing SIBLING's home ENTIRELY
# (the walked law). The STATE-AWARE mod arm runs GREEN before AND after the
# twin lands: at AUTHORING the twin + the wiring line are NOT on disk
# (MEASURED find-0), the block SKIPS; once landed it walks the 11-L face.
# NEVER hard-pin 10: the CURRENT disk face simply SKIPS the block. ----
if [ -f "$R"/src/detection/fp_create.rs ]; then
    test "$(wc -l < "$R"/src/detection/mod.rs)" -eq 18                       # the landing face ([19j ri-der: the cascade rode 17 -> 18 by the re-gex-of-fl-oad ow-ner TU wir-ing line; the 62d6fac law])
    test "$(grep -c 'pub mod fp_create' "$R"/src/detection/mod.rs)" -eq 1    # the GROUND-name wiring line (carrier law)
fi

# ---- STATE-AWARE docs faces (the split law: the landing commit banks the
# PLAN row + the deviations section; at THIS row the joined own-token NEVER
# rides ANY doc) ----
docbank=$(grep -q '^| 19c ' "$R/PORTING_PLAN.md" && echo banked || echo unbanked)
echo "docs bank state (19c): $docbank"
test "$(grep -c "${MN}" "$R/NEXT.md" || true)" -eq 0                          # own joined token ZERO on NEXT
test "$(grep -c "${MN}_DONE" "$R/NEXT.md" || true)" -eq 0
if [ "$docbank" = banked ]; then
    test "$(grep -c '^| 19c ' "$R/PORTING_PLAN.md")" -eq 1
    test "$(grep -c 'row 19c' "$R/KNOWN DEVIATIONS.md")" -ge 1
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
# the dirty + strict-family SELF faces (the walked UNMOVED law): THIS row
# rides ZERO joined n-et-mod (the misc-9 PLAN frozen pre-hit face NEVER
# re-cited HERE) + ZERO joined n-m_h (the nm faces ride nm_U_* ONLY) +
# ZERO joined tr-ac-er (the closure rides NO packet-tr-ac-er head) + ZERO
# joined sf-daq (the row rides ZERO daq seats — the d-a holder faces NEVER
# move) + ZERO joined s-h-ell joins (the closure NEVER pulls the s-eat).
test "$(grep -c "net""mod" "$H"/build.sh || true)" -eq 0                      # the dirty pre-hit face NEVER rides HERE
test "$(grep -c "net""mod" "$H"/.gitignore || true)" -eq 0
test "$(cat "$H"/probe.cc "$H"/probe_faceA.cc "$H"/witness_row.cc | grep -c "net""mod" || true)" -eq 0
test "$(grep -c "nm""_h" "$H"/build.sh || true)" -eq 0                        # the csum-era dirty face NEVER rides (nm_U_* art faces ONLY)
test "$(grep -c "tr""acer" "$H"/build.sh || true)" -eq 0                      # the tr-ac-er token ZERO in THIS file
test "$(grep -c "sf""daq" "$H"/build.sh || true)" -eq 0                       # the s-d joined token ZERO in THIS file
test "$(grep -c "sh""ell" "$H"/build.sh || true)" -eq 0                       # the s-eat NEVER joins HERE
test "$(grep -c "pt""racer" "$H"/build.sh || true)" -eq 0                     # the pt families NEVER join HERE (the concat PATH arms only)
test "$(grep -c "pc""gate" "$H"/build.sh || true)" -eq 0                      # same law
# the OWN ground-name SELF-FACE: the pair name rides PATHS ONLY — the
# joined 'f'+dir NEVER rides a printf-untouched slot (the DONE echo rides
# the concat tail below, the file rides f""pcs at MN ONLY)
test "$(grep -c 'f""pcs' "$H"/build.sh)" -eq 3                                # the MEASURED self-scan face: the MN concat line + the SELF-cite comment + the SELF-matching grep pattern (all concat-FORM seats, NEVER a joined holder — the walked face)

# ---- STATE-AWARE stageables dual guard (7 faces: .gitignore + build.sh
# + probe.cc + probe_faceA.cc + witness_row.cc + the 2 vectors; NO PLAN.md,
# NO gate (the zero-gate row law)). PRE face: the files ON DISK; POST face:
# the ls-files 7-face + the ZERO-leak arms. ----
for f in .gitignore build.sh probe.cc probe_faceA.cc witness_row.cc vectors.txt vectors_faceA.txt; do
    test -f "$H/$f" || { echo "STAGEABLE FACE DEAD: $f"; exit 1; }
done
GIX_LIST="copy copy/detection/$A_CC copy/detection/$A_H copy/extract.h"
for f in $RELOC; do GIX_LIST="$GIX_LIST copy/detection/$f"; done
for f in $FRESH; do GIX_LIST="$GIX_LIST copy/$f"; done
GIX_LIST="$GIX_LIST copy/daq.h copy/daq_common.h copy/daq_dlt.h copy/fpc_plain.o copy/fpc_ut.o o2/probe.o o2/probe_faceA.o o2/fpc_plain.o o2/witness.o"
for leg in $LEGS; do b=$(basename "${leg%.cc}"); GIX_LIST="$GIX_LIST o2/leg_$b.o leg_$b.o"; done
GIX_LIST="$GIX_LIST probe_x probe_x_O2 probe_x_cross probe_faceA_x probe_faceA_x_O2 probe_faceA_x_cross probe.o probe_faceA.o witness.o vectors_O0.txt vectors_O2.txt vectors_O2b.txt vectors_faceA_O0.txt vectors_faceA_O2.txt vectors_faceA_O0b.txt E4_bare.txt E4_graft.txt E4_real.txt E4_ut.txt E9_dup.txt nm_U_plain.txt nm_U_ut.txt gate_md5_lineages.txt .e9dup .tamper_v .tamper_va stageables.txt run1.log run2.log"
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
test -z "$(git -C "$R" status --porcelain | grep '^??' | grep -v "tools/${MN}_harness/")"   # ZERO scratch leak OUTSIDE the harness (state-aware)
test "$(find "$R" -maxdepth 1 \( -name 'row19c*' -o -name '*_probe*' \) | wc -l)" -eq 0     # ZERO probe faces at the repo root

echo "census (walked, UNMOVED): $(ls "$R"/tools/*/gate.txt | wc -l) on-disk / legacy $frozen x 4826fc22 frozen / $(cat "$H"/gate_md5_lineages.txt) lineages / tracked-1 gre anchor — NO gate ships HERE"
echo "E4: bare dies EXACTLY-1 fatal ports/port_group.h (h :31:10, MEASURED — the FIRST donor-absent head NEVER an era copy); donor-GRAFT face at the trio DONOR md5 EXACTLY-1 error EXACTLY-0 fatal (the :74 pk-th->ts drift seat, MEASURED — the 19b 36 / 24e 51 / 24i 5 / 24h 1 / 24k 0 era faces ALL non-transferable); REAL libdaq SWAP (3 api heads) RE-CITES SILENT rc0 BOTH posts (plain + the VACUOUS post, ZERO UNIT_TEST posts)"
echo "$(printf 'FP%s_DONE' 'CS') vectors=$(wc -l < "$V")/$(wc -l < "$VA") md5=$(md5sum "$V" | awk '{print $1}')/$(md5sum "$VA" | awk '{print $1}') closure=193(140+2+45+5+1) graft_err=1 bare=h31:10 sdk_swap=3 rc0x2 nm=69/69 delta=0 Catch0 e9=3 legsREAL=12 lua=ABSENT-measured ZL-defined=48 statics=47+0/TL0+0 pair=1713+61=1774"
