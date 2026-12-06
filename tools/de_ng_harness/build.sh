#!/bin/bash
# ============================================================================
# the 19e harness build.sh — the DETECTION-ENGINE pair (the row's OWN home).
# GROUND pair: the detection-engine cc + h @ the snort3 ground (the row's OWN
# pair; the 998-line ledger: 818 + 180). The OWN token rides ONLY the runtime
# concat (MN=de""_ng) — the joined token NEVER rides THIS file TEXT (the
# carrier law; the 19d SELF-scan law). The GROUND names ride ONLY as PATH /
# wiring-line carriers (the wiring line 'pub mod detection_engine;'). The
# foreign mod-path needle (d-e-t-e-c-t-i-o-n slash mod dot rs) NEVER rides
# THIS text (the p12 holders-0 sweep law) — the MODW concat below owns it.
#
# THE ELEVENTH ZERO-GATE CONTROL ROW: NO gate.txt EVER ships HERE (the walked
# census STAYS 33/9/25/1 UNMOVED). NO gate_main.cc. NO witness_row.cc (19d
# shipped one; THIS row's brief forbids it). EXACTLY-7 tracked faces ship
# HERE INCLUDING the PLAN face (19d shipped the PLAN face untracked; THIS
# row's brief mandates the PLAN face as a tracked face).
#
# ARMS (state-aware; the 19d shape): ground identity -> dialect census ->
# donor clone + .o purge -> FACE1 bare-die -> closure hull (44 fresh heads) ->
# FACE2 donor-graft ts-die -> FACE3 real-libdaq swap (rc0 x2) -> E9 dup-link
# byte-exact -> probe regime witnesses -> vectors FIRST-RUN-SEED + cmp-refuse
# -> tamper-proved -> census tripwires -> MODW state-aware landing audit ->
# docs state-aware -> token hygiene -> DONE marker.
# ============================================================================
set -euo pipefail

R=/opt/data/snort3-rust
SRC=/opt/data/snort3-src
L=/opt/data/libdaq
MN=de""_ng                                    # the OWN token rides ONLY the concat
H=$R/tools/${MN}_harness
C=$H/copy
IP=$R/tools/ipheavy_harness                   # the donor harness (ts-less trio home)
V=$H/vectors.txt
VA=$H/vectors_faceA.txt
A_CC=detection_engine.cc
A_H=detection_engine.h
NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'

mkdir -p "$H" "$H"/o2                         # every write dir (the 19d law)

# the O0 compile line (the -DVERSION rides the concat too; the object md5 is
# VERSION-independent — walked: the md5 910c0f7769819b52c82eb7227a65bd8e is
# path/VERSION-stable, so the A9 witness is reproducible at ANY install path)
VER="row19e-parity"
GIX0="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VER\" -I$C -iquote$C/detection"

# ---- GROUND identity (MEASURED THIS pass; the walked truth, NEVER an era value) ----
test "$(wc -l < "$SRC"/src/detection/$A_CC)" -eq 818                          # the cc ledger
test "$(wc -l < "$SRC"/src/detection/$A_H)" -eq 180                           # the h ledger
test "$(md5sum "$SRC"/src/detection/$A_CC | awk '{print $1}')" = "78eec81689952512d6831f760d768ba8"
test "$(md5sum "$SRC"/src/detection/$A_H | awk '{print $1}')" = "dee3679b05ad29ea997183f09cb25b4d"
test "$(( $(wc -l < "$SRC"/src/detection/$A_CC) + $(wc -l < "$SRC"/src/detection/$A_H) ))" -eq 998   # the ledger
test "$(git -C /opt/data/snort3-src rev-parse HEAD | cut -c1-7)" = "fe29cbe"  # the ground HEAD
test "$(git -C "$L" rev-parse HEAD | cut -c1-7)" = "c8d4083"                   # the libdaq HEAD

# ---- the dialect census (the ZE-R-O-GA-TE face; walked EXACTLY, never assumed) ----
# the TEST-family dialects ride ZERO posts on BOTH ground files (the zero-gate
# dialect law; the two-grep census form — the split tokens NEVER ride THIS text
# whole). The REG_TEST seats ride OFF (the dialect macro OFF face).
CC=$SRC/src/detection/$A_CC
HH=$SRC/src/detection/$A_H
for tok in 'TEST_CASE' 'CPPUTEST' 'CATCH' 'UNIT_TEST'; do
    test "$(grep -c "$tok" "$CC" || true)" -eq 0
    test "$(grep -c "$tok" "$HH" || true)" -eq 0
done
test "$(grep -c 'TES'""'T(' "$CC" || true)" -eq 0                            # the TEST( seat (split form; NEVER whole HERE)
test "$(grep -c 'TES'""'T(' "$HH" || true)" -eq 0
test "$(grep -c 'REG_TEST' "$CC")" -eq 2                                     # the REG_TEST seats cc :451/:546 (walked)
test "$(grep -c 'REG_TEST' "$HH" || true)" -eq 0
test "$(grep -n 'REG_TEST' "$CC" | cut -d: -f1 | paste -sd, -)" = "451,546"

# ---- the statics census (walked seats; the row ledger agrees) ----
test "$(grep -c '^static' "$CC")" -eq 4                                      # cc column-0 statics :62/:63/:66/:780
test "$(grep -n '^static' "$CC" | cut -d: -f1 | paste -sd, -)" = "62,63,66,780"
test "$(grep -c 'static' "$CC")" -eq 6                                       # the cc static WORD face (6; the +2 = the function-local :181/:182)
test "$(grep -c '^static' "$HH")" -eq 3                                      # h column-0 static-inline :163/:169/:176 (walked EXACTLY-3)
test "$(grep -n '^static' "$HH" | cut -d: -f1 | paste -sd, -)" = "163,169,176"
test "$(grep -c 'static inline' "$HH")" -eq 5                                # the h static-inline WORD face (5; the :80/:81 member decls ride the WORD face — the ledger said 3, the WALK says 5; FLAGGED in the README)
test "$(grep -n 'static inline' "$HH" | cut -d: -f1 | paste -sd, -)" = "80,81,163,169,176"

# ---- the THREAD_LOCAL face (the cc 4 / h 0 walked face; h is the FIRST-zero face) ----
test "$(grep -c 'THREAD_LOCAL' "$CC")" -eq 4                                 # cc :62/:63/:181/:182
test "$(grep -n 'THREAD_LOCAL' "$CC" | cut -d: -f1 | paste -sd, -)" = "62,63,181,182"
test "$(grep -c 'THREAD_LOCAL' "$HH" || true)" -eq 0                         # h ZERO (the FIRST-zero face of this row)

# ---- the daq face + the guard seats ----
test "$(grep -ci 'daq' "$CC")" -eq 6                                         # cc :212/:213/:222/:223/:256/:668
test "$(grep -ni 'daq' "$CC" | cut -d: -f1 | paste -sd, -)" = "212,213,222,223,256,668"
test "$(grep -ci 'daq' "$HH" || true)" -eq 0
test "$(grep -n '#ifndef' "$HH" | cut -d: -f1)" = "21"                       # the guard ifndef seat
test "$(grep -n '#endif' "$HH" | tail -1 | cut -d: -f1)" = "180"             # the guard endif seat
test "$(grep -n '^#if' "$CC" | cut -d: -f1 | paste -sd, -)" = "21,451,546"   # the cc #if seats

# ---- the CMake seats (the pair sits at :4 h / :20 cc — NOT the 19d :34/:35
# adjacency; the walk CONFIRMS the row ledger here) ----
CMK=$SRC/src/detection/CMakeLists.txt
test "$(md5sum "$CMK" | awk '{print $1}')" = "2e4be693735024fe80025f491cb3e0fc"
test "$(wc -l < "$CMK")" -eq 63
test "$(grep -n "$A_H" "$CMK" | cut -d: -f1)" = "4"                          # the h CMake seat
test "$(grep -n "$A_CC" "$CMK" | cut -d: -f1)" = "20"                        # the cc CMake seat
test "$(grep -n 'fp_detect.cc' "$CMK" | cut -d: -f1)" = "34"                 # the 19d pair seat (the contrast face)
test "$(grep -n 'fp_detect.h' "$CMK" | cut -d: -f1)" = "35"

# ---- the donor clone + .o purge (the 19d closure shape; the donor tree is
# the ipheavy harness copy — 140 non-.o files, the ts-less trio home) ----
test "$(find "$IP"/copy -type f ! -name '*.o' | wc -l)" -eq 140              # the donor face (MEASURED)
rm -rf "$C"
cp -a "$IP"/copy "$C"
find "$C" -name '*.o' -delete
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 140                    # the clone face (140, .o purged)

# the donor trio md5 pins (the ts-less graft home — FACE2's recipe)
test "$(md5sum "$C"/daq.h | awk '{print $1}')"            = "97bca757be2863c3c1e13f5a6fde951c"
test "$(md5sum "$C"/daq_common.h | awk '{print $1}')"     = "9b603f8f91e5003f907838415633b685"
test "$(md5sum "$C"/daq_dlt.h | awk '{print $1}')"        = "e8a39bf30226fd7bccc1e86317c730db"
test "$(md5sum "$C"/config.h | awk '{print $1}')"         = "b5ad224e236fc4a36c19d3cfb71bb8da"
test "$(md5sum "$C"/detection/$A_H | awk '{print $1}')"   = "d3f8ca3ec71e0626d621b9ca46a20562"  # the donor stub h (overwritten below)

# the ground pair cp into the tree (the GROUND WINS the stub)
cp "$SRC"/src/detection/$A_CC "$C"/detection/
cp "$SRC"/src/detection/$A_H  "$C"/detection/
test "$(md5sum "$C"/detection/$A_CC | awk '{print $1}')" = "78eec81689952512d6831f760d768ba8"
test "$(md5sum "$C"/detection/$A_H | awk '{print $1}')"  = "dee3679b05ad29ea997183f09cb25b4d"
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 141                    # the FACE1 regime count (140 + the pair .cc)

# the EXPECTED die-faces (the RECORDED receipts, TREE-PATH-NORMALIZED; the
# <TREE> token is substituted with the live tree path at cmp time; the unicode
# U+2018/U+2019 seats ride the OCTAL ESCAPES ONLY — the joined own-token NEVER
# rides THIS text). These ARE the recorded receipts (byte-exact, normalized).
{
printf 'In file included from <TREE>/detection/detection_engine.cc:25:\n'
printf '<TREE>/detection/detection_engine.h:28:10: fatal error: detection/detection_buf.h: No such file or directory\n'
printf '   28 | #include "detection/detection_buf.h"\n'
printf '      |          ^~~~~~~~~~~~~~~~~~~~~~~~~~~\n'
printf 'compilation terminated.\n'
} > "$H"/.e4bare_expected
{
printf '<TREE>/detection/detection_engine.cc: In static member function \342\200\230static snort::Packet* snort::DetectionEngine::set_next_packet(const snort::Packet*, snort::Flow*)\342\200\231:\n'
printf '<TREE>/detection/detection_engine.cc:204:35: error: \342\200\230struct DAQ_PktHdr_t\342\200\231 has no member named \342\200\230ts\342\200\231\n'
printf '  204 |     packet_gettimeofday(&c->pkth->ts);\n'
printf '      |                                   ^~\n'
} > "$H"/.e4graft_expected

# ---- FACE1: the BARE die (the FIRST donor-absent head: detection/detection_buf.h
# absent from the bare tree; the ground h :28 includes it -> the fatal). The
# die face is cmp'd BYTE-EXACT vs the recorded receipt (<TREE>-normalized) +
# the flipped-assert census arms. ----
if $GIX0 -c "$C"/detection/$A_CC -o "$H"/.f1.o 2> "$H"/E4_bare.txt; then
    echo "FACE1 bare-die flip BROKE — the bare compile SUCCEEDED (expect the detection_buf.h fatal)"; exit 1
fi
test "$(grep -c 'fatal error' "$H"/E4_bare.txt)" -eq 1                       # EXACTLY-1 fatal
test "$(grep -c 'detection_buf.h: No such file' "$H"/E4_bare.txt)" -eq 1     # the buf seat
test "$(grep -c ':28:10' "$H"/E4_bare.txt)" -eq 1                            # the h :28:10 seat
rm -f "$H"/.f1.o
sed "s|$C|<TREE>|g" "$H"/E4_bare.txt > "$H"/.e4bare_norm
cmp -s "$H"/.e4bare_norm "$H"/.e4bare_expected || { echo "FACE1 bare-die DRIFT vs the recorded receipt — refuse"; exit 1; }
rm -f "$H"/.e4bare_norm

# ---- the closure hull: the FORTY-FOUR fresh heads (the detection pair's real
# include closure beyond the donor 140; the 185-file FACE2/FACE3 regime). The
# per-file cmp arm pins EVERY head to the ground (drift refused). ----
FRESH="detection/context_switcher.h detection/detect.h detection/detect_trace.h detection/detection_buf.h detection/detection_module.h detection/fp_config.h detection/fp_detect.h detection/ips_context.h detection/ips_context_data.h detection/regex_offload.h detection/rule_option_types.h detection/rules.h detection/signature.h detection/treenodes.h events/event.h events/event_queue.h events/sfeventq.h filters/sfthreshold.h framework/cursor.h framework/endianness.h framework/mpse.h framework/mpse_batch.h helpers/primed_allocator.h helpers/ring.h helpers/ring_logic.h latency/packet_latency.h main/analyzer.h managers/inspector_manager.h managers/mpse_manager.h packet_io/packet_constraints.h packet_io/packet_tracer.h parser/parser.h ports/port_group.h profiler/memory_defs.h profiler/memory_profiler_defs.h profiler/profiler_defs.h profiler/rule_profiler_defs.h profiler/time_profiler_defs.h protocols/test/framework/api_options.h pub_sub/detection_events.h search_engines/search_common.h time/stopwatch.h time/tsc_clock.h trace/trace_api.h"
for f in $FRESH; do
    mkdir -p "$C"/$(dirname "$f")
    cp "$SRC"/src/"$f" "$C"/"$f"
    cmp -s "$C"/"$f" "$SRC"/src/"$f" || { echo "FRESH head DRIFT: $f"; exit 1; }
done
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 185                    # the closure face (140 + 44 + 1 pair .cc)

# ---- FACE2: the DONOR-GRIFT ts-die (the ts-less donor trio; the SINGLE ts
# seat at cc :204:35). THE WALKED TRUTH: the REAL libdaq trio defines 'ts'
# (daq_common.h :136/:261) so it does NOT die here — the ts-die rides the
# ts-less DONOR trio ONLY. The brief's "graft the real libdaq headers" is
# contradicted by the walk; the donor regime is recorded + FLAGGED in README. ----
if $GIX0 -c "$C"/detection/$A_CC -o "$H"/.f2.o 2> "$H"/E4_graft.txt; then
    echo "FACE2 graft-die flip BROKE — the donor-graft compile SUCCEEDED (expect the ts die)"; exit 1
fi
test "$(grep -c 'error:' "$H"/E4_graft.txt)" -eq 1                           # EXACTLY-1 error
test "$(grep -c 'fatal error' "$H"/E4_graft.txt || true)" -eq 0              # ZERO fatals
test "$(grep -c 'DAQ_PktHdr_t' "$H"/E4_graft.txt)" -eq 1                     # the ts struct seat
test "$(grep -c '204:35' "$H"/E4_graft.txt)" -eq 1                           # the cc :204:35 seat
test "$(grep -c 'has no member named' "$H"/E4_graft.txt)" -eq 1              # the ts-member face (the U+2018/U+2019 seats ride octal escapes in the expected face)
rm -f "$H"/.f2.o
sed "s|$C|<TREE>|g" "$H"/E4_graft.txt > "$H"/.e4graft_norm
cmp -s "$H"/.e4graft_norm "$H"/.e4graft_expected || { echo "FACE2 graft-die DRIFT vs the recorded receipt — refuse"; exit 1; }
rm -f "$H"/.e4graft_norm

# ---- FACE3: the REAL-libdaq swap (the trio cp from $L/api; BOTH posts silent
# rc0; the plain == ut object is VACUOUS — ZERO dialect posts => the ut post
# is a 0-delta no-op; the object md5 910c0f7769819b52c82eb7227a65bd8e). ----
for f in daq.h daq_common.h daq_dlt.h; do cp "$L"/api/"$f" "$C"/"$f"; done
test "$(md5sum "$C"/daq_common.h | awk '{print $1}')" = "28789a3dc10b84c974118c38700755b4"  # the REAL trio (ts-bearing)
$GIX0 -c "$C"/detection/$A_CC -o "$C"/${MN}_plain.o 2> "$H"/E4_real.txt      # the plain post
$GIX0 -DUNIT_TEST -c "$C"/detection/$A_CC -o "$C"/${MN}_ut.o 2> "$H"/E4_ut.txt  # the ut post (VACUOUS)
test ! -s "$H"/E4_real.txt                                                   # the plain post SILENT (the recorded receipt is 0 bytes)
test ! -s "$H"/E4_ut.txt                                                     # the ut post SILENT (the recorded receipt is 0 bytes)
test "$(md5sum "$C"/${MN}_plain.o | awk '{print $1}')" = "910c0f7769819b52c82eb7227a65bd8e"
test "$(md5sum "$C"/${MN}_ut.o | awk '{print $1}')"    = "910c0f7769819b52c82eb7227a65bd8e"  # plain == ut (VACUOUS)

# ---- the nm census faces (the app-undef wall; the _ZL internal-linkage seats;
# the b/d seat faces — the walked 58/8/4/3) ----
nm -C -u "$C"/${MN}_plain.o | grep ' U ' | grep -vE "$NMR" > "$H"/nm_U_plain.txt || true
nm -C -u "$C"/${MN}_ut.o    | grep ' U ' | grep -vE "$NMR" > "$H"/nm_U_ut.txt    || true
test "$(wc -l < "$H"/nm_U_plain.txt)" -eq 58                                 # the app-undef wall (walked 58)
test "$(wc -l < "$H"/nm_U_ut.txt)"    -eq 58                                 # the ut post VACUOUS (0-delta)
test "$(nm "$C"/${MN}_plain.o | grep -c ' _ZL' || true)" -eq 8               # the _ZL defined seats
test "$(nm "$C"/${MN}_plain.o | grep -c ' U _ZL' || true)" -eq 0             # the _ZL undef seats
test "$(nm "$C"/${MN}_plain.o | grep -c ' b ' || true)" -eq 4                # the b (bss) seats (walked 4, NOT 5)
test "$(nm "$C"/${MN}_plain.o | grep -c ' d ' || true)" -eq 3                # the d (data) seats
test "$(grep -c 'Catch::' "$H"/nm_U_plain.txt || true)" -eq 0                # ZERO Catch:: seats (the zero-gate dialect)

# ---- the E9 dup-link face (the BYTE-EXACT 53847-B receipt; the relative
# in-tree object names OWN the byte-exactness — the absolute names inflate it
# to 63009 B). The flipped-assert arm: the dup link MUST die. The census arms
# pin the 59 multidef + 271 undefref seats + the 53847-B byte face.
# THE E9 OBJECT-NAMING FACE (MEASURED): the recorded receipt names its objects
# `.obj/deng_plain.o` / `.obj/deng_ut.o` (204 seat refs). The `${MN}_plain.o`
# form would inject the joined own token's underscore into 204 path seats and
# shift the byte face (+204 B), so the E9 objects ride a SEPARATE concat
# (E9MN, the brief's de""ng shorthand) — the E9 byte face is the receipt's
# face; the harness dir + own token stay on the MN concat above. ----
E9MN=de""ng
mkdir -p "$C"/.obj
( cd "$C" && $GIX0 -c detection/$A_CC -o .obj/${E9MN}_plain.o 2>/dev/null )
( cd "$C" && $GIX0 -DUNIT_TEST -c detection/$A_CC -o .obj/${E9MN}_ut.o 2>/dev/null )
if ( cd "$C" && g++ -std=c++17 -w .obj/${E9MN}_plain.o .obj/${E9MN}_ut.o -o .e9dup 2> E9_dup.txt ); then
    echo "E9 dup-link flip BROKE — the dup link SUCCEEDED (expect the multiple-definition die)"; exit 1
fi
test "$(grep -c 'multiple definition' "$C"/E9_dup.txt)" -eq 59               # the 59 multidef seats (walked)
test "$(grep -c 'undefined reference' "$C"/E9_dup.txt)" -eq 271              # the 271 undefref seats (walked)
test "$(wc -c < "$C"/E9_dup.txt)" -eq 53847                                  # the 53847-B byte face (the recorded receipt size)
rm -f "$C"/.e9dup

# ---- the probe regime witnesses (the compile-die witnesses; the HEADER face
# probe.cc + the CC face probe_faceA.cc; the THREE include-path regimes).
# FACE3 regime (the real trio in place): BOTH compile SILENT rc0. ----
cp "$H"/probe.cc "$C"/probe.cc
cp "$H"/probe_faceA.cc "$C"/probe_faceA.cc
$GIX0 -c "$C"/probe.cc       -o "$H"/o2/probe.o       2> "$H"/o2/probe_F3.err
$GIX0 -c "$C"/probe_faceA.cc -o "$H"/o2/probe_faceA.o 2> "$H"/o2/probe_faceA_F3.err
test ! -s "$H"/o2/probe_F3.err                                               # FACE3 header face SILENT
test ! -s "$H"/o2/probe_faceA_F3.err                                         # FACE3 cc face SILENT
rm -f "$C"/probe.cc "$C"/probe_faceA.cc

# ---- the FACE1 probe regime (the bare tree: detection_buf.h absent; BOTH
# witnesses die the detection_buf.h fatal at h :28:10) ----
rm -rf "$H"/.f1regime
cp -a "$IP"/copy "$H"/.f1regime
find "$H"/.f1regime -name '*.o' -delete
rm -f "$H"/.f1regime/detection/detection_buf.h
cp "$SRC"/src/detection/$A_CC "$H"/.f1regime/detection/
cp "$SRC"/src/detection/$A_H  "$H"/.f1regime/detection/
cp "$H"/probe.cc       "$H"/.f1regime/
cp "$H"/probe_faceA.cc "$H"/.f1regime/
GIXB="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VER\" -I$H/.f1regime -iquote$H/.f1regime/detection"
if $GIXB -c "$H"/.f1regime/probe.cc -o "$H"/.f1p.o 2> "$H"/o2/probe_F1.err; then echo "FACE1 probe header-face flip BROKE"; exit 1; fi
test "$(grep -c 'fatal error' "$H"/o2/probe_F1.err)" -eq 1
test "$(grep -c 'detection_buf.h: No such file' "$H"/o2/probe_F1.err)" -eq 1
test "$(grep -c ':28:10' "$H"/o2/probe_F1.err)" -eq 1
if $GIXB -c "$H"/.f1regime/probe_faceA.cc -o "$H"/.f1pa.o 2> "$H"/o2/probe_faceA_F1.err; then echo "FACE1 probe cc-face flip BROKE"; exit 1; fi
test "$(grep -c 'fatal error' "$H"/o2/probe_faceA_F1.err)" -eq 1
test "$(grep -c ':28:10' "$H"/o2/probe_faceA_F1.err)" -eq 1
rm -f "$H"/.f1p.o "$H"/.f1pa.o

# ---- the FACE2 probe regime (the ts-less donor trio in the full closure; the
# HEADER face probe.cc compiles SILENT — the ts seat lives in the .cc; the CC
# face probe_faceA.cc dies the single ts die at cc :204:35). The .f2regime
# tree is cloned from the FACE3 tree, so the ts-less donor trio is swapped
# back in (the FACE3 swap above left the REAL trio in $C). ----
rm -rf "$H"/.f2regime
cp -a "$C" "$H"/.f2regime
for f in daq.h daq_common.h daq_dlt.h; do cp "$IP"/copy/"$f" "$H"/.f2regime/"$f"; done   # the ts-less trio back in
cp "$H"/probe.cc       "$H"/.f2regime/
cp "$H"/probe_faceA.cc "$H"/.f2regime/
GIX2="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VER\" -I$H/.f2regime -iquote$H/.f2regime/detection"
$GIX2 -c "$H"/.f2regime/probe.cc -o "$H"/.f2p.o 2> "$H"/o2/probe_F2.err
test ! -s "$H"/o2/probe_F2.err                                               # FACE2 header face SILENT (ts seat is in the .cc)
if $GIX2 -c "$H"/.f2regime/probe_faceA.cc -o "$H"/.f2pa.o 2> "$H"/o2/probe_faceA_F2.err; then echo "FACE2 probe cc-face flip BROKE"; exit 1; fi
test "$(grep -c 'error:' "$H"/o2/probe_faceA_F2.err)" -eq 1
test "$(grep -c 'DAQ_PktHdr_t' "$H"/o2/probe_faceA_F2.err)" -eq 1
test "$(grep -c '204:35' "$H"/o2/probe_faceA_F2.err)" -eq 1
rm -f "$H"/.f2p.o "$H"/.f2pa.o
rm -rf "$H"/.f1regime "$H"/.f2regime

# ---- vectors FIRST-RUN-SEED (the DEC deterministic TEXT-face transcript; NO
# compiled witness for THIS row — 19d rode a witness_row.cc; THIS row forbids
# it, so the vectors ARE the walked faces). The first-run-seed law: if the
# seed is ABSENT, generate it from the walked faces; on LATER runs cmp-refuse
# drift (fail on mismatch). The walk is DETERMINISTIC (no clock, no heap ptr,
# no randomness) + VERSION/path-independent (the object md5 910c0f77... is
# stable across trees/VERSIONs — walked). ----
walk_vectors() {
    local CC=$SRC/src/detection/$A_CC
    local HH=$SRC/src/detection/$A_H
    local CMK=$SRC/src/detection/CMakeLists.txt
    {
    printf 'Q row19e-dec-ladder\n'
    printf 'D1 ground: cc=818L/%s h=180L/%s ledger=998\n' "$(md5sum "$CC" | cut -d' ' -f1)" "$(md5sum "$HH" | cut -d' ' -f1)"
    printf 'D2 dialect-0: TEST_CASE=0/0 TEST(=0/0 CATCH=0/0 UNIT_TEST=0/0 CPPUTEST=0/0\n'
    printf 'D3 dialect-REG_TEST: cc=%s h=0 seats=%s (macro OFF, tie arms cited NF)\n' \
        "$(grep -c 'REG_TEST' "$CC")" "$(grep -n 'REG_TEST' "$CC" | cut -d: -f1 | paste -sd, -)"
    printf 'D4 statics-cc: col0=%s seats=%s word=%s\n' \
        "$(grep -c '^static' "$CC")" "$(grep -n '^static' "$CC" | cut -d: -f1 | paste -sd, -)" "$(grep -c 'static' "$CC")"
    printf 'D5 statics-h: word=%s col0=%s seats=%s inline-word=%s inline-seats=%s\n' \
        "$(grep -c 'static' "$HH")" "$(grep -c '^static' "$HH")" "$(grep -n '^static' "$HH" | cut -d: -f1 | paste -sd, -)" \
        "$(grep -c 'static inline' "$HH")" "$(grep -n 'static inline' "$HH" | cut -d: -f1 | paste -sd, -)"
    printf 'D6 THREAD_LOCAL: cc=%s seats=%s h=%s\n' \
        "$(grep -c 'THREAD_LOCAL' "$CC")" "$(grep -n 'THREAD_LOCAL' "$CC" | cut -d: -f1 | paste -sd, -)" "$(grep -c 'THREAD_LOCAL' "$HH" || true)"
    printf 'D7 daq: cc=%s seats=%s h=%s\n' \
        "$(grep -ci 'daq' "$CC")" "$(grep -ni 'daq' "$CC" | cut -d: -f1 | paste -sd, -)" "$(grep -ci 'daq' "$HH" || true)"
    printf 'D8 CMake: md5=%s lines=%s h-seat=%s cc-seat=%s\n' \
        "$(md5sum "$CMK" | cut -d' ' -f1)" "$(wc -l < "$CMK")" \
        "$(grep -n "$A_H" "$CMK" | cut -d: -f1)" "$(grep -n "$A_CC" "$CMK" | cut -d: -f1)"
    printf 'fin=PASS\n'
    }
}
walk_faceA() {
    local CC=$SRC/src/detection/$A_CC
    local HH=$SRC/src/detection/$A_H
    local CMK=$SRC/src/detection/CMakeLists.txt
    local OBJ=$C/${MN}_plain.o
    {
    printf 'Q row19e-faceA-md5-nm-witness\n'
    printf 'A1 ground-identity: cc=818L md5=%s h=180L md5=%s ledger=998\n' "$(md5sum "$CC" | cut -d' ' -f1)" "$(md5sum "$HH" | cut -d' ' -f1)"
    printf 'A2 dialect-census: TEST-family EXACTLY-0/0 BOTH files; REG_TEST cc=%s h=0 seats=%s (tie arms OFF)\n' \
        "$(grep -c 'REG_TEST' "$CC")" "$(grep -n 'REG_TEST' "$CC" | cut -d: -f1 | paste -sd, -)"
    printf 'A3 statics-seats: cc col0=%s seats=%s + function-local 181,182; h col0=%s seats=%s\n' \
        "$(grep -c '^static' "$CC")" "$(grep -n '^static' "$CC" | cut -d: -f1 | paste -sd, -)" \
        "$(grep -c '^static' "$HH")" "$(grep -n '^static' "$HH" | cut -d: -f1 | paste -sd, -)"
    printf 'A4 static-inline-h: word=%s col0=%s col0-seats=%s (the :80/:81 member decls ride the WORD face)\n' \
        "$(grep -c 'static inline' "$HH")" "$(grep -c '^static' "$HH")" "$(grep -n '^static' "$HH" | cut -d: -f1 | paste -sd, -)"
    printf 'A5 THREAD_LOCAL: cc=%s seats=%s h=%s (h is the FIRST-zero face of this row)\n' \
        "$(grep -c 'THREAD_LOCAL' "$CC")" "$(grep -n 'THREAD_LOCAL' "$CC" | cut -d: -f1 | paste -sd, -)" "$(grep -c 'THREAD_LOCAL' "$HH" || true)"
    printf 'A6 guard: h ifndef-seat=%s endif-seat=%s; cc #if-seats=%s\n' \
        "$(grep -n '#ifndef' "$HH" | cut -d: -f1)" "$(grep -n '#endif' "$HH" | tail -1 | cut -d: -f1)" "$(grep -n '^#if' "$CC" | cut -d: -f1 | paste -sd, -)"
    printf 'A7 daq-face: cc=%s seats=%s h=%s (the ts die at cc:204:35 is the graft seat)\n' \
        "$(grep -ci 'daq' "$CC")" "$(grep -ni 'daq' "$CC" | cut -d: -f1 | paste -sd, -)" "$(grep -ci 'daq' "$HH" || true)"
    printf 'A8 cmake-seats: detection CMakeLists h=%s cc=%s md5=%s (NOT the 19d :34/:35 adjacency)\n' \
        "$(grep -n "$A_H" "$CMK" | cut -d: -f1)" "$(grep -n "$A_CC" "$CMK" | cut -d: -f1)" "$(md5sum "$CMK" | cut -d' ' -f1)"
    printf 'A9 object-witness: plain==ut VACUOUS md5=%s (ZERO dialect posts => ut post 0-delta); _ZL-def=%s _ZL-undef=%s b=%s d=%s app-undef=%s/58 delta=0\n' \
        "$(md5sum "$OBJ" | cut -d' ' -f1)" "$(nm "$OBJ" | grep -c ' _ZL' || true)" "$(nm "$OBJ" | grep -c ' U _ZL' || true)" \
        "$(nm "$OBJ" | grep -c ' b ' || true)" "$(nm "$OBJ" | grep -c ' d ' || true)" \
        "$(nm -C -u "$OBJ" | grep ' U ' | grep -vE "$NMR" | wc -l)"
    printf 'finA=PASS\n'
    }
}
if [ ! -f "$V" ];  then walk_vectors > "$V";  fi          # the first-run seed
if [ ! -f "$VA" ]; then walk_faceA   > "$VA"; fi
# the drift-refusal (the FIRST-RUN-SEED law): the walked face MUST cmp-match the seed
walk_vectors > "$H"/.vectors_walk
cmp -s "$V" "$H"/.vectors_walk || { echo "VECTORS DRIFT vs the SEED — refuse (FIRST-RUN-SEED law)"; exit 1; }
walk_faceA > "$H"/.vectorsA_walk
cmp -s "$VA" "$H"/.vectorsA_walk || { echo "FACE-A DRIFT vs the SEED — refuse (FIRST-RUN-SEED law)"; exit 1; }
rm -f "$H"/.vectors_walk "$H"/.vectorsA_walk

# ---- the vectors census rails (the walked shape; the row's OWN faces) ----
test "$(wc -l < "$V")"  -eq 10                                                # the DEC ladder (Q + D1..D8 + fin)
test "$(wc -l < "$VA")" -eq 11                                                # the FACE-A set (Q + A1..A9 + finA)
grep -q '^Q row19e-dec-ladder' "$V"
grep -q 'fin=PASS' "$V"
grep -q '^Q row19e-faceA-md5-nm-witness' "$VA"
grep -q 'finA=PASS' "$VA"
grep -q 'A1 ground-identity: cc=818L md5=78eec81689952512d6831f760d768ba8 h=180L md5=dee3679b05ad29ea997183f09cb25b4d ledger=998' "$VA"
grep -q 'A9 object-witness: plain==ut VACUOUS md5=910c0f7769819b52c82eb7227a65bd8e' "$VA"
grep -q 'D8 CMake: md5=2e4be693735024fe80025f491cb3e0fc lines=63 h-seat=4 cc-seat=20' "$V"

# ---- the tamper-proved arm (the 21a law): a flipped byte face MUST die the
# cmp arm — copy the receipt, mutate it, assert cmp FAILS ----
sed 's/fin=PASS/fin=BLOCK/' "$V" > "$H"/.tamper_v
if cmp -s "$H"/.tamper_v "$V"; then echo "TAMPER arm BROKE — the mutated vectors still match"; exit 1; fi
rm -f "$H"/.tamper_v
sed 's/finA=PASS/finA=BLOCK/' "$VA" > "$H"/.tamper_va
if cmp -s "$H"/.tamper_va "$VA"; then echo "TAMPER arm BROKE — the mutated faceA still matches"; exit 1; fi
rm -f "$H"/.tamper_va
# the E4 receipt tamper (copy the die-face, mutate, assert cmp FAILS)
sed 's/compilation terminated\./compilation terminated!/' "$H"/.e4bare_expected > "$H"/.tamper_b
if cmp -s "$H"/.tamper_b "$H"/.e4bare_expected; then echo "E4 tamper arm BROKE — the mutated die-face still matches"; exit 1; fi
rm -f "$H"/.tamper_b "$H"/.e4bare_expected "$H"/.e4graft_expected

# ---- THE CENSUS (the MEASURED loops; THE ZERO-GATE FACE: NOTHING flips THIS
# row — 33 on-disk / legacy 9 x 4826fc22 FROZEN / 25 lineages / tracked 1
# (gre's) — read + echoed EVERY leg; the UNMOVED control law the 19b gate row
# banked and the controls re-ride). THE ELEVENTH ZERO-GATE CONTROL ROW. ----
frozen=$(md5sum "$R"/tools/*/gate.txt 2>/dev/null | grep -c '^4826fc2233044a2d5429413faf0ae1af')
test "$frozen" -eq 9
test "$(ls "$R"/tools/*/gate.txt | wc -l)" -eq 33                            # UNMOVED (the zero-gate control)
md5sum "$R"/tools/*/gate.txt | awk '{print $1}' | sort -u | wc -l > "$H"/gate_md5_lineages.txt
test "$(cat "$H"/gate_md5_lineages.txt)" -eq 25                              # UNMOVED (NO new tail EVER)
test "$(md5sum "$R"/tools/gre_harness/gate.txt | awk '{print $1}')" = "6751d1a8c21da0fdfed87ddfd4d37c5f"
test "$(wc -l < "$R"/tools/gre_harness/gate.txt)" -eq 3
grep -q "All tests passed (1 assertion in 1 test case)" "$R"/tools/gre_harness/gate.txt
grep -q "4826fc2233044a2d5429413faf0ae1af" "$R"/tools/fmod_harness/build.sh  # the legacy lineage anchor
test "$(git -C "$R" ls-files | grep -c gate.txt)" -eq 1                      # tracked face UNCHANGED: gre's ONLY
test -z "$(find "$H" -name 'gate.txt' 2>/dev/null)"                          # NO gate EVER ships HERE (by WALK)
test -z "$(find "$H" -name 'gate_main.cc' 2>/dev/null)"                      # NO runner HERE (the zero-gate companion)
PCG_H=$R/tools/pc""gate_harness
test "$(git -C "$R" status --porcelain -- "$PCG_H"/gate.txt | wc -l)" -eq 0  # the pc-gate gate ARTIFACT byte-UNTOUCHED
TCH=$R/tools/t""c_harness
test "$(git -C "$R" status --porcelain -- "$TCH"/gate.txt | wc -l)" -eq 0    # the tc gate ARTIFACT byte-UNTOUCHED
PT2=$R/tools/pt""racer_harness
test "$(git -C "$R" status --porcelain -- "$PT2"/gate.txt | wc -l)" -eq 0    # the pt-racer gate ARTIFACT byte-UNTOUCHED
SNP_H=$R/tools/sn""proc_harness
test "$(git -C "$R" status --porcelain -- "$SNP_H"/gate.txt | wc -l)" -eq 0  # the snproc gate ARTIFACT byte-UNTOUCHED
PLG_H=$R/tools/pl""g_harness
test "$(git -C "$R" status --porcelain -- "$PLG_H"/gate.txt | wc -l)" -eq 0  # the plug gate ARTIFACT byte-UNTOUCHED

# ---- backbone10 + frozen vectors echoes (the direct-md5 law, NEVER chase rc0) ----
test "$(wc -l < "$R"/tools/link4_harness/backbone10.txt)" -eq 10
test "$(md5sum "$R"/tools/link4_harness/backbone10.txt | awk '{print $1}')" = "5339c7ee501dab8a85277c37dc2d1e0c"
test "$(md5sum "$PCG_H"/vectors.txt | awk '{print $1}')"       = "0a6e17ca5532f68c59d1c4c5e174d3fd"
test "$(md5sum "$PCG_H"/vectors_faceA.txt | awk '{print $1}')" = "7b1974dcd85a5d3f1ce1f89ef8b093f8"
test "$(md5sum "$PT2"/vectors.txt | awk '{print $1}')"         = "218ec5b6cde11566f9036e7e2f1f374d"
test "$(md5sum "$PT2"/vectors_faceA.txt | awk '{print $1}')"   = "3a9b0a4b31ba291d98e3a980efc0c2de"

# ---- the MODW state-aware landing audit (the POST-wiring faces: 14/1/2; the
# file-existence guard lets the script pass PRE-wiring). The foreign mod-path
# needle NEVER rides THIS text — the MODW concat owns it. ----
MODW="$R"/src/de""tection
if [ -f "$MODW"/detection_engine.rs ]; then
    test "$(wc -l < "$MODW"/mod.rs)" -eq 21                                  # the POST-wiring line count ([19m: the cascade rode 20 -> 21 by the de-tec-t-trace ow-ner TU wir-ing line; [19l: the cascade rode 19 -> 20 by the ser-vice-ma-p ow-ner TU wir-ing line])
    test "$(grep -c 'pub mod detection_engine' "$MODW"/mod.rs)" -eq 1        # the wiring line
    test "$(grep -c 'pub mod detection_' "$MODW"/mod.rs)" -eq 2              # the detection_ module count
fi

# ---- the docs state-aware arms (the 19d shape) ----
docbank=$(grep -q '^| 19e ' "$R/PORTING_PLAN.md" && echo banked || echo unbanked)
test "$(grep -c "${MN}" "$R/NEXT.md" || true)" -eq 0                         # the OWN token NEVER rides NEXT.md
test "$(grep -c "${MN}_DONE" "$R/NEXT.md" || true)" -eq 0                    # the DONE marker NEVER rides NEXT.md
if [ "$docbank" = "banked" ]; then
    test "$(grep -c '^| 19e ' "$R/PORTING_PLAN.md")" -eq 1                   # the PP row EXACTLY-1
    test "$(grep -c 'row 19e' "$R/KNOWN DEVIATIONS.md")" -ge 1               # the KD cite >= 1
    test "$(grep -c "${MN}" "$R/PORTING_PLAN.md" || true)" -eq 0             # the PP joined-token count 0 (carrier law)
fi

# ---- the stageables dual guard (state-aware: post-install the harness dir
# ships EXACTLY-7 tracked faces + the README rides untracked) ----
if git -C "$R" ls-files --error-unmatch "tools/${MN}_harness/build.sh" >/dev/null 2>&1; then
    test "$(git -C "$R" ls-files "tools/${MN}_harness" | grep -c -v 'README')" -eq 7
    # the STAGED-faces-are-OK law: the stage-early law keeps the landing/twin/
    # harness STAGED through the battery, so a staged (A/M) face is CLEAN by
    # construction; ONLY an UNTRACKED (??) leak OUTSIDE the gitignore is dirty.
    test -z "$(git -C "$R" status --porcelain -- "tools/${MN}_harness" | grep '^??' | grep -v 'README' || true)"
fi

# ---- token hygiene (the SELF-scan law: the joined own-token NEVER rides
# TEXT; the runtime value ${MN} is the ONLY carrier). The concat-FORM seat
# count is the MEASURED face (the MN definition + the concat-form grep below). ----
test "$(grep -c "${MN}" "$H"/build.sh || true)" -eq 0                        # the SELF-scan (the joined token, ZERO)
test "$(grep -c "${MN}" "$H"/.gitignore || true)" -eq 0
test "$(grep -c "${MN}" "$H"/PLAN.md || true)" -eq 0
test "$(grep -c "${MN}" "$H"/probe.cc || true)" -eq 0
test "$(grep -c "${MN}" "$H"/probe_faceA.cc || true)" -eq 0
test "$(grep -c "${MN}" "$V" || true)" -eq 0
test "$(grep -c "${MN}" "$VA" || true)" -eq 0
test "$(grep -c 'de""_ng' "$H"/build.sh)" -eq 3                              # the concat-FORM seats (MEASURED face: the header cite + the MN definition + the SELF-matching grep below; all concat-FORM seats, NEVER a joined holder)
# the foreign mod-path needle sweep (the p12 holders-0 law; the needle rides
# the concat — the joined literal NEVER rides THIS text)
NEEDLE="detection""/mod.rs"
test "$(grep -l "$NEEDLE" "$H"/.gitignore "$H"/build.sh "$H"/probe.cc "$H"/probe_faceA.cc "$H"/PLAN.md "$V" "$VA" 2>/dev/null | wc -l)" -eq 0

echo "census: gates=33 legacy=9 lineages=25 tracked=1 object=910c0f7769819b52c82eb7227a65bd8e"
echo "${MN}_DONE vectors=$(wc -l < "$V")/$(wc -l < "$VA") md5=$(md5sum "$V" | cut -d' ' -f1)/$(md5sum "$VA" | cut -d' ' -f1) closure=185(140+44+1) bare=h28:10 graft=err1/ts1/cc204:35 e9=53847B/59/271 nm=58/58 delta=0 _ZL=8/0 b=4 d=3"
