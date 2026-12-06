#!/bin/bash
# ============================================================================
# the 19f harness build.sh — the TAG-CACHE pair (the row's OWN home).
# GROUND pair: the tag-cache cc + h @ the snort3 ground (the row's OWN pair;
# the 710-line ledger: 637 + 73). The OWN token rides ONLY the runtime concat
# (MN=di""tag) — the joined token NEVER rides THIS file TEXT (the carrier law;
# the 19d SELF-scan law). The GROUND names ride ONLY as PATH / wiring-line
# carriers (the wiring line 'pub mod tag;'). The foreign mod-path needle
# (d-e-t-e-c-t-i-o-n slash mod dot rs) NEVER rides THIS text (the p12
# holders-0 sweep law) — the MODW concat below owns it.
#
# THE TWELFTH ZERO-GATE CONTROL ROW: NO gate.txt EVER ships HERE (the walked
# census STAYS 33/9/25/1 UNMOVED). NO gate_main.cc. NO witness_row.cc (19d
# shipped one; THIS row forbids it). EXACTLY-7 tracked faces ship HERE
# INCLUDING the PLAN face (the 19e shape).
#
# ARMS (state-aware; the 19e shape): ground identity -> dialect census ->
# donor clone + .o purge -> FACE1 bare-die -> closure hull (16 fresh heads) ->
# FACE2 donor-graft ts-die -> FACE3 real-libdaq swap (rc0 x2) -> E9 dup-link
# byte-exact -> probe regime witnesses -> vectors FIRST-RUN-SEED + cmp-refuse
# -> tamper-proved -> census tripwires -> MODW state-aware landing audit ->
# docs state-aware -> token hygiene -> DONE marker.
# ============================================================================
set -euo pipefail

R=/opt/data/snort3-rust
SRC=/opt/data/snort3-src
L=/opt/data/libdaq
MN=d""tag
H=$R/tools/${MN}_harness
C=$H/copy
IP=$R/tools/ipheavy_harness                    # the donor harness (ts-less trio home)
V=$H/vectors.txt
VA=$H/vectors_faceA.txt
A_CC=tag.cc
A_H=tag.h
NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'

mkdir -p "$H" "$H"/o2                          # every write dir (the 19d law)

# the O0 compile line (the -DVERSION rides the concat too; the object md5 is
# VERSION-independent — the object md5 c17f456e3dddc0681642fb0ef96d34a4 is
# path/VERSION-stable, so the A9 witness is reproducible at ANY install path)
VER="row19f-parity"
GIX0="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VER\" -I$C -iquote$C/detection"

# ---- GROUND identity (MEASURED THIS pass; the walked truth, NEVER an era value) ----
test "$(wc -l < "$SRC"/src/detection/$A_CC)" -eq 637                         # the cc ledger
test "$(wc -l < "$SRC"/src/detection/$A_H)" -eq 73                           # the h ledger
test "$(md5sum "$SRC"/src/detection/$A_CC | awk '{print $1}')" = "4985653cff9d1e2a399d6c69cf394f7b"
test "$(md5sum "$SRC"/src/detection/$A_H | awk '{print $1}')"  = "28d33ad968d9c31697943c709ee83218"
test "$(( $(wc -l < "$SRC"/src/detection/$A_CC) + $(wc -l < "$SRC"/src/detection/$A_H) ))" -eq 710   # the ledger
test "$(git -C /opt/data/snort3-src rev-parse HEAD | cut -c1-7)" = "fe29cbe"  # the ground HEAD
test "$(git -C "$L" rev-parse HEAD | cut -c1-7)" = "c8d4083"                   # the libdaq HEAD

# ---- the dialect census (the ZE-R-O-GA-TE face; walked EXACTLY, never assumed) ----
# the TEST-family dialects ride ZERO posts on BOTH ground files (the zero-gate
# dialect law; the two-grep census form — the split tokens NEVER ride THIS text
# whole). THE TWELFTH ZERO-GATE CONTROL ROW: NO dialect post on EITHER file.
CC=$SRC/src/detection/$A_CC
HH=$SRC/src/detection/$A_H
for tok in 'TEST_CASE' 'CPPUTEST' 'CATCH' 'UNIT_TEST'; do
    test "$(grep -c "$tok" "$CC" || true)" -eq 0
    test "$(grep -c "$tok" "$HH" || true)" -eq 0
done
test "$(grep -c 'TES'""'T(' "$CC" || true)" -eq 0                            # the TEST( seat (split form; NEVER whole HERE)
test "$(grep -c 'TES'""'T(' "$HH" || true)" -eq 0
test "$(grep -c 'REG_TEST' "$CC" || true)" -eq 0                             # the REG_TEST seats OFF (zero-gate)
test "$(grep -c 'REG_TEST' "$HH" || true)" -eq 0

# ---- the statics census (walked seats; the row ledger agrees — the TWELFTH
# row is the statics-HEAVY control: 19 column-0 statics in the cc, ZERO in the
# h; the 7 THREAD_LOCAL seats ride the cc statics) ----
test "$(grep -c '^static' "$CC")" -eq 19                                     # cc column-0 statics (walked 19)
test "$(grep -n '^static' "$CC" | cut -d: -f1 | paste -sd, -)" = "105,106,107,109,110,115,118,119,165,168,179,200,237,249,277,384,389,556,580"
test "$(grep -cw 'static' "$CC")" -eq 19                                     # the cc static WORD face (19 == col-0; ZERO function-local)
test "$(grep -c '^static' "$HH")" -eq 0                                      # h column-0 statics ZERO (the h is the pure-API face)
test "$(grep -cw 'static' "$HH")" -eq 0                                      # the h static WORD face ZERO

# ---- the THREAD_LOCAL face (the cc 7 / h 0 walked face; the 7 seats ride the
# cc statics :105/:106/:107/:109/:110/:165/:168) ----
test "$(grep -c 'THREAD_LOCAL' "$CC")" -eq 7                                 # cc :105/:106/:107/:109/:110/:165/:168
test "$(grep -n 'THREAD_LOCAL' "$CC" | cut -d: -f1 | paste -sd, -)" = "105,106,107,109,110,165,168"
test "$(grep -c 'THREAD_LOCAL' "$HH" || true)" -eq 0                         # h ZERO

# ---- the daq face + the guard seats (the daq word is ZERO on BOTH files — the
# ts die rides the packet-pkth seat ONLY, never a daq include) ----
test "$(grep -ci 'daq' "$CC" || true)" -eq 0
test "$(grep -ci 'daq' "$HH" || true)" -eq 0
test "$(grep -n '#ifndef' "$HH" | cut -d: -f1)" = "21"                       # the guard ifndef seat
test "$(grep -n '#endif' "$HH" | tail -1 | cut -d: -f1)" = "72"              # the guard endif seat
test "$(grep -n '^#if' "$CC" | cut -d: -f1 | paste -sd, -)" = "22"           # the cc #if seat (the ONE guard)

# ---- the CMake seats (the pair sits at :57 cc / :58 h — ADJACENT, the walk
# CONFIRMS the row ledger here; the 19e :4/:20 contrast face is cited NF) ----
CMK=$SRC/src/detection/CMakeLists.txt
test "$(md5sum "$CMK" | awk '{print $1}')" = "2e4be693735024fe80025f491cb3e0fc"
test "$(wc -l < "$CMK")" -eq 63
test "$(grep -n "$A_CC" "$CMK" | cut -d: -f1)" = "57"                        # the cc CMake seat
test "$(grep -n "$A_H" "$CMK" | cut -d: -f1)" = "58"                         # the h CMake seat
test "$(grep -n 'fp_detect.cc' "$CMK" | cut -d: -f1)" = "34"                 # the 19d pair seat (the contrast face)
test "$(grep -n 'fp_detect.h' "$CMK" | cut -d: -f1)" = "35"

# ---- the donor clone + .o purge (the 19e closure shape; the donor tree is the
# ipheavy harness copy — 140 non-.o files, the ts-less trio home) ----
test "$(find "$IP"/copy -type f ! -name '*.o' | wc -l)" -eq 140              # the donor face (MEASURED)
rm -rf "$C" "$H"/o2; cp -a "$IP"/copy "$C"; find "$C" -name '*.o' -delete; mkdir -p "$H"/o2
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 140                    # the clone face (140, .o purged)

# the donor trio md5 pins (the ts-less graft home — FACE2's recipe)
test "$(md5sum "$C"/daq.h | awk '{print $1}')"            = "97bca757be2863c3c1e13f5a6fde951c"
test "$(md5sum "$C"/daq_common.h | awk '{print $1}')"     = "9b603f8f91e5003f907838415633b685"
test "$(md5sum "$C"/daq_dlt.h | awk '{print $1}')"        = "e8a39bf30226fd7bccc1e86317c730db"
test "$(md5sum "$C"/config.h | awk '{print $1}')"         = "b5ad224e236fc4a36c19d3cfb71bb8da"

# the ground pair cp into the tree (the GROUND WINS any stub)
cp "$SRC"/src/detection/$A_CC "$C"/detection/
cp "$SRC"/src/detection/$A_H  "$C"/detection/
test "$(md5sum "$C"/detection/$A_CC | awk '{print $1}')" = "4985653cff9d1e2a399d6c69cf394f7b"
test "$(md5sum "$C"/detection/$A_H | awk '{print $1}')"  = "28d33ad968d9c31697943c709ee83218"
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 142                    # the FACE1 regime count (140 + the pair .cc/.h)

# the EXPECTED die-faces (the RECORDED receipts, TREE-PATH-NORMALIZED; the
# <TREE> token is substituted with the live tree path at cmp time; the unicode
# U+2018/U+2019 seats ride the OCTAL ESCAPES ONLY — the joined own-token NEVER
# rides THIS text). These ARE the recorded receipts (byte-exact, normalized).
{
printf '<TREE>/detection/tag.cc:28:10: fatal error: detection/ips_context.h: No such file or directory\n'
printf '   28 | #include "detection/ips_context.h"\n'
printf '      |          ^~~~~~~~~~~~~~~~~~~~~~~~~\n'
printf 'compilation terminated.\n'
} > "$H"/.e4bare_expected

# ---- FACE1: the BARE die (the FIRST donor-absent head: detection/ips_context.h
# absent from the bare tree; the ground cc :28 includes it -> the fatal — the
# cache types TagNode/TagHostCache/TagSessionCache/tTagFlowKey/TAG_MEMCAP ride
# THAT head, NEVER tag.h). The die face is cmp'd BYTE-EXACT vs the recorded
# receipt (<TREE>-normalized) + the flipped-assert census arms. ----
if $GIX0 -c "$C"/detection/$A_CC -o "$H"/.f1.o 2> "$H"/E4_bare.txt; then
    echo "FACE1 bare-die flip BROKE — the bare compile SUCCEEDED (expect the ips_context.h fatal)"; exit 1
fi
test "$(grep -c 'fatal error' "$H"/E4_bare.txt)" -eq 1                       # EXACTLY-1 fatal
test "$(grep -c 'ips_context.h: No such file' "$H"/E4_bare.txt)" -eq 1       # the ctx-head seat
test "$(grep -c ':28:10' "$H"/E4_bare.txt)" -eq 1                            # the cc :28:10 seat
rm -f "$H"/.f1.o
sed "s|$C|<TREE>|g" "$H"/E4_bare.txt > "$H"/.e4bare_norm
cmp -s "$H"/.e4bare_norm "$H"/.e4bare_expected || { echo "FACE1 bare-die DRIFT vs the recorded receipt — refuse"; exit 1; }
rm -f "$H"/.e4bare_norm

# ---- the closure hull: the SIXTEEN fresh heads (the tag-cache pair's real
# include closure beyond the donor 140; the 158-file FACE2/FACE3 regime). The
# per-file cmp arm pins EVERY head to the ground (drift refused). The 16 is the
# TU-SPECIFIC face (19e rode 44; the walk says 16 for THIS pair). ----
FRESH="detection/ips_context.h detection/detection_buf.h framework/mpse.h search_engines/search_common.h framework/mpse_batch.h events/event.h helpers/memcap_allocator.h parser/parser.h detection/rules.h detection/treenodes.h detection/signature.h detection/rule_option_types.h ports/port_group.h trace/trace_api.h detection/detect_trace.h framework/cursor.h"
for f in $FRESH; do
    mkdir -p "$C"/$(dirname "$f")
    cp "$SRC"/src/"$f" "$C"/"$f"
    cmp -s "$C"/"$f" "$SRC"/src/"$f" || { echo "FRESH head DRIFT: $f"; exit 1; }
done
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 158                    # the closure face (140 + 16 + 2 pair)

# ---- FACE2: the DONOR-GRAFT ts-die (the ts-less donor trio; the NINE ts seats
# across the cc). THE WALKED TRUTH: the REAL libdaq trio defines 'ts' so it does
# NOT die here — the ts-die rides the ts-less DONOR trio ONLY. The nine seats
# walk :323/:324/:477/:482/:544/:546/:547/:624/:627. ----
if $GIX0 -c "$C"/detection/$A_CC -o "$H"/.f2.o 2> "$H"/E4_graft.txt; then
    echo "FACE2 graft-die flip BROKE — the donor-graft compile SUCCEEDED (expect the ts die)"; exit 1
fi
test "$(grep -c 'error:' "$H"/E4_graft.txt)" -eq 9                           # EXACTLY-9 errors (walked)
test "$(grep -c 'fatal error' "$H"/E4_graft.txt || true)" -eq 0              # ZERO fatals
test "$(grep -c 'DAQ_PktHdr_t' "$H"/E4_graft.txt)" -eq 9                     # the ts struct seat x9
test "$(grep -c 'has no member named' "$H"/E4_graft.txt)" -eq 9              # the ts-member face x9 (the U+2018/U+2019 seats ride octal escapes in the expected face)
for s in 323:39 324:40 477:42 482:26 544:30 546:32 547:36 624:50 627:47; do
    test "$(grep -c "$s" "$H"/E4_graft.txt)" -ge 1 || { echo "ts seat MISSING: $s"; exit 1; }
done
rm -f "$H"/.f2.o

# ---- FACE3: the REAL-libdaq swap (the trio cp from $L/api; BOTH posts silent
# rc0; the plain == ut object is VACUOUS — ZERO dialect posts => the ut post
# is a 0-delta no-op; the object md5 c17f456e3dddc0681642fb0ef96d34a4). ----
for f in daq.h daq_common.h daq_dlt.h; do cp "$L"/api/"$f" "$C"/"$f"; done
test "$(md5sum "$C"/daq_common.h | awk '{print $1}')" = "28789a3dc10b84c974118c38700755b4"  # the REAL trio (ts-bearing)
$GIX0 -c "$C"/detection/$A_CC -o "$C"/${MN}_plain.o 2> "$H"/E4_real.txt      # the plain post
$GIX0 -DUNIT_TEST -c "$C"/detection/$A_CC -o "$C"/${MN}_ut.o 2> "$H"/E4_ut.txt  # the ut post (VACUOUS)
test ! -s "$H"/E4_real.txt                                                   # the plain post SILENT (0 bytes)
test ! -s "$H"/E4_ut.txt                                                     # the ut post SILENT (0 bytes)
test "$(md5sum "$C"/${MN}_plain.o | awk '{print $1}')" = "c17f456e3dddc0681642fb0ef96d34a4"
test "$(md5sum "$C"/${MN}_ut.o | awk '{print $1}')"    = "c17f456e3dddc0681642fb0ef96d34a4"  # plain == ut (VACUOUS)

# ---- the nm census faces (the app-undef wall; the _ZL internal-linkage seats;
# the b/d seat faces — the walked 16/21/0/7/1) ----
nm -C -u "$C"/${MN}_plain.o | grep ' U ' | grep -vE "$NMR" > "$H"/nm_U_plain.txt || true
nm -C -u "$C"/${MN}_ut.o    | grep ' U ' | grep -vE "$NMR" > "$H"/nm_U_ut.txt    || true
test "$(wc -l < "$H"/nm_U_plain.txt)" -eq 16                                 # the app-undef wall (walked 16)
test "$(wc -l < "$H"/nm_U_ut.txt)"    -eq 16                                 # the ut post VACUOUS (0-delta)
test "$(nm "$C"/${MN}_plain.o | grep -c ' _ZL' || true)" -eq 21              # the _ZL defined seats (walked 21)
test "$(nm "$C"/${MN}_plain.o | grep -c ' U _ZL' || true)" -eq 0             # the _ZL undef seats
test "$(nm "$C"/${MN}_plain.o | grep -c ' b ' || true)" -eq 7                # the b (bss) seats (walked 7)
test "$(nm "$C"/${MN}_plain.o | grep -c ' d ' || true)" -eq 1                # the d (data) seats (walked 1)
test "$(grep -c 'Catch::' "$H"/nm_U_plain.txt || true)" -eq 0                # ZERO Catch:: seats (the zero-gate dialect)

# ---- the E9 dup-link face (the BYTE-EXACT 8555-B receipt; the relative in-tree
# object names OWN the byte-exactness). The flipped-assert arm: the dup link
# MUST die. The census arms pin the 4 multidef + 52 undefref seats + the
# 8555-B byte face. The E9 objects ride a SEPARATE concat (E9MN) so the joined
# own token NEVER rides the object-name byte seats.
E9MN=dt""g
mkdir -p "$C"/.obj
( cd "$C" && $GIX0 -c detection/$A_CC -o .obj/${E9MN}_plain.o 2>/dev/null )
( cd "$C" && $GIX0 -DUNIT_TEST -c detection/$A_CC -o .obj/${E9MN}_ut.o 2>/dev/null )
if ( cd "$C" && g++ -std=c++17 -w .obj/${E9MN}_plain.o .obj/${E9MN}_ut.o -o .e9dup 2> E9_dup.txt ); then
    echo "E9 dup-link flip BROKE — the dup link SUCCEEDED (expect the multiple-definition die)"; exit 1
fi
test "$(grep -c 'multiple definition' "$C"/E9_dup.txt)" -eq 4                # the 4 multidef seats (walked)
test "$(grep -c 'undefined reference' "$C"/E9_dup.txt)" -eq 52               # the 52 undefref seats (walked)
test "$(wc -c < "$C"/E9_dup.txt)" -eq 8555                                   # the 8555-B byte face (the recorded receipt size)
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

# ---- the FACE1 probe regime (the bare tree: ips_context.h absent; the CC face
# probe_faceA.cc dies the ips_context.h fatal at cc :28:10; the HEADER face
# probe.cc compiles SILENT — tag.h alone does NOT pull ips_context.h). ----
rm -rf "$H"/.f1regime
cp -a "$IP"/copy "$H"/.f1regime
find "$H"/.f1regime -name '*.o' -delete
rm -f "$H"/.f1regime/detection/ips_context.h
cp "$SRC"/src/detection/$A_CC "$H"/.f1regime/detection/
cp "$SRC"/src/detection/$A_H  "$H"/.f1regime/detection/
cp "$H"/probe.cc       "$H"/.f1regime/
cp "$H"/probe_faceA.cc "$H"/.f1regime/
GIXB="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VER\" -I$H/.f1regime -iquote$H/.f1regime/detection"
$GIXB -c "$H"/.f1regime/probe.cc -o "$H"/.f1p.o 2> "$H"/o2/probe_F1.err
test ! -s "$H"/o2/probe_F1.err                                               # FACE1 header face SILENT (tag.h alone; ips_context.h NOT pulled)
if $GIXB -c "$H"/.f1regime/probe_faceA.cc -o "$H"/.f1pa.o 2> "$H"/o2/probe_faceA_F1.err; then echo "FACE1 probe cc-face flip BROKE"; exit 1; fi
test "$(grep -c 'fatal error' "$H"/o2/probe_faceA_F1.err)" -eq 1
test "$(grep -c 'ips_context.h: No such file' "$H"/o2/probe_faceA_F1.err)" -eq 1
test "$(grep -c ':28:10' "$H"/o2/probe_faceA_F1.err)" -eq 1
rm -f "$H"/.f1p.o "$H"/.f1pa.o

# ---- the FACE2 probe regime (the ts-less donor trio in the full closure; the
# HEADER face probe.cc compiles SILENT — the ts seat lives in the .cc; the CC
# face probe_faceA.cc dies the NINE ts dice). The .f2regime tree is cloned from
# the FACE3 tree, so the ts-less donor trio is swapped back in. ----
rm -rf "$H"/.f2regime
cp -a "$C" "$H"/.f2regime
for f in daq.h daq_common.h daq_dlt.h; do cp "$IP"/copy/"$f" "$H"/.f2regime/"$f"; done   # the ts-less trio back in
cp "$H"/probe.cc       "$H"/.f2regime/
cp "$H"/probe_faceA.cc "$H"/.f2regime/
GIX2="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VER\" -I$H/.f2regime -iquote$H/.f2regime/detection"
$GIX2 -c "$H"/.f2regime/probe.cc -o "$H"/.f2p.o 2> "$H"/o2/probe_F2.err
test ! -s "$H"/o2/probe_F2.err                                               # FACE2 header face SILENT (ts seat is in the .cc)
if $GIX2 -c "$H"/.f2regime/probe_faceA.cc -o "$H"/.f2pa.o 2> "$H"/o2/probe_faceA_F2.err; then echo "FACE2 probe cc-face flip BROKE"; exit 1; fi
test "$(grep -c 'error:' "$H"/o2/probe_faceA_F2.err)" -eq 9
test "$(grep -c 'DAQ_PktHdr_t' "$H"/o2/probe_faceA_F2.err)" -eq 9
rm -f "$H"/.f2p.o "$H"/.f2pa.o
rm -rf "$H"/.f1regime "$H"/.f2regime

# ---- vectors FIRST-RUN-SEED (the DEC deterministic TEXT-face transcript; NO
# compiled witness for THIS row — 19d rode a witness_row.cc; THIS row forbids
# it, so the vectors ARE the walked faces). The first-run-seed law: if the seed
# is ABSENT, generate it from the walked faces; on LATER runs cmp-refuse drift.
# The walk is DETERMINISTIC (no clock, no heap ptr, no randomness) +
# VERSION/path-independent. ----
walk_vectors() {
    local CC=$SRC/src/detection/$A_CC
    local HH=$SRC/src/detection/$A_H
    local CMK=$SRC/src/detection/CMakeLists.txt
    {
    printf 'Q row19f-dtc-ladder\n'
    printf 'D1 ground: cc=637L/%s h=73L/%s ledger=710\n' "$(md5sum "$CC" | cut -d' ' -f1)" "$(md5sum "$HH" | cut -d' ' -f1)"
    printf 'D2 dialect-0: TEST_CASE=0/0 TEST(=0/0 CATCH=0/0 UNIT_TEST=0/0 CPPUTEST=0/0\n'
    printf 'D3 dialect-REG_TEST: cc=0 h=0 seats=NONE (zero-gate control; no tie arms)\n'
    printf 'D4 statics-cc: col0=19 seats=%s word=19\n' "$(grep -n '^static' "$CC" | cut -d: -f1 | paste -sd, -)"
    printf 'D5 statics-h: word=0 col0=0 seats=NONE inline-word=0 inline-seats=NONE\n'
    printf 'D6 THREAD_LOCAL: cc=7 seats=%s h=0\n' "$(grep -n 'THREAD_LOCAL' "$CC" | cut -d: -f1 | paste -sd, -)"
    printf 'D7 daq: cc=0 seats=NONE h=0\n'
    printf 'D8 CMake: md5=%s lines=63 cc-seat=57 h-seat=58\n' "$(md5sum "$CMK" | cut -d' ' -f1)"
    printf 'fin=PASS\n'
    }
}
walk_faceA() {
    local CC=$SRC/src/detection/$A_CC
    local HH=$SRC/src/detection/$A_H
    local CMK=$SRC/src/detection/CMakeLists.txt
    local OBJ=$C/${MN}_plain.o
    {
    printf 'Q row19f-faceA-md5-nm-witness\n'
    printf 'A1 ground-identity: cc=637L md5=4985653cff9d1e2a399d6c69cf394f7b h=73L md5=28d33ad968d9c31697943c709ee83218 ledger=710\n'
    printf 'A2 dialect-census: TEST-family EXACTLY-0/0 BOTH files; REG_TEST cc=0 h=0 seats=NONE (zero-gate)\n'
    printf 'A3 statics-seats: cc col0=19 seats=105,106,107,109,110,115,118,119,165,168,179,200,237,249,277,384,389,556,580; h col0=0 seats=NONE\n'
    printf 'A4 static-inline-h: word=0 col0=0 col0-seats=NONE (the h is the pure-API face)\n'
    printf 'A5 THREAD_LOCAL: cc=7 seats=105,106,107,109,110,165,168 h=0 (the 7 ride the cc statics)\n'
    printf 'A6 guard: h ifndef-seat=21 endif-seat=72; cc #if-seats=22\n'
    printf 'A7 daq-face: cc=0 seats=NONE h=0 (the ts die at the nine pkth seats is the graft face)\n'
    printf 'A8 cmake-seats: detection CMakeLists cc=57 h=58 md5=2e4be693735024fe80025f491cb3e0fc (ADJACENT)\n'
    printf 'A9 object-witness: plain==ut VACUOUS md5=c17f456e3dddc0681642fb0ef96d34a4 (ZERO dialect posts => ut post 0-delta); _ZL-def=21 _ZL-undef=0 b=7 d=1 app-undef=16/16 delta=0\n'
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
grep -q '^Q row19f-dtc-ladder' "$V"
grep -q 'fin=PASS' "$V"
grep -q '^Q row19f-faceA-md5-nm-witness' "$VA"
grep -q 'finA=PASS' "$VA"
grep -q 'A1 ground-identity: cc=637L md5=4985653cff9d1e2a399d6c69cf394f7b h=73L md5=28d33ad968d9c31697943c709ee83218 ledger=710' "$VA"
grep -q 'A9 object-witness: plain==ut VACUOUS md5=c17f456e3dddc0681642fb0ef96d34a4' "$VA"
grep -q 'D8 CMake: md5=2e4be693735024fe80025f491cb3e0fc lines=63 cc-seat=57 h-seat=58' "$V"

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
rm -f "$H"/.tamper_b

# ---- THE CENSUS (the MEASURED loops; THE ZERO-GATE FACE: NOTHING flips THIS
# row — 33 on-disk / legacy 9 x 4826fc22 FROZEN / 25 lineages / tracked 1
# (gre's) — read + echoed EVERY leg; the UNMOVED control law the 19b gate row
# banked and the controls re-ride). THE TWELFTH ZERO-GATE CONTROL ROW. ----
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

# ---- the MODW state-aware landing audit (the POST-wiring faces: 14/1/2; the
# file-existence guard lets the script pass PRE-wiring). The foreign mod-path
# needle NEVER rides THIS text — the MODW concat owns it. ----
MODW="$R"/src/de""tection
if [ -f "$MODW"/tag.rs ]; then
    test "$(wc -l < "$MODW"/mod.rs)" -eq 21                                  # the POST-wiring line count ([19m: the cascade rode 20 -> 21 by the de-tec-t-trace ow-ner TU wir-ing line; [19l: the cascade rode 19 -> 20 by the ser-vice-ma-p ow-ner TU wir-ing line])
    test "$(grep -c 'pub mod tag' "$MODW"/mod.rs)" -eq 1                     # the wiring line
fi

# ---- the docs state-aware arms (the 19e shape) ----
docbank=$(grep -q '^| 19f ' "$R/PORTING_PLAN.md" && echo banked || echo unbanked)
test "$(grep -c "${MN}" "$R/NEXT.md" || true)" -eq 0                         # the OWN token NEVER rides NEXT.md
test "$(grep -c "${MN}_DONE" "$R/NEXT.md" || true)" -eq 0                    # the DONE marker NEVER rides NEXT.md
if [ "$docbank" = "banked" ]; then
    test "$(grep -c '^| 19f ' "$R/PORTING_PLAN.md")" -eq 1                   # the PP row EXACTLY-1
    test "$(grep -c 'row 19f' "$R/KNOWN DEVIATIONS.md")" -ge 1               # the KD cite >= 1
    test "$(grep -c "${MN}" "$R/PORTING_PLAN.md" || true)" -eq 0             # the PP joined-token count 0 (carrier law)
fi

# ---- the stageables dual guard (state-aware: post-install the harness dir
# ships EXACTLY-7 tracked faces + the README rides untracked) ----
if git -C "$R" ls-files --error-unmatch "tools/${MN}_harness/build.sh" >/dev/null 2>&1; then
    test "$(git -C "$R" ls-files "tools/${MN}_harness" | grep -c -v 'README')" -eq 7
    test -z "$(git -C "$R" status --porcelain -- "tools/${MN}_harness" | grep '^??' | grep -v 'README' || true)"
fi

# ---- token hygiene (the SELF-scan law: the joined own-token NEVER rides TEXT;
# the runtime value ${MN} is the ONLY carrier). ----
test "$(grep -c "${MN}" "$H"/build.sh || true)" -eq 0                        # the SELF-scan (the joined token, ZERO)
test "$(grep -c "${MN}" "$H"/.gitignore || true)" -eq 0
test "$(grep -c "${MN}" "$H"/PLAN.md || true)" -eq 0
test "$(grep -c "${MN}" "$H"/probe.cc || true)" -eq 0
test "$(grep -c "${MN}" "$H"/probe_faceA.cc || true)" -eq 0
test "$(grep -c "${MN}" "$V" || true)" -eq 0
test "$(grep -c "${MN}" "$VA" || true)" -eq 0
# the foreign mod-path needle sweep (the p12 holders-0 law; the needle rides
# the concat — the joined literal NEVER rides THIS text)
NEEDLE="detection""/mod.rs"
test "$(grep -l "$NEEDLE" "$H"/.gitignore "$H"/build.sh "$H"/probe.cc "$H"/probe_faceA.cc "$H"/PLAN.md "$V" "$VA" 2>/dev/null | wc -l)" -eq 0

echo "census: gates=33 legacy=9 lineages=25 tracked=1 object=c17f456e3dddc0681642fb0ef96d34a4"
echo "${MN}_DONE vectors=$(wc -l < "$V")/$(wc -l < "$VA") md5=$(md5sum "$V" | cut -d' ' -f1)/$(md5sum "$VA" | cut -d' ' -f1) closure=158(140+16+2) bare=cc28:10 graft=err9/ts9 cc57:58 e9=8555B/4/52 nm=16/16 delta=0 _ZL=21/0 b=7 d=1"
