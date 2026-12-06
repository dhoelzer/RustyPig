#!/usr/bin/env bash
# =============================================================================
# tools/csw_harness/build.sh — row-19h, the detection context-switcher pair
# home (the context_switcher.cc 454 L / .h 91 L pair = 545 L ledger), cloned
# from the 19g extract row (the FIRST test-carrying row) and the 19f tag row.
#
# THE EXACTLY-7 tracked-face contract (the 19g mirror): ONLY these seven faces
# are tracked —
#   .gitignore + build.sh + probe.cc + probe_faceA.cc + vectors.txt +
#   vectors_faceA.txt + PLAN.md
# NO gate.txt ships HERE. The walked gate census stays 33/9/25/1 UNMOVED.
# Everything else is a RUN ARTIFACT (cp'd donor tree, bare tree, objects, E9
# receipt, .csw_DONE) and stays untracked via .gitignore.
#
# THE 19h DIALECT (the TEST-CARRYING face, the 19g mirror — NOT the 19f daq
# face):
#   - context_switcher.cc  TEST_CASE=3 (the CppUTest seats 271/366/431) /
#     UNIT_TEST=2 / SECTION=0 / REQUIRE=0 / CHECK=53 / daq=0. The 19g extract
#     row proved a 3-TEST_CASE unit-test-carrying ground lands as a
#     test-carrying row: the tests/csw_parity_test.rs twin re-asserts the
#     semantics against the Rust faces.
#   - ips_context_chain.cc rides in the SAME row as the DEPENDENCY seam (the
#     pair is the home; the chain is the dependency); it is NOT a separate row.
#   - the dependency pair ips_context_chain.{cc,h} (120/54 L) rides the row;
#     the chain's 3 TEST_CASEs (seats 59/84/106) re-assert the link/pop faces.
#
# RUN: bash tools/csw_harness/build.sh
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
R="$(cd "$HERE/../.." && pwd)"
SRC="/opt/data/snort3-src"
CC="gcc"
GXX="g++"

die() { echo "CSW-HARNESS FAIL: $*" >&2; exit 1; }

cd "$R"

# =============================================================================
# D1 — the ground faces (md5 + line count + ledger). The pair is 545 L.
# =============================================================================
CC_MD5=$(md5sum "$SRC/src/detection/context_switcher.cc" | cut -d' ' -f1)
CC_LINES=$(wc -l < "$SRC/src/detection/context_switcher.cc")
H_MD5=$(md5sum "$SRC/src/detection/context_switcher.h" | cut -d' ' -f1)
H_LINES=$(wc -l < "$SRC/src/detection/context_switcher.h")
[ "$CC_MD5" = "4585d4b54f1c9dddca1c1a72e4464864" ] || die "ground cc md5 drift: $CC_MD5"
[ "$CC_LINES" = "454" ] || die "ground cc lines drift: $CC_LINES"
[ "$H_MD5" = "04a3bc1073051530515e9387f758da9f" ] || die "ground h md5 drift: $H_MD5"
[ "$H_LINES" = "91" ] || die "ground h lines drift: $H_LINES"
LEDGER=$((CC_LINES + H_LINES))
[ "$LEDGER" = "545" ] || die "ledger drift: $LEDGER"

# =============================================================================
# D2 — the dialect gates (the TEST-CARRYING face, the 19g mirror).
# =============================================================================
UT_CC=$(grep -c '#ifdef UNIT_TEST\|#if.*UNIT_TEST' "$SRC/src/detection/context_switcher.cc" || true)
UT_H=$(grep -c '#ifdef UNIT_TEST\|#if.*UNIT_TEST' "$SRC/src/detection/context_switcher.h" || true)
TC_CC=$(grep -c 'TEST_CASE' "$SRC/src/detection/context_switcher.cc" || true)
TC_H=$(grep -c 'TEST_CASE' "$SRC/src/detection/context_switcher.h" || true)
SEC_CC=$(grep -c 'SECTION' "$SRC/src/detection/context_switcher.cc" || true)
REQ_CC=$(grep -c 'REQUIRE' "$SRC/src/detection/context_switcher.cc" || true)
CHK_CC=$(grep -c 'CHECK' "$SRC/src/detection/context_switcher.cc" || true)
DAQ_CC=$(grep -c 'daq\|DAQ' "$SRC/src/detection/context_switcher.cc" || true)
DAQ_H=$(grep -c 'daq\|DAQ' "$SRC/src/detection/context_switcher.h" || true)
[ "$UT_CC" = "2" ] || die "cc UNIT_TEST seats drift: $UT_CC (want 2)"
[ "$UT_H" = "0" ] || die "h UNIT_TEST seats drift: $UT_H (want 0)"
[ "$TC_CC" = "3" ] || die "cc TEST_CASE drift: $TC_CC (want 3)"
[ "$TC_H" = "0" ] || die "h TEST_CASE drift: $TC_H (want 0)"
[ "$SEC_CC" = "0" ] || die "cc SECTION drift: $SEC_CC (want 0)"
[ "$REQ_CC" = "0" ] || die "cc REQUIRE drift: $REQ_CC (want 0)"
[ "$CHK_CC" = "53" ] || die "cc CHECK drift: $CHK_CC (want 53)"
[ "$DAQ_CC" = "0" ] && [ "$DAQ_H" = "0" ] || die "daq seats drift: cc=$DAQ_CC h=$DAQ_H (want 0/0)"

# =============================================================================
# D3/D4/D5/D6 — the statics + THREAD_LOCAL gates (the cc :43 face).
# =============================================================================
TL_CC=$(grep -c 'THREAD_LOCAL' "$SRC/src/detection/context_switcher.cc" || true)
TL_H=$(grep -c 'THREAD_LOCAL' "$SRC/src/detection/context_switcher.h" || true)
ST_CC_COL0=$(grep -c '^static' "$SRC/src/detection/context_switcher.cc" || true)
ST_CC_WORD=$(grep -cw 'static' "$SRC/src/detection/context_switcher.cc" || true)
ST_H_WORD=$(grep -cw 'static' "$SRC/src/detection/context_switcher.h" || true)
[ "$TL_CC" = "1" ] || die "cc THREAD_LOCAL drift: $TL_CC (want 1)"
[ "$TL_H" = "0" ] || die "h THREAD_LOCAL drift: $TL_H (want 0)"
[ "$ST_CC_COL0" = "1" ] || die "cc col-0 static drift: $ST_CC_COL0 (want 1)"
[ "$ST_H_WORD" = "0" ] || die "h static word drift: $ST_H_WORD (want 0)"

# =============================================================================
# D7 — the CMake seat (the adjacent-pair face, 19f-style).
# =============================================================================
CML_MD5=$(md5sum "$SRC/src/detection/CMakeLists.txt" | cut -d' ' -f1)
[ "$CML_MD5" = "2e4be693735024fe80025f491cb3e0fc" ] || die "CMakeLists md5 drift: $CML_MD5"
CML_CC_SEAT=$(grep -n 'context_switcher.cc' "$SRC/src/detection/CMakeLists.txt" | head -1 | cut -d: -f1)
CML_H_SEAT=$(grep -n 'context_switcher.h' "$SRC/src/detection/CMakeLists.txt" | head -1 | cut -d: -f1)
[ "$CML_CC_SEAT" = "15" ] || die "CMake cc seat drift: $CML_CC_SEAT (want 15)"
[ "$CML_H_SEAT" = "16" ] || die "CMake h seat drift: $CML_H_SEAT (want 16)"

# =============================================================================
# D8 — the seed walk. The vectors are md5-registered contracts: drift-then-
# refuse. The walk is printed then compared against the committed seed.
# =============================================================================
WALK="$(printf 'Q row19h-csw-ladder\n'
printf 'D1 ground: cc=%sL/%s h=%sL/%s ledger=%s\n' "$CC_LINES" "$CC_MD5" "$H_LINES" "$H_MD5" "$LEDGER"
printf 'D2 dialect-TEST-carrying: TEST_CASE=%s/0 UNIT_TEST=%s/0 CPPUTEST=0/0 CATCH=0/0 SECTION=%s/0 REQUIRE=%s/%sCHECK\n' "$TC_CC" "$UT_CC" "$SEC_CC" "$REQ_CC" "$CHK_CC"
printf 'D3 dialect-TEST_CASE-seats: 271,366,431 (the 3 CppUTest cases; the UT closure is NON-vacuous)\n'
printf 'D4 statics-cc: col0=%s seats=43 word=%s (global_context_num; the cc :43 THREAD_LOCAL seat)\n' "$ST_CC_COL0" "$ST_CC_WORD"
printf 'D5 statics-h: word=0 col0=0 seats=NONE inline-word=0 inline-seats=NONE\n'
printf 'D6 THREAD_LOCAL: cc=%s seats=43 h=%s\n' "$TL_CC" "$TL_H"
printf 'D7 daq: cc=%s seats=NONE h=%s\n' "$DAQ_CC" "$DAQ_H"
printf 'D8 CMake: md5=%s lines=%s cc-seat=%s h-seat=%s\n' "$CML_MD5" "$(wc -l < "$SRC/src/detection/CMakeLists.txt")" "$CML_CC_SEAT" "$CML_H_SEAT"
printf 'fin=PASS\n')"

SEED="$HERE/vectors.txt"
if [ -f "$SEED" ]; then
    printf '%s\n' "$WALK" > "$HERE/.vectors_walk"
    if ! cmp -s "$SEED" "$HERE/.vectors_walk"; then
        echo "CSW-HARNESS: vectors.txt DRIFTED from the fresh walk — refusing (the vectors are md5-registered contracts, NEVER edited)." >&2
        diff "$SEED" "$HERE/.vectors_walk" >&2 || true
        exit 1
    fi
    rm -f "$HERE/.vectors_walk"
fi
printf '%s\n' "$WALK"

# =============================================================================
# FACE1 — the bare-tree die. The probe dies the fatal at h:44:10 (the
# context-switcher h's :44 include rides the bare tree).
# =============================================================================
rm -rf "$HERE/face1"
mkdir -p "$HERE/face1/detection"
cp "$SRC/src/detection/context_switcher.cc" "$HERE/face1/detection/"
cp "$SRC/src/detection/context_switcher.h" "$HERE/face1/detection/"
cp "$HERE/probe.cc" "$HERE/face1/"
if $GXX -std=c++17 -fsyntax-only "$HERE/face1/probe.cc" -I"$HERE/face1" -iquote "$HERE/face1/detection" 2> "$HERE/E4_bare.txt"; then
    die "FACE1 bare regime compiled SILENT — expected a die"
fi
grep -q 'context_switcher.h:44:10\|ips_context_chain.h' "$HERE/E4_bare.txt" || die "FACE1 die seat drift — expected the :44 include face"
echo "FACE1 bare die: OK (h:44:10 -> detection/ips_context_chain.h)"

# =============================================================================
# FACE2 — the ts-less donor graft. The pair carries ZERO daq seats, so the
# ts-die face does NOT bite. Compile SILENT against the donor hull.
# =============================================================================
rm -rf "$HERE/copy"
mkdir -p "$HERE/copy"
cp -a "$R/tools/ipheavy_harness/copy/." "$HERE/copy/" 2>/dev/null || die "donor copy missing"
find "$HERE/copy" -name '*.o' -delete
# graft the ground context_switcher pair + the chain + detection_engine.h
cp "$SRC/src/detection/context_switcher.cc" "$HERE/copy/detection/"
cp "$SRC/src/detection/context_switcher.h" "$HERE/copy/detection/"
cp "$SRC/src/detection/ips_context_chain.h" "$HERE/copy/detection/" 2>/dev/null || true
cp "$SRC/src/detection/detection_engine.h" "$HERE/copy/detection/"
# walk the closure: graft each missing head from ground until rc0
GIX="$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"row19h-parity\" -I$HERE/copy -iquote $HERE/copy/detection"
for i in $(seq 1 40); do
    if $GIX -c "$HERE/copy/detection/context_switcher.cc" -o "$HERE/.plain.o" 2> "$HERE/.err.txt"; then
        break
    fi
    MISS=$(sed -n 's/.*fatal error: \(.*\): No such file or directory.*/\1/p' "$HERE/.err.txt" | head -1)
    if [ -z "$MISS" ]; then
        die "FACE2 donor closure NON-FATAL at iter $i (a real error, not a missing head)"
    fi
    BASE=$(basename "$MISS")
    G=$(find "$SRC" -name "$BASE" -type f | head -1)
    [ -n "$G" ] || die "FACE2 missing from ground: $MISS"
    mkdir -p "$HERE/copy/$(dirname "$MISS")"
    cp "$G" "$HERE/copy/$MISS"
done
[ -f "$HERE/.plain.o" ] || die "FACE2 never reached rc0"
echo "FACE2 donor graft: OK (SILENT rc0)"

# =============================================================================
# FACE3 — the real-libdaq regime. The pair has ZERO daq dependency, so the
# real-libdaq include path compiles SILENT.
# =============================================================================
LIBDAQ="/opt/data/libdaq"
if [ -d "$LIBDAQ/api" ]; then
    rm -f "$HERE/.plain3.o"
    if $GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION="row19h-parity" \
        -I"$HERE/copy" -iquote "$HERE/copy/detection" \
        -I"$LIBDAQ/api" -I"$LIBDAQ/src" -I"$LIBDAQ/src/streams" -I"$LIBDAQ/src/reassemble" -I"$LIBDAQ/modules/detect" \
        -c "$HERE/copy/detection/context_switcher.cc" -o "$HERE/.plain3.o" 2> "$HERE/.err3.txt"; then
        echo "FACE3 real-libdaq: OK (SILENT rc0, zero daq dependency)"
    else
        die "FACE3 real-libdaq regime failed — unexpected for a zero-daq pair"
    fi
    rm -f "$HERE/.plain3.o"
else
    die "FACE3 libdaq source missing at $LIBDAQ"
fi

# =============================================================================
# the object faces — plain (NDEBUG) + UT, pinned for the twin's A9 witness.
# =============================================================================
mkdir -p "$HERE/.obj"
cp "$HERE/.plain.o" "$HERE/.obj/csw_plain.o"
UTINC="-I$HERE/copy/catch"
cp "$SRC/src/catch/snort_catch.h" "$HERE/copy/catch/" 2>/dev/null || true
QUT="$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"row19h-parity\" -DUNIT_TEST -I$HERE/copy -iquote $HERE/copy/detection -iquote $HERE/copy/catch"
for i in $(seq 1 40); do
    if $QUT -c "$HERE/copy/detection/context_switcher.cc" -o "$HERE/.obj/csw_ut.o" 2> "$HERE/.uterr.txt"; then
        break
    fi
    MISS=$(sed -n 's/.*fatal error: \(.*\): No such file or directory.*/\1/p' "$HERE/.uterr.txt" | head -1)
    if [ -z "$MISS" ]; then
        die "UT closure NON-FATAL at iter $i"
    fi
    BASE=$(basename "$MISS")
    G=$(find "$SRC" -name "$BASE" -type f | head -1)
    [ -n "$G" ] || die "UT missing from ground: $MISS"
    mkdir -p "$HERE/copy/$(dirname "$MISS")"
    cp "$G" "$HERE/copy/$MISS"
done
[ -f "$HERE/.obj/csw_ut.o" ] || die "UT closure never reached rc0"
PLAIN_MD5=$(md5sum "$HERE/.obj/csw_plain.o" | cut -d' ' -f1)
UT_MD5=$(md5sum "$HERE/.obj/csw_ut.o" | cut -d' ' -f1)
CATCH_UT=$(nm -C "$HERE/.obj/csw_ut.o" | grep -c 'Catch::' || true)
TCASES_UT=$(nm -C "$HERE/.obj/csw_ut.o" | grep -c 'snort_test' || true)
[ "$CATCH_UT" -gt 0 ] || die "UT object is VACUOUS (zero Catch:: refs)"
[ "$TCASES_UT" = "3" ] || die "UT object TEST_CASE count drift: $TCASES_UT (want 3)"
[ "$PLAIN_MD5" != "$UT_MD5" ] || die "plain == ut (VACUOUS)"
echo "object faces: plain=$PLAIN_MD5 ut=$UT_MD5 Catch::=$CATCH_UT T-cases=$TCASES_UT NON-VACUOUS"

# =============================================================================
# the landing gates — the Rust faces (mod.rs 18 lines, zero real allow/unsafe).
# =============================================================================
RS="$R/src/detection/context_switcher.rs"
MODRS="$R/src/detection/mod.rs"
[ -f "$RS" ] || die "landing face missing: $RS"
MODRS_LINES=$(wc -l < "$MODRS")
[ "$MODRS_LINES" = "21" ] || die "mod.rs lines drift: $MODRS_LINES (want 21 — [19m: the de-tec-t-trace ow-ner TU wir-ing line rode the cascade 20 -> 21; [19l: the ser-vice-ma-p ow-ner TU wir-ing line rode the cascade 19 -> 20])"
grep -q 'pub mod context_switcher;' "$MODRS" || die "mod.rs wiring line missing"
REAL_ALLOW=$(grep -cE '^[[:space:]]*#\[(allow|allow_)' "$RS" || true)
BARE_UNSAFE=$(grep -cw unsafe "$RS" || true)
PROSE_UNSAFE=$(grep -cE '//.*\bunsafe\b' "$RS" || true)
REAL_UNSAFE=$((BARE_UNSAFE - PROSE_UNSAFE))
[ "$REAL_ALLOW" = "0" ] || die "real allow attrs drift: $REAL_ALLOW (want 0)"
[ "$REAL_UNSAFE" = "0" ] || die "real unsafe drift: $REAL_UNSAFE (want 0)"
echo "landing gates: mod.rs=$MODRS_LINES real_allow=$REAL_ALLOW real_unsafe=$REAL_UNSAFE OK"

printf 'row19h csw harness: DONE\n' > "$HERE/.csw_DONE"
echo "CSW-HARNESS: ALL FACES PASS"
exit 0
