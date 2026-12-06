#!/usr/bin/env bash
# =============================================================================
# tools/ips_harness/build.sh — row-19i, the detection ips-context owner home
# (the ips_context.cc 339 L / .h 191 L pair = 530 L ledger), cloned from the
# 19h context-switcher row (the SECOND test-carrying row) and the 19g extract
# row (the FIRST test-carrying row).
#
# THE EXACTLY-7 tracked-face contract (the 19h mirror): ONLY these seven faces
# are tracked —
#   .gitignore + build.sh + probe.cc + probe_faceA.cc + vectors.txt +
#   vectors_faceA.txt + PLAN.md
# NO gate.txt ships HERE. The walked gate census stays 33/9/25/1 UNMOVED.
# Everything else is a RUN ARTIFACT (cp'd donor tree, bare tree, objects, E9
# receipt, .ips_DONE) and stays untracked via .gitignore.
#
# THE 19i DIALECT (the TEST-CARRYING face, the 19h mirror — FIVE Catch2 cases):
#   - ips_context.cc  TEST_CASE=5 (the Catch2 seats 187/228/244/266/291) /
#     UNIT_TEST=2 / SECTION=2 (:198/:207) / REQUIRE=0 / CHECK=55 / daq=1. The
#     19h row proved a Catch2 unit-test-carrying ground lands as a
#     test-carrying row: the tests/ips_parity_test.rs twin re-asserts the
#     semantics against the Rust faces.
#   - the dependency pair ips_context_chain.{cc,h} (120/54 L) + the context-data
#     pair ips_context_data.{cc,h} (71/64 L) ride the SAME CMake ledger; the
#     chain + data id-counter faces landed at 19h inside the switcher carrier
#     (ONE-HOME ledger). THIS row ports the IpsContext OWNER body itself.
#
# RUN: bash tools/ips_harness/build.sh
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
R="$(cd "$HERE/../.." && pwd)"
SRC="/opt/data/snort3-src"
CC="gcc"
GXX="g++"

die() { echo "IPS-HARNESS FAIL: $*" >&2; exit 1; }

cd "$R"

# =============================================================================
# D1 — the ground faces (md5 + line count + ledger). The pair is 530 L.
# =============================================================================
CC_MD5=$(md5sum "$SRC/src/detection/ips_context.cc" | cut -d' ' -f1)
CC_LINES=$(wc -l < "$SRC/src/detection/ips_context.cc")
H_MD5=$(md5sum "$SRC/src/detection/ips_context.h" | cut -d' ' -f1)
H_LINES=$(wc -l < "$SRC/src/detection/ips_context.h")
[ "$CC_MD5" = "6b141584caeab669e57ffbcdcf98eede" ] || die "ground cc md5 drift: $CC_MD5"
[ "$CC_LINES" = "339" ] || die "ground cc lines drift: $CC_LINES"
[ "$H_MD5" = "c216e1a5a97e1b9f33c17597bbd84267" ] || die "ground h md5 drift: $H_MD5"
[ "$H_LINES" = "191" ] || die "ground h lines drift: $H_LINES"
LEDGER=$((CC_LINES + H_LINES))
[ "$LEDGER" = "530" ] || die "ledger drift: $LEDGER"

# =============================================================================
# D2 — the dialect gates (the TEST-CARRYING face, the 19h mirror — FIVE cases).
# =============================================================================
UT_CC=$(grep -c '#ifdef UNIT_TEST\|#if.*UNIT_TEST' "$SRC/src/detection/ips_context.cc" || true)
UT_H=$(grep -c '#ifdef UNIT_TEST\|#if.*UNIT_TEST' "$SRC/src/detection/ips_context.h" || true)
TC_CC=$(grep -c 'TEST_CASE' "$SRC/src/detection/ips_context.cc" || true)
TC_H=$(grep -c 'TEST_CASE' "$SRC/src/detection/ips_context.h" || true)
SEC_CC=$(grep -c 'SECTION' "$SRC/src/detection/ips_context.cc" || true)
REQ_CC=$(grep -c 'REQUIRE' "$SRC/src/detection/ips_context.cc" || true)
CHK_CC=$(grep -c 'CHECK' "$SRC/src/detection/ips_context.cc" || true)
DAQ_CC=$(grep -c 'DAQ_PktHdr_t\|daq' "$SRC/src/detection/ips_context.cc" || true)
DAQ_H=$(grep -c 'DAQ_PktHdr_t\|daq' "$SRC/src/detection/ips_context.h" || true)
[ "$UT_CC" = "2" ] || die "cc UNIT_TEST seats drift: $UT_CC (want 2)"
[ "$UT_H" = "0" ] || die "h UNIT_TEST seats drift: $UT_H (want 0)"
[ "$TC_CC" = "5" ] || die "cc TEST_CASE drift: $TC_CC (want 5)"
[ "$TC_H" = "0" ] || die "h TEST_CASE drift: $TC_H (want 0)"
[ "$SEC_CC" = "2" ] || die "cc SECTION drift: $SEC_CC (want 2)"
[ "$REQ_CC" = "0" ] || die "cc REQUIRE drift: $REQ_CC (want 0)"
[ "$CHK_CC" = "55" ] || die "cc CHECK drift: $CHK_CC (want 55)"
[ "$DAQ_CC" = "1" ] && [ "$DAQ_H" = "1" ] || die "daq seats drift: cc=$DAQ_CC h=$DAQ_H (want 1/1)"

# =============================================================================
# D3/D4/D5 — the statics gates (the cc :224/:225 UT helpers + the h constants).
# =============================================================================
TL_CC=$(grep -c 'THREAD_LOCAL' "$SRC/src/detection/ips_context.cc" || true)
TL_H=$(grep -c 'THREAD_LOCAL' "$SRC/src/detection/ips_context.h" || true)
ST_CC_COL0=$(grep -c '^static' "$SRC/src/detection/ips_context.cc" || true)
ST_CC_WORD=$(grep -cw 'static' "$SRC/src/detection/ips_context.cc" || true)
ST_H_WORD=$(grep -cw 'static' "$SRC/src/detection/ips_context.h" || true)
ST_H_COL0=$(grep -c '^static' "$SRC/src/detection/ips_context.h" || true)
[ "$TL_CC" = "0" ] || die "cc THREAD_LOCAL drift: $TL_CC (want 0)"
[ "$TL_H" = "0" ] || die "h THREAD_LOCAL drift: $TL_H (want 0)"
[ "$ST_CC_COL0" = "2" ] || die "cc col-0 static drift: $ST_CC_COL0 (want 2)"
[ "$ST_CC_WORD" = "3" ] || die "cc static word drift: $ST_CC_WORD (want 3)"
[ "$ST_H_WORD" = "2" ] || die "h static word drift: $ST_H_WORD (want 2)"
[ "$ST_H_COL0" = "0" ] || die "h col-0 static drift: $ST_H_COL0 (want 0)"

# =============================================================================
# D7 — the CMake seat (the adjacent-pair face, 19f-style).
# =============================================================================
CML_MD5=$(md5sum "$SRC/src/detection/CMakeLists.txt" | cut -d' ' -f1)
[ "$CML_MD5" = "2e4be693735024fe80025f491cb3e0fc" ] || die "CMakeLists md5 drift: $CML_MD5"
CML_CC_SEAT=$(grep -n 'ips_context.cc' "$SRC/src/detection/CMakeLists.txt" | head -1 | cut -d: -f1)
CML_H_SEAT=$(grep -n 'ips_context.h' "$SRC/src/detection/CMakeLists.txt" | head -1 | cut -d: -f1)
[ "$CML_CC_SEAT" = "38" ] || die "CMake cc seat drift: $CML_CC_SEAT (want 38)"
[ "$CML_H_SEAT" = "6" ] || die "CMake h seat drift: $CML_H_SEAT (want 6)"

# =============================================================================
# D8 — the seed walk. The vectors are md5-registered contracts: drift-then-
# refuse. The walk is printed then compared against the committed seed.
# =============================================================================
WALK="$(printf 'Q row19i-ips-ladder\n'
printf 'D1 ground: cc=%sL/%s h=%sL/%s ledger=%s\n' "$CC_LINES" "$CC_MD5" "$H_LINES" "$H_MD5" "$LEDGER"
printf 'D2 dialect-TEST-carrying: TEST_CASE=%s/0 UNIT_TEST=%s/0 CPPUTEST=0/0 CATCH=0/0 SECTION=%s/0 REQUIRE=%s/%sCHECK\n' "$TC_CC" "$UT_CC" "$SEC_CC" "$REQ_CC" "$CHK_CC"
printf 'D3 dialect-TEST_CASE-seats: 187,228,244,266,291 (the 5 Catch2 cases; the UT closure is NON-vacuous)\n'
printf 'D4 statics-cc: col0=%s seats=224,225 word=%s (the post_val + test_post UT helpers)\n' "$ST_CC_COL0" "$ST_CC_WORD"
printf 'D5 statics-h: word=%s col0=%s seats=173,177 inline-word=%s inline-seats=173,177\n' "$ST_H_WORD" "$ST_H_COL0" "$ST_H_WORD"
printf 'D6 THREAD_LOCAL: cc=%s seats=NONE h=%s\n' "$TL_CC" "$TL_H"
printf 'D7 daq: cc=%s seats=58 h=%s\n' "$DAQ_CC" "$DAQ_H"
printf 'D8 CMake: md5=%s lines=%s cc-seat=%s h-seat=%s\n' "$CML_MD5" "$(wc -l < "$SRC/src/detection/CMakeLists.txt")" "$CML_CC_SEAT" "$CML_H_SEAT"
printf 'fin=PASS\n')"

SEED="$HERE/vectors.txt"
if [ -f "$SEED" ]; then
    printf '%s\n' "$WALK" > "$HERE/.vectors_walk"
    if ! cmp -s "$SEED" "$HERE/.vectors_walk"; then
        echo "IPS-HARNESS: vectors.txt DRIFTED from the fresh walk — refusing (the vectors are md5-registered contracts, NEVER edited)." >&2
        diff "$SEED" "$HERE/.vectors_walk" >&2 || true
        exit 1
    fi
    rm -f "$HERE/.vectors_walk"
fi
printf '%s\n' "$WALK"

# =============================================================================
# FACE1 — the bare-tree die. The probe dies the fatal at h:30:10 (the ips-
# context h's :30 include rides the bare tree).
# =============================================================================
rm -rf "$HERE/face1"
mkdir -p "$HERE/face1/detection"
cp "$SRC/src/detection/ips_context.cc" "$HERE/face1/detection/"
cp "$SRC/src/detection/ips_context.h" "$HERE/face1/detection/"
cp "$HERE/probe.cc" "$HERE/face1/"
if $GXX -std=c++17 -fsyntax-only "$HERE/face1/probe.cc" -I"$HERE/face1" -iquote "$HERE/face1/detection" 2> "$HERE/E4_bare.txt"; then
    die "FACE1 bare regime compiled SILENT — expected a die"
fi
grep -q 'ips_context.h:30:10\|detection_buf.h' "$HERE/E4_bare.txt" || die "FACE1 die seat drift — expected the :30 include face"
echo "FACE1 bare die: OK (h:30:10 -> detection/detection_buf.h)"

# =============================================================================
# FACE2 — the donor graft closure. The pair's heads are grafted from ground
# until the plain compile resolves rc0.
# =============================================================================
rm -rf "$HERE/copy"
mkdir -p "$HERE/copy"
cp -a "$R/tools/ipheavy_harness/copy/." "$HERE/copy/" 2>/dev/null || die "donor copy missing"
find "$HERE/copy" -name '*.o' -delete
# graft the ground ips_context pair + the chain + data + detection_engine.h
cp "$SRC/src/detection/ips_context.cc" "$HERE/copy/detection/"
cp "$SRC/src/detection/ips_context.h" "$HERE/copy/detection/"
cp "$SRC/src/detection/ips_context_chain.h" "$HERE/copy/detection/" 2>/dev/null || true
cp "$SRC/src/detection/ips_context_data.h" "$HERE/copy/detection/" 2>/dev/null || true
cp "$SRC/src/detection/detection_engine.h" "$HERE/copy/detection/"
# walk the closure: graft each missing head from ground until rc0
GIX="$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"row19i-parity\" -I$HERE/copy -iquote $HERE/copy/detection"
for i in $(seq 1 40); do
    if $GIX -c "$HERE/copy/detection/ips_context.cc" -o "$HERE/.plain.o" 2> "$HERE/.err.txt"; then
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
# FACE3 — the real-libdaq regime. The pair carries ONE daq seat (the DAQ_PktHdr_t
# pkth member), so the real-libdaq include path compiles SILENT.
# =============================================================================
LIBDAQ="/opt/data/libdaq"
if [ -d "$LIBDAQ/api" ]; then
    rm -f "$HERE/.plain3.o"
    if $GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION="row19i-parity" \
        -I"$HERE/copy" -iquote "$HERE/copy/detection" \
        -I"$LIBDAQ/api" -I"$LIBDAQ/src" -I"$LIBDAQ/src/streams" -I"$LIBDAQ/src/reassemble" -I"$LIBDAQ/modules/detect" \
        -c "$HERE/copy/detection/ips_context.cc" -o "$HERE/.plain3.o" 2> "$HERE/.err3.txt"; then
        echo "FACE3 real-libdaq: OK (SILENT rc0)"
    else
        die "FACE3 real-libdaq regime failed — unexpected for a one-daq pair"
    fi
    rm -f "$HERE/.plain3.o"
else
    die "FACE3 libdaq source missing at $LIBDAQ"
fi

# =============================================================================
# the object faces — plain (NDEBUG) + UT, pinned for the twin's A9 witness.
# =============================================================================
mkdir -p "$HERE/.obj"
cp "$HERE/.plain.o" "$HERE/.obj/ips_plain.o"
UTINC="-I$HERE/copy/catch"
cp "$SRC/src/catch/snort_catch.h" "$HERE/copy/catch/" 2>/dev/null || true
QUT="$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"row19i-parity\" -DUNIT_TEST -I$HERE/copy -iquote $HERE/copy/detection -iquote $HERE/copy/catch"
for i in $(seq 1 40); do
    if $QUT -c "$HERE/copy/detection/ips_context.cc" -o "$HERE/.obj/ips_ut.o" 2> "$HERE/.uterr.txt"; then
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
[ -f "$HERE/.obj/ips_ut.o" ] || die "UT closure never reached rc0"
PLAIN_MD5=$(md5sum "$HERE/.obj/ips_plain.o" | cut -d' ' -f1)
UT_MD5=$(md5sum "$HERE/.obj/ips_ut.o" | cut -d' ' -f1)
CATCH_UT=$(nm -C "$HERE/.obj/ips_ut.o" | grep ' U ' | grep -c 'Catch::' || true)
TCASES_UT=$(nm -C "$HERE/.obj/ips_ut.o" | grep -c 'snort_test' || true)
[ "$CATCH_UT" -gt 0 ] || die "UT object is VACUOUS (zero Catch:: refs)"
[ "$TCASES_UT" = "5" ] || die "UT object TEST_CASE count drift: $TCASES_UT (want 5)"
[ "$PLAIN_MD5" != "$UT_MD5" ] || die "plain == ut (VACUOUS)"
echo "object faces: plain=$PLAIN_MD5 ut=$UT_MD5 Catch::=$CATCH_UT T-cases=$TCASES_UT NON-VACUOUS"

# =============================================================================
# the landing gates — the Rust faces (mod.rs 18 lines, zero real allow/unsafe).
# =============================================================================
RS="$R/src/detection/ips_context.rs"
MODRS="$R/src/detection/mod.rs"
[ -f "$RS" ] || die "landing face missing: $RS"
MODRS_LINES=$(wc -l < "$MODRS")
[ "$MODRS_LINES" = "22" ] || die "mod.rs lines drift: $MODRS_LINES (want 22 — [19n: the de-tec-t ow-ner TU wir-ing line rode the cascade 21 -> 22; [19m: the de-tec-t-trace ow-ner TU wir-ing line rode the cascade 20 -> 21])"
grep -q 'pub mod ips_context;' "$MODRS" || die "mod.rs wiring line missing"
REAL_ALLOW=$(grep -cE '^[[:space:]]*#\[(allow|allow_)' "$RS" || true)
BARE_UNSAFE=$(grep -cw unsafe "$RS" || true)
PROSE_UNSAFE=$(grep -cE '//.*\bunsafe\b' "$RS" || true)
REAL_UNSAFE=$((BARE_UNSAFE - PROSE_UNSAFE))
[ "$REAL_ALLOW" = "0" ] || die "real allow attrs drift: $REAL_ALLOW (want 0)"
[ "$REAL_UNSAFE" = "0" ] || die "real unsafe drift: $REAL_UNSAFE (want 0)"
echo "landing gates: mod.rs=$MODRS_LINES real_allow=$REAL_ALLOW real_unsafe=$REAL_UNSAFE OK"

printf 'row19i ips harness: DONE\n' > "$HERE/.ips_DONE"
echo "IPS-HARNESS: ALL FACES PASS"
exit 0
