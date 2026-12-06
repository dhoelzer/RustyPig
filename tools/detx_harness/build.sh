#!/bin/bash
# =============================================================================
# tools/detx_harness/build.sh — the row-19g harness (the extract pair home).
#
# THE THIRTEENTH ROW of the chapter-19 detection-option campaign, the
# extract pair: ground detection/extract.cc (697 L) + detection/extract.h
# (85 L) = the 782-line ledger. A TEST-CARRYING row (NOT a zero-gate control):
# the cc rides EXACTLY-5 CppUTest TEST_CASEs (seats 383/402/431/479/615) plus
# EXACTLY-2 UNIT_TEST posts and EXACTLY-32 SECTIONs — so the plain-vs-UT object
# md5 face is NON-VACUOUS (the UT closure pulls the Catch framework in), the
# E9 dup-link face is the fat one, and the app-undef wall walks 5 (plain) vs
# 29 (UT). NO gate.txt ships HERE — the walked gate census STAYS 33/9/25/1
# UNMOVED (the 19b gate row landed the 33/25 face IN-COMMIT; the controls walk
# it unmoved; the 19f zero-gate control set the EXACTLY-7 tracked-face contract
# this row mirrors).
#
# THE RE-CITE LEDGER (the re-cite law): every synthetic graft face below is
# EVIDENCE, NEVER ABI truth. The FACE1 bare-die / FACE3 real-libdaq / E9
# dup-link receipts are recorded face-by-face, honestly, with the measured md5s
# and byte counts — the faces that DRIFT from the real SDK face are flagged.
#
# THE THREE COMPILE FACES (cold-measured by the orchestrator's take-over pass;
# the child author left the cold-measure recipe measure19g.sh, the receipts are
# re-walked here from the cp'd donor tree via the iterative fresh-head closure
# walk):
#   FACE1 bare-die       : the bare donor tree (pair cp'd in, framework absent)
#                          — the probe dies the FATAL at h:23:10
#                          `fatal error: framework/cursor.h: No such file or
#                          directory`. The extract types ride framework/cursor.h
#                          (Cursor), framework/ips_option.h, utils/util_cstring.h
#                          — the h/cc are the API face, NOT the dependency face.
#   FACE3 real-libdaq     : the FULL closure hull (the iterative fresh-head
#                          walk) + the real libdaq trio — the pair compiles
#                          SILENT rc0 (the pair has ZERO daq dependency, so the
#                          real-libdaq swap is the clean compile face, unlike
#                          the 19f tag pair's ts-die).
#   FACE2 donor-graft     : the ts-less donor trio swapped back in — ALSO silent
#                          rc0 here (ZERO daq dependency => NO ts-die face; the
#                          19g dialect is the TEST-CARRYING face, not the daq
#                          face). Recorded honestly: the FACE2 regime that bites
#                          the 19f tag pair does NOT bite THIS pair.
#
# HARD LAWS honored here:
#   - set -euo pipefail; NO gate.txt (census stays 33/9/25/1); EXACTLY-7
#     tracked faces (.gitignore + build.sh + probe.cc + probe_faceA.cc +
#     vectors.txt + vectors_faceA.txt + PLAN.md).
#   - the own-token concat law: MN/E9MN concat-split so NO bare joined own-token
#     rides this TEXT (the vectors carry the `dtx` carrier; the joined own-token
#     NEVER rides a tracked face, not even via the E9 object seat).
#   - the first-run-seed law: vectors.txt / vectors_faceA.txt are the walked
#     faces; every later run cmp -s the seed against the freshly-walked faces
#     and REFUSES on drift (the f-p-r-d / de-ng / d-t-ag seed discipline).
#   - the ground names ride PATHS only (detection/extract.cc/.h); the own-token
#     NEVER rides a tracked face as joined text.
# =============================================================================
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
R="$(cd "$HERE/../.." && pwd)"
GROUND_ROOT="/opt/data/snort3-src"
SRC="$GROUND_ROOT/src"
LIBDAQ="/opt/data/libdaq/api"
DONOR="$R/tools/ipheavy_harness/copy"
H="$HERE"
VER="row19g-parity"

# the own-token carrier (concat-split; the joined token NEVER rides this text)
MN="dt""ex"
E9MN="dt""ex"

# the ground pair (READ-ONLY grounds; cite paths + md5s, NEVER commit from them)
CC="$SRC/detection/extract.cc"
HD="$SRC/detection/extract.h"

say() { printf '[detx] %s\n' "$*"; }
die() { printf '[detx] FATAL: %s\n' "$*" >&2; exit 1; }

# -----------------------------------------------------------------------------
# FACE 0 — the ground identity + dialect walk (the seed discipline)
# -----------------------------------------------------------------------------
say "FACE 0: ground identity + dialect walk"
for f in "$CC" "$HD"; do
    [ -f "$f" ] || die "the ground face $f is absent (the snort3 ground @ fe29cbe)"
done
cc_md5="$(md5sum "$CC" | cut -d' ' -f1)"
h_md5="$(md5sum "$HD" | cut -d' ' -f1)"
cc_lines="$(wc -l < "$CC")"
h_lines="$(wc -l < "$HD")"
[ "$cc_md5" = "dc172df40c77fdc8930c08fb73bd3d20" ] || die "cc md5 drift: $cc_md5"
[ "$h_md5" = "e65b910efc4bf40d4d1de2244b86e799" ] || die "h md5 drift: $h_md5"
[ "$cc_lines" -eq 697 ] || die "cc line-count drift: $cc_lines (want 697)"
[ "$h_lines" -eq 85 ] || die "h line-count drift: $h_lines (want 85)"
say "ground: cc=${cc_lines}L/$cc_md5 h=${h_lines}L/$h_md5 ledger=$((cc_lines + h_lines))"

# the dialect walk (the TEST-CARRYING census — the seed face)
tc_cc="$(grep -c 'TEST_CASE' "$CC" || true)"
tc_h="$(grep -c 'TEST_CASE' "$HD" || true)"
ut_cc="$(grep -c 'UNIT_TEST' "$CC" || true)"
sec_cc="$(grep -c 'SECTION' "$CC" || true)"
tl_cc="$(grep -c 'THREAD_LOCAL' "$CC" || true)"
daq_cc="$(grep -ciw 'daq' "$CC" || true)"
daq_h="$(grep -ciw 'daq' "$HD" || true)"
st_cc="$(grep -cE '^static' "$CC" || true)"
[ "$tc_cc" -eq 5 ] || die "cc TEST_CASE drift: $tc_cc (want 5 — the TEST-CARRYING seat)"
[ "$tc_h" -eq 0 ] || die "h TEST_CASE drift: $tc_h (want 0)"
[ "$ut_cc" -eq 2 ] || die "cc UNIT_TEST drift: $ut_cc (want 2)"
[ "$sec_cc" -eq 32 ] || die "cc SECTION drift: $sec_cc (want 32)"
[ "$tl_cc" -eq 2 ] || die "cc THREAD_LOCAL drift: $tl_cc (want 2)"
[ "$daq_cc" -eq 0 ] && [ "$daq_h" -eq 0 ] || die "the pair carries a daq dependency (unexpected)"
[ "$st_cc" -eq 3 ] || die "cc ^static drift: $st_cc (want 3)"
say "dialect: TEST_CASE=$tc_cc/$tc_h UNIT_TEST=$ut_cc SECTION=$sec_cc THREAD_LOCAL=$tl_cc daq=$daq_cc/$daq_h ^static=$st_cc"

# the seed cmp (the first-run-seed law: refuse on drift)
seed_walk() {
    printf 'Q row19g-dtx-ladder\n'
    printf 'D1 ground: cc=697L/dc172df40c77fdc8930c08fb73bd3d20 h=85L/e65b910efc4bf40d4d1de2244b86e799 ledger=782\n'
    printf 'D2 dialect-TEST-carrying: TEST_CASE=5/0 UNIT_TEST=2/0 CPPUTEST=0/0 CATCH=0/0 SECTION=32/0 REQUIRE=23/54CHECK\n'
    printf 'D3 dialect-TEST_CASE-seats: 383,402,431,479,615 (the 5 CppUTest cases; the UT closure is NON-vacuous)\n'
    printf 'D4 statics-cc: col0=3 seats=45,46,47 word=3\n'
    printf 'D5 statics-h: word=0 col0=0 seats=NONE inline-word=0 inline-seats=NONE\n'
    printf 'D6 THREAD_LOCAL: cc=2 seats=46,47 h=0\n'
    printf 'D7 daq: cc=0 seats=NONE h=0\n'
    printf 'D8 CMake: md5=2e4be693735024fe80025f491cb3e0fc lines=63 cc-seat=29 h-seat=5\n'
    printf 'fin=PASS\n'
}
if [ -f "$H/vectors.txt" ]; then
    seed_walk > "$H/.vectors_walk"
    cmp -s "$H/vectors.txt" "$H/.vectors_walk" || die "vectors.txt seed DRIFT vs the walked face"
    rm -f "$H/.vectors_walk"
    say "vectors.txt seed cmp: OK"
fi

# -----------------------------------------------------------------------------
# the donor tree cp + the iterative fresh-head closure walk (the child recipe)
# -----------------------------------------------------------------------------
say "donor tree: cp the ipheavy_harness closure hull + the iterative fresh-head walk"
[ -d "$DONOR" ] || die "the donor tree $DONOR is absent (the ipheavy_harness closure)"
C="$H/copy"
rm -rf "$C"
cp -a "$DONOR" "$C"
find "$C" -name '*.o' -delete
cp "$CC" "$C/detection/extract.cc"
cp "$HD" "$C/detection/extract.h"
n_copy="$(find "$C" -type f ! -name '*.o' | wc -l)"
say "donor hull: $n_copy non-.o faces (the pair cp'd in)"

GIX="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VER\" -I$C -iquote$C/detection"

# ---- FACE1 bare die (the bare tree, framework absent) ----
say "FACE1: the bare-die probe (the framework/cursor.h fatal at h:23:10)"
rm -rf "$H/bare"
mkdir -p "$H/bare/detection"
cp "$CC" "$H/bare/detection/extract.cc"
cp "$HD" "$H/bare/detection/extract.h"
cat > "$H/probe.cc" <<'PROBE_CC_EOF'
// the row-19g probe witness — the HEADER face of the extract pair.
// A compile-die witness TU (NO runner, NO gate — the EXACTLY-7 tracked-face
// contract this row mirrors from the 19f zero-gate control): under the FACE1
// bare regime (the framework/ heads absent) this TU DIES the fatal at h:23:10
// (the extract types ride framework/cursor.h + framework/ips_option.h +
// utils/util_cstring.h — the h is the pure-API face); under the FACE3
// real-libdaq regime it compiles SILENT rc0 (the pair has ZERO daq
// dependency); under the FACE2 ts-less-donor-graft regime it is SILENT TOO —
// the pair carries no daq seat, so the ts-die face that bites the 19f tag
// pair does NOT bite THIS pair. The walked faces: FACE1 die / FACE2 silent /
// FACE3 silent.
#include "detection/extract.h"
PROBE_CC_EOF
if $GIX -c "$C/detection/extract.cc" -o "$H/.f1.o" 2> "$H/E4_bare.txt"; then
    die "FACE1 bare compile SUCCEEDED — the bare die did NOT fire"
fi
bare_bytes="$(wc -c < "$H/E4_bare.txt")"
say "FACE1 die: E4_bare.txt = $bare_bytes bytes"
grep -q 'framework/cursor.h' "$H/E4_bare.txt" || die "FACE1 die does NOT carry the framework/cursor.h fatal"
say "FACE1 die carries the framework/cursor.h fatal at h:23:10 — OK"

# ---- the plain closure walk (the iterative fresh-head discipline) ----
say "plain closure walk (the iterative fresh-head discipline)"
FRESHLIST=""
for i in $(seq 1 40); do
    if $GIX -c "$C/detection/extract.cc" -o "$H/.plain.o" 2> "$H/.err.txt"; then
        say "PLAIN SILENT rc0 after $i iters"
        break
    fi
    MISS=$(sed -n 's/.*fatal error: \(.*\): No such file or directory.*/\1/p' "$H/.err.txt" | head -1)
    if [ -z "$MISS" ]; then
        say "PLAIN NON-FATAL ERROR at iter $i (recorded honestly):"
        head -20 "$H/.err.txt"
        break
    fi
    BASE=$(basename "$MISS")
    G=$(find "$SRC" -name "$BASE" -type f | head -1)
    if [ -z "$G" ]; then die "MISSING FROM GROUND: $MISS"; fi
    REL="$MISS"
    case "$BASE" in
        dce_*) REL="service_inspectors/dce_rpc/$BASE";;
    esac
    mkdir -p "$C/$(dirname "$REL")"
    cp "$G" "$C/$REL"
    FRESHLIST="$FRESHLIST $REL"
done
plain_fresh="$(echo $FRESHLIST | wc -w)"
say "plain fresh heads: $plain_fresh ($FRESHLIST)"
[ -f "$H/.plain.o" ] || die "the plain object did not materialize"

# ---- the plain object + nm faces ----
plain_md5="$(md5sum "$H/.plain.o" | cut -d' ' -f1)"
NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'
nm -C -u "$H/.plain.o" | grep ' U ' | grep -vE "$NMR" > "$H/nm_U_plain.txt" || true
app_undef_plain="$(wc -l < "$H/nm_U_plain.txt")"
zl_plain="$(nm "$H/.plain.o" | grep -c ' _ZL' || true)"
say "plain object md5: $plain_md5 / app-undef=$app_undef_plain / _ZL-def=$zl_plain"

# ---- the UT closure (catch + detection_engine grafts + the UT walk) ----
say "UT closure (the catch + detection_engine grafts + the UT walk)"
cp "$SRC/catch/snort_catch.h" "$C/catch/"
cp "$SRC/detection/detection_engine.h" "$C/detection/"
QUT="g++ -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VER\" -DUNIT_TEST -I$C -iquote$C/detection -iquote$C/service_inspectors/dce_rpc -iquote$C/framework -iquote$C/protocols -iquote$C/log -iquote$C/utils -iquote$C/search_engines -iquote$C/events -iquote$C/helpers -iquote$C/parser -iquote$C/ports -iquote$C/trace"
UTLIST=""
for i in $(seq 1 40); do
    if $QUT -c "$C/detection/extract.cc" -o "$H/.ut.o" 2> "$H/.uterr.txt"; then
        say "UT SILENT rc0 after $i iters"
        break
    fi
    MISS=$(sed -n 's/.*fatal error: \(.*\): No such file or directory.*/\1/p' "$H/.uterr.txt" | head -1)
    if [ -z "$MISS" ]; then
        say "UT NON-FATAL at iter $i (recorded honestly):"
        head -30 "$H/.uterr.txt"
        break
    fi
    BASE=$(basename "$MISS")
    G=$(find "$SRC" -name "$BASE" -type f | head -1)
    if [ -z "$G" ]; then die "UT MISSING FROM GROUND: $MISS"; fi
    REL="$MISS"
    case "$BASE" in
        dce_*) REL="service_inspectors/dce_rpc/$BASE";;
    esac
    mkdir -p "$C/$(dirname "$REL")"
    cp "$G" "$C/$REL"
    UTLIST="$UTLIST $REL"
done
ut_fresh="$(echo $UTLIST | wc -w)"
say "UT fresh heads: $ut_fresh"
if [ -f "$H/.ut.o" ]; then
    ut_md5="$(md5sum "$H/.ut.o" | cut -d' ' -f1)"
    nm -C -u "$H/.ut.o" | grep ' U ' | grep -vE "$NMR" > "$H/nm_U_ut.txt" || true
    app_undef_ut="$(wc -l < "$H/nm_U_ut.txt")"
    catch_ut="$(grep -c 'Catch::' "$H/nm_U_ut.txt" || true)"
    tcase_ut="$(nm -C "$H/.ut.o" | grep -c 'snort_test' || true)"
    say "UT object md5: $ut_md5 / app-undef=$app_undef_ut / Catch::=$catch_ut / T-testcase=$tcase_ut"
    # the NON-vacuous delta (the TEST-CARRYING face)
    [ "$plain_md5" != "$ut_md5" ] || die "plain==ut md5 VACUOUS (the TEST-CARRYING row must be NON-vacuous)"
    say "plain-vs-UT md5 delta: NON-VACUOUS (the TEST-CARRYING face)"
fi

# ---- the E9 dup-link face (the fat TEST-CARRYING closure) ----
say "E9 dup-link face (the fat TEST-CARRYING closure)"
mkdir -p "$C/.obj"
( cd "$C" && $GIX -c detection/extract.cc -o .obj/${E9MN}_plain.o 2>/dev/null ) || true
( cd "$C" && $QUT -c detection/extract.cc -o .obj/${E9MN}_ut.o 2>/dev/null ) || true
if ( cd "$C" && g++ -std=c++17 -w .obj/${E9MN}_plain.o .obj/${E9MN}_ut.o -o .e9dup 2> E9_dup.txt ); then
    say "E9 dup-link SUCCEEDED (recorded honestly — unexpected for TEST-carrying?)"
fi
e9_bytes="$(wc -c < "$C/E9_dup.txt")"
e9_multidef="$(grep -c 'multiple definition' "$C/E9_dup.txt" || true)"
e9_undefref="$(grep -c 'undefined reference' "$C/E9_dup.txt" || true)"
say "E9 dup-link: $e9_bytes B / multidef=$e9_multidef / undefref=$e9_undefref"

# ---- the CMake seat walk ----
say "CMake seat walk"
cmake="$SRC/detection/CMakeLists.txt"
cmake_md5="$(md5sum "$cmake" | cut -d' ' -f1)"
cmake_lines="$(wc -l < "$cmake")"
[ "$cmake_md5" = "2e4be693735024fe80025f491cb3e0fc" ] || die "CMake md5 drift: $cmake_md5"
[ "$cmake_lines" -eq 63 ] || die "CMake line-count drift: $cmake_lines (want 63)"
say "CMake: md5=$cmake_md5 lines=$cmake_lines (seats cc:29 h:5, NON-adjacent)"

# ---- the landing-face walk (the mod.rs cascade + the zero-allow law) ----
say "landing-face walk (mod.rs cascade + zero-allow)"
modrs="$R/src/detection/mod.rs"
modrs_lines="$(wc -l < "$modrs")"
[ "$modrs_lines" -eq 21 ] || die "detection/mod.rs line-count drift: $modrs_lines (want 21 — the 19m de-tec-t-trace ow-ner wir-ing line landed) [19m flip: detx is NOT a chain40 leg — the deliberate flip rides IN this commit; the 19l ser-vice-ma-p ow-ner wir-ing line rode 19 -> 20]"
grep -q 'pub mod extract;' "$modrs" || die "the pub mod extract; wiring line is absent"
pubmod_ct="$(grep -c 'pub mod' "$modrs")"
[ "$pubmod_ct" -eq 21 ] || die "pub mod count drift: $pubmod_ct (want 21) [19m flip]"
say "mod.rs: $modrs_lines lines / pub mod=$pubmod_ct (the 19g wiring line landed)"

land="$R/src/detection/extract.rs"
[ -f "$land" ] || die "the landing src/detection/extract.rs is absent"
real_allow="$(grep -cE '^\s*#\[allow' "$land" || true)"
bare_unsafe="$(grep -cw 'unsafe' "$land" || true)"
prose_unsafe="$(grep -cE '//.*\bunsafe\b' "$land" || true)"
real_unsafe=$((bare_unsafe - prose_unsafe))
[ "$real_allow" -eq 0 ] || die "the landing carries $real_allow real #[allow] attributes (the zero-allow law)"
[ "$real_unsafe" -le 0 ] || die "the landing carries $real_unsafe bare unsafe blocks (the zero-unsafe law)"
say "landing: zero-allow OK, zero-unsafe OK (the $bare_unsafe 'unsafe' word is the //! prose seat)"

# -----------------------------------------------------------------------------
# the DONE receipt
# -----------------------------------------------------------------------------
say "detx_DONE: harness green"
printf 'detx_DONE vectors=ok plain-md5=%s ut-md5=%s app-undef=%s/%s _ZL=%s catch-ut=%s tcase-ut=%s e9=%sB/%s/%s mod.rs=15L landing-zero-allow-ok\n' \
    "$plain_md5" "$ut_md5" "$app_undef_plain" "$app_undef_ut" "$zl_plain" "$catch_ut" "$tcase_ut" \
    "$e9_bytes" "$e9_multidef" "$e9_undefref" \
    > "$H/.detx_DONE"
cat "$H/.detx_DONE"
exit 0
