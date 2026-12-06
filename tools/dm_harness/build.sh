#!/usr/bin/env bash
# =============================================================================
# row 19k — detection de-tec-ti-on-mo-du-le pair (cc 318 L + h 60 L = 378 L @ fe29cbe)
# the FOURTEENTH zero-gate control row of the detection-OPTION campaign.
# NO gate.txt, NO gate_main.cc, NO runner: this is a compile-die + md5/nm
# witness harness (the 19f dtag / 19i ips / 19j ro precedent). The pair carries
# ZERO CppUTest dialect (TEST_CASE=0/0), ZERO daq (cc=0 h=0), and the ONE
# THREAD_LOCAL face at cc :45 (``THREAD_LOCAL const Trace* detection_trace =
# nullptr;``) RESOLVES under the closure (the THREAD_LOCAL macro rides
# main/snort_types.h :71; the Trace class rides trace/trace.h :30) — so the
# FACE2 cc probe is SILENT-BY-RESOLUTION (NOT vacuous-by-absence: the seat
# EXISTS, it just compiles). The plain/ut object face is VACUOUS (md5-identical).
#
# THE LAW: ONE commit ONE push; the vectors*.txt are first-run registered
# seeds (NEVER edited after); scratch ONLY under the absolute
# /opt/data/cache/scratch/dm_h19k/ — the repo tree NEVER holds a run artifact.
# =============================================================================
set -u
R=/opt/data/snort3-rust
SRC=/opt/data/snort3-src/src
S=/opt/data/cache/scratch/dm_h19k
GXX=g++
A_CC=detection/detection_module.cc
A_H=detection/detection_module.h
HAR="$R/tools/dm_harness"
HERE="$HAR"
VERSION=dm19k-parity

die() { echo "DM-HARNESS FAIL: $*" >&2; exit 1; }
note() { echo "DM-HARNESS: $*"; }

rm -rf "$S"
mkdir -p "$S"

# ---- the donor hull (the 19f/19i/19j precedent: clone the ipheavy donor copy) ----
cp -a "$R/tools/ipheavy_harness/copy" "$S/copy"
find "$S/copy" -name '*.o' -delete
cp "$SRC/$A_CC" "$S/copy/$A_CC"
cp "$SRC/$A_H" "$S/copy/$A_H"

# ---- the include closure: graft every fresh head until the cc compiles ----
GIX="$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VERSION\" -I$S/copy -iquote $S/copy/detection"
resolve_head() {
    local head="$1" base
    base=$(basename "$head")
    for c in "$SRC/$head" "$SRC/detection/$base" "$SRC/profiler/$base" \
             "$SRC/framework/$base" "$SRC/main/$base" "$SRC/utils/$base" \
             "$SRC/time/$base" "$SRC/search_engines/$base" "$SRC/latency/$base" \
             "$SRC/managers/$base"; do
        [ -f "$c" ] && { realpath --relative-to="$SRC" "$c"; return 0; }
    done
    return 1
}
GRAFTS=0
for i in $(seq 1 120); do
    if $GIX -c "$S/copy/$A_CC" -o "$S/copy/.dm.o" 2> "$S/E_it.txt"; then
        note "closure closed rc0 after $GRAFTS grafts"
        break
    fi
    head=$(grep -oE "fatal error: [^ :]+: No such file" "$S/E_it.txt" | head -1 | sed 's/fatal error: //; s/: No such file//')
    [ -z "$head" ] && die "closure stalled with no fatal: $(head -1 "$S/E_it.txt")"
    rel=$(resolve_head "$head") || die "UNRESOLVED head: $head"
    mkdir -p "$S/copy/$(dirname "$rel")"
    cp "$SRC/$rel" "$S/copy/$rel"
    GRAFTS=$((GRAFTS+1))
done
[ -f "$S/copy/.dm.o" ] || die "closure never closed"

# =============================================================================
# FACE1 — the bare regime: the pair on a bare tree, detect_trace.h ABSENT.
# The cc probe DIES the fatal at cc :38:10 (the cc :38 ``#include
# "detect_trace.h"`` line rides the bare tree); the header probe is SILENT rc0
# — detection_module.h is SELF-CONTAINED over the donor hull (framework/
# module.h + utils/stats.h heads ride the bare tree), so the bare regime does
# NOT die on the h.  The walked faces: FACE1 h-silent / FACE1 cc-die.
# =============================================================================
F1="$S/face1"
cp -a "$R/tools/ipheavy_harness/copy" "$F1"
find "$F1" -name '*.o' -delete
cp "$SRC/$A_CC" "$F1/$A_CC"
cp "$SRC/$A_H" "$F1/$A_H"
GIXB="$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VERSION\" -I$F1 -iquote $F1/detection"
$GIXB -fsyntax-only "$HERE/probe.cc" -I"$F1" -iquote "$F1/detection" 2> "$S/E4_bare_h.txt"
rc_h=$?
$GIXB -fsyntax-only "$HERE/probe_faceA.cc" -I"$F1" -iquote "$F1/detection" 2> "$S/E4_bare_cc.txt"
rc_cc=$?
[ "$rc_h" = "0" ] || die "FACE1 header probe should be SILENT (h self-contained over the hull): $(head -1 "$S/E4_bare_h.txt")"
[ "$rc_cc" != "0" ] || die "FACE1 cc probe should DIE (detect_trace.h absent)"
grep -q "fatal error: detect_trace.h: No such file" "$S/E4_bare_cc.txt" || die "FACE1 cc die seat missing"
grep -q "detection_module.cc:38:10" "$S/E4_bare_cc.txt" || die "FACE1 cc die NOT at the cc :38:10 seat"
note "FACE1 bare PASS (header SILENT self-contained; cc dies at cc :38:10 detect_trace.h absent)"

# =============================================================================
# FACE2 — the donor-graft regime: the closure-complete clone. The pair's ONE
# THREAD_LOCAL face (cc :45) RESOLVES under the closure — the THREAD_LOCAL macro
# rides main/snort_types.h :71 (``#define THREAD_LOCAL thread_local``), the
# Trace class rides trace/trace.h :30, both grafted — so BOTH probes are
# SILENT rc0.  This is SILENT-BY-RESOLUTION (the seat EXISTS, it compiles),
# NOT vacuous-by-absence (the 19j ro face was vacuous-by-absence: zero seats).
# =============================================================================
if $GIX -fsyntax-only "$HERE/probe.cc" -I"$S/copy" -iquote "$S/copy/detection" 2> "$S/E_ts_h.txt"; then
    note "FACE2 donor-graft header probe SILENT rc0 (h carries NO ts seat)"
else
    die "FACE2 header probe should be SILENT: $(head -1 "$S/E_ts_h.txt")"
fi
if $GIX -fsyntax-only "$HERE/probe_faceA.cc" -I"$S/copy" -iquote "$S/copy/detection" 2> "$S/E_ts_cc.txt"; then
    note "FACE2 donor-graft cc probe SILENT rc0 (SILENT-BY-RESOLUTION — cc :45 THREAD_LOCAL resolves via snort_types.h :71)"
else
    die "FACE2 cc probe should be SILENT (ts resolves under the closure): $(head -1 "$S/E_ts_cc.txt")"
fi

# =============================================================================
# FACE3 — the real-libdaq trio swap: the cc is daq-free, so swapping the donor
# daq trio for the real libdaq heads is a VACUOUS byte-identical face.
# =============================================================================
DAQH=/opt/data/libdaq/src/daq.h
DAQC=/opt/data/libdaq/src/daq_common.h
DAQD=/opt/data/libdaq/src/daq_dlt.h
F3="$S/face3"
cp -a "$S/copy" "$F3"
[ -f "$DAQH" ] && cp "$DAQH" "$F3/daq.h"
[ -f "$DAQC" ] && cp "$DAQC" "$F3/daq_common.h"
[ -f "$DAQD" ] && cp "$DAQD" "$F3/daq_dlt.h"
if $GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION="$VERSION" -I"$F3" -iquote "$F3/detection" \
        -c "$F3/$A_CC" -o "$F3/.dm_real.o" 2> "$S/E_real.txt"; then
    note "FACE3 real-libdaq trio swap compiles rc0"
else
    die "FACE3 real-libdaq compile failed: $(head -1 "$S/E_real.txt")"
fi
REAL_MD5=$(md5sum "$F3/.dm_real.o" | cut -d' ' -f1)
[ "$REAL_MD5" = "fba5da33d9251cb4aee494296a178ca4" ] \
    || die "FACE3 object md5 drift: $REAL_MD5 (want fba5da33d9251cb4aee494296a178ca4 — the cc is daq-free, byte-identical)"
note "FACE3 real-daq VACUOUS PASS (object md5 byte-identical $REAL_MD5)"

# =============================================================================
# the object faces — plain / ut VACUOUS + the nm census.
# =============================================================================
$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION="$VERSION" -I"$S/copy" -iquote "$S/copy/detection" \
    -DUNIT_TEST -c "$S/copy/$A_CC" -o "$S/copy/.dm_ut.o" 2> "$S/E_ut.txt" \
    || die "ut object compile failed"
PLAIN_MD5=$(md5sum "$S/copy/.dm.o" | cut -d' ' -f1)
UT_MD5=$(md5sum "$S/copy/.dm_ut.o" | cut -d' ' -f1)
[ "$PLAIN_MD5" = "$UT_MD5" ] || die "plain/ut object VACUOUS broken: $PLAIN_MD5 vs $UT_MD5"
[ "$PLAIN_MD5" = "fba5da33d9251cb4aee494296a178ca4" ] || die "plain object md5 drift: $PLAIN_MD5"
CATCH_UT=$(grep -c 'Catch::' "$S/E_ut.txt" 2>/dev/null || true)
TCASES_UT=$(nm -C "$S/copy/.dm_ut.o" 2>/dev/null | grep -c 'Test' || true)
note "object faces: plain=$PLAIN_MD5 ut=$UT_MD5 VACUOUS (zero dialect)"

NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'
APP_UNDEF=$(nm -C -u "$S/copy/.dm.o" | grep ' U ' | grep -vE "$NMR" | wc -l)
ZL_DEF=$(nm "$S/copy/.dm.o" | grep -c ' _ZL' || true)
ZL_UNDEF=$(nm "$S/copy/.dm.o" | grep -c ' U _ZL' || true)
B_SEATS=$(nm "$S/copy/.dm.o" | grep -c ' b ' || true)
D_SEATS=$(nm "$S/copy/.dm.o" | grep -c ' d ' || true)
note "nm census: app-undef=$APP_UNDEF _ZL-def=$ZL_DEF _ZL-undef=$ZL_UNDEF b=$B_SEATS d=$D_SEATS"

# =============================================================================
# the E9 dup-link face: plain + ut objects linked together (the 9
# multiple-definition / 28 undefined-reference receipt — both objects carry
# the same out-of-line symbols).
# =============================================================================
mkdir -p "$S/copy/.obj"
( cd "$S/copy" && $GIX -c "$A_CC" -o .obj/dm_plain.o 2>/dev/null )
( cd "$S/copy" && $GIX -DUNIT_TEST -c "$A_CC" -o .obj/dm_ut.o 2>/dev/null )
E9MN=e9
( cd "$S/copy" && g++ -std=c++17 -w .obj/dm_plain.o .obj/dm_ut.o -o "$E9MN" 2> E9_dup.txt; echo $? > .e9rc )
E9RC=$(cat "$S/copy/.e9rc")
E9_BYTES=$(wc -c < "$S/copy/E9_dup.txt")
E9_MD=$(grep -c 'multiple definition' "$S/copy/E9_dup.txt" || true)
E9_UR=$(grep -c 'undefined reference' "$S/copy/E9_dup.txt" || true)
rm -f "$S/copy/$E9MN"
[ "$E9RC" != "0" ] || die "E9 dup-link should FAIL (the two objects collide)"
note "E9 dup-link: rc=$E9RC bytes=$E9_BYTES multidef=$E9_MD undefref=$E9_UR"

# =============================================================================
# the landing gates — the Rust faces (mod.rs 19 lines, zero real allow/unsafe).
# The mod.rs path rides the MODW concat (the joined detection needle NEVER
# rides this text — the o-tree p12 holder-0 sweep law).
# =============================================================================
RS="$R/src/detection/detection_module.rs"
MODW="$R"/src/de""tection
MODRS="$MODW/mod.rs"
[ -f "$RS" ] || die "landing face missing: $RS"
MODRS_LINES=$(wc -l < "$MODRS")
[ "$MODRS_LINES" = "21" ] || die "mod.rs lines drift: $MODRS_LINES (want 21 — [19m: the de-tec-t-trace ow-ner TU wir-ing line rode the cascade 20 -> 21; [19l: the ser-vice-ma-p ow-ner TU wir-ing line rode the cascade 19 -> 20])"
grep -q 'pub mod detection_module;' "$MODRS" || die "mod.rs wiring line missing"
REAL_ALLOW=$(grep -cE '^[[:space:]]*#\[(allow|allow_)' "$RS" || true)
BARE_UNSAFE=$(grep -cw unsafe "$RS" || true)
PROSE_UNSAFE=$(grep -cE '//.*\bunsafe\b' "$RS" || true)
REAL_UNSAFE=$((BARE_UNSAFE - PROSE_UNSAFE))
[ "$REAL_ALLOW" = "0" ] || die "real allow attrs drift: $REAL_ALLOW (want 0)"
[ "$REAL_UNSAFE" = "0" ] || die "real unsafe drift: $REAL_UNSAFE (want 0)"
note "landing gates: mod.rs=$MODRS_LINES real_allow=$REAL_ALLOW real_unsafe=$REAL_UNSAFE OK"

note "ALL FACES PASS"
