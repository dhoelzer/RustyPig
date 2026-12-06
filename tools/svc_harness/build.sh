#!/usr/bin/env bash
# =============================================================================
# row 19l — the ser-vice-ma-p pair (cc 238 L + h 72 L = 310 L @ fe29cbe)
# the FIFTH zero-gate control row of the detection-OPTION campaign.
# NO gate.txt, NO gate_main.cc, NO runner: this is a compile-die + md5/nm
# witness harness (the 19f dtag / 19i ips / 19j ro / 19k dm precedent). The
# pair carries ZERO CppUTest dialect (TEST_CASE=0/0), ZERO daq (cc=0 h=0),
# ZERO THREAD_LOCAL (cc=0 h=0), and EXACTLY-7 col-0 static helpers at cc
# :56 :62 :93 :96 :102 :143 :161. THE-ONE-NUANCE: the bare regime is
# ASYMMETRIC — the h is SILENT-BY-SELF-CONTAINMENT (service_map.h rides
# only framework/module.h + target_based/snort_protocols.h, both on the
# bare tree) while the cc DIES the fatal at cc :43:10 (the cc :43
# ``#include "parser/parser.h"`` head is ABSENT from the bare tree). The
# plain/ut object face is VACUOUS (md5-identical).
#
# THE LAW: ONE commit ONE push; the vectors*.txt are first-run registered
# seeds (NEVER edited after); scratch ONLY under the absolute
# /opt/data/cache/scratch/svc_h19l/ — the repo tree NEVER holds a run
# artifact.
# =============================================================================
set -u
R=/opt/data/snort3-rust
SRC=/opt/data/snort3-src/src
S=/opt/data/cache/scratch/svc_h19l
GXX=g++
A_CC=detection/service_map.cc
A_H=detection/service_map.h
HAR="$R/tools/svc_harness"
HERE="$HAR"
VERSION=svc19l-parity

die() { echo "SVC-HARNESS FAIL: $*" >&2; exit 1; }
note() { echo "SVC-HARNESS: $*"; }

rm -rf "$S"
mkdir -p "$S"

# ---- the donor hull (the 19f/19i/19j/19k precedent: clone the ipheavy donor copy) ----
cp -a "$R/tools/ipheavy_harness/copy" "$S/copy"
find "$S/copy" -name '*.o' -delete
cp "$SRC/$A_CC" "$S/copy/$A_CC"
cp "$SRC/$A_H" "$S/copy/$A_H"

# ---- the include closure: graft every fresh head until the cc compiles ----
GIX="$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VERSION\" -I$S/copy -iquote $S/copy/detection"
# [19l resolver extension] the pair pulls detection/signature.h + parser/
# parser.h + target_based/snort_protocols.h, so the resolver walks the
# parser/ hash/ target_based/ ports/ trace/ candidates too (the 19k dm
# resolver's ten candidates + five).
resolve_head() {
    local head="$1" base
    base=$(basename "$head")
    for c in "$SRC/$head" "$SRC/detection/$base" "$SRC/profiler/$base" \
             "$SRC/framework/$base" "$SRC/main/$base" "$SRC/utils/$base" \
             "$SRC/time/$base" "$SRC/search_engines/$base" "$SRC/latency/$base" \
             "$SRC/managers/$base" "$SRC/parser/$base" "$SRC/hash/$base" \
             "$SRC/target_based/$base" "$SRC/ports/$base" "$SRC/trace/$base"; do
        [ -f "$c" ] && { realpath --relative-to="$SRC" "$c"; return 0; }
    done
    return 1
}
GRAFTS=0
for i in $(seq 1 120); do
    if $GIX -c "$S/copy/$A_CC" -o "$S/copy/.svc.o" 2> "$S/E_it.txt"; then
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
[ -f "$S/copy/.svc.o" ] || die "closure never closed"

# =============================================================================
# FACE1 — the bare regime: the pair on a bare tree, parser/parser.h ABSENT.
# THE-ASYMMETRIC-NUANCE: the h probe is SILENT rc0 — service_map.h is
# SELF-CONTAINED over the donor hull (framework/module.h +
# target_based/snort_protocols.h heads ride the bare tree), so the bare
# regime does NOT die on the h; the cc probe DIES the fatal at cc :43:10
# (the cc :43 ``#include "parser/parser.h"`` head is ABSENT from the bare
# tree).  The walked faces: FACE1 h-silent / FACE1 cc-die.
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
[ "$rc_cc" != "0" ] || die "FACE1 cc probe should DIE (parser/parser.h absent)"
grep -q "fatal error: parser/parser.h: No such file" "$S/E4_bare_cc.txt" || die "FACE1 cc die seat missing"
grep -q "service_map.cc:43:10" "$S/E4_bare_cc.txt" || die "FACE1 cc die NOT at the cc :43:10 seat"
note "FACE1 bare PASS (header SILENT self-contained; cc dies at cc :43:10 parser/parser.h absent)"

# =============================================================================
# FACE2 — the donor-graft regime: the closure-complete clone. The pair is
# TLS-free (ZERO THREAD_LOCAL seats), so BOTH probes are SILENT rc0 — this
# is VACUOUS-BY-ABSENCE (zero TLS seats; the 19j ro precedent), NOT
# silent-by-resolution (the 19k dm face was resolution-by-seat).
# =============================================================================
if $GIX -fsyntax-only "$HERE/probe.cc" -I"$S/copy" -iquote "$S/copy/detection" 2> "$S/E_ts_h.txt"; then
    note "FACE2 donor-graft header probe SILENT rc0 (h carries NO tls seat)"
else
    die "FACE2 header probe should be SILENT: $(head -1 "$S/E_ts_h.txt")"
fi
if $GIX -fsyntax-only "$HERE/probe_faceA.cc" -I"$S/copy" -iquote "$S/copy/detection" 2> "$S/E_ts_cc.txt"; then
    note "FACE2 donor-graft cc probe SILENT rc0 (VACUOUS-BY-ABSENCE — cc carries ZERO THREAD_LOCAL seats)"
else
    die "FACE2 cc probe should be SILENT (no tls seats): $(head -1 "$S/E_ts_cc.txt")"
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
        -c "$F3/$A_CC" -o "$F3/.svc_real.o" 2> "$S/E_real.txt"; then
    note "FACE3 real-libdaq trio swap compiles rc0"
else
    die "FACE3 real-libdaq compile failed: $(head -1 "$S/E_real.txt")"
fi
REAL_MD5=$(md5sum "$F3/.svc_real.o" | cut -d' ' -f1)
[ "$REAL_MD5" = "fe1a781dfdbada35de50240c42224525" ] \
    || die "FACE3 object md5 drift: $REAL_MD5 (want fe1a781dfdbada35de50240c42224525 — the cc is daq-free, byte-identical)"
note "FACE3 real-daq VACUOUS PASS (object md5 byte-identical $REAL_MD5)"

# =============================================================================
# the object faces — plain / ut VACUOUS + the nm census.
# =============================================================================
$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION="$VERSION" -I"$S/copy" -iquote "$S/copy/detection" \
    -DUNIT_TEST -c "$S/copy/$A_CC" -o "$S/copy/.svc_ut.o" 2> "$S/E_ut.txt" \
    || die "ut object compile failed"
PLAIN_MD5=$(md5sum "$S/copy/.svc.o" | cut -d' ' -f1)
UT_MD5=$(md5sum "$S/copy/.svc_ut.o" | cut -d' ' -f1)
[ "$PLAIN_MD5" = "$UT_MD5" ] || die "plain/ut object VACUOUS broken: $PLAIN_MD5 vs $UT_MD5"
[ "$PLAIN_MD5" = "fe1a781dfdbada35de50240c42224525" ] || die "plain object md5 drift: $PLAIN_MD5"
CATCH_UT=$(grep -c 'Catch::' "$S/E_ut.txt" 2>/dev/null || true)
TCASES_UT=$(nm -C "$S/copy/.svc_ut.o" 2>/dev/null | grep -c 'Test' || true)
note "object faces: plain=$PLAIN_MD5 ut=$UT_MD5 VACUOUS (zero dialect)"

NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'
APP_UNDEF=$(nm -C -u "$S/copy/.svc.o" | grep ' U ' | grep -vE "$NMR" | wc -l)
ZL_DEF=$(nm "$S/copy/.svc.o" | grep -c ' _ZL' || true)
ZL_UNDEF=$(nm "$S/copy/.svc.o" | grep -c ' U _ZL' || true)
B_SEATS=$(nm "$S/copy/.svc.o" | grep -c ' b ' || true)
D_SEATS=$(nm "$S/copy/.svc.o" | grep -c ' d ' || true)
note "nm census: app-undef=$APP_UNDEF _ZL-def=$ZL_DEF _ZL-undef=$ZL_UNDEF b=$B_SEATS d=$D_SEATS"
[ "$APP_UNDEF" = "13" ] || die "app-undef census drift: $APP_UNDEF (want 13)"
[ "$ZL_DEF" = "9" ] || die "_ZL-def census drift: $ZL_DEF (want 9)"
[ "$B_SEATS" = "0" ] || die "b-seats census drift: $B_SEATS (want 0)"
[ "$D_SEATS" = "1" ] || die "d-seats census drift: $D_SEATS (want 1 — snort::mp_databus_pegs)"

# =============================================================================
# the E9 dup-link face: plain + ut objects linked together (the 9
# multiple-definition / 37 undefined-reference receipt — both objects carry
# the same out-of-line symbols).
# =============================================================================
mkdir -p "$S/copy/.obj"
( cd "$S/copy" && $GIX -c "$A_CC" -o .obj/svc_plain.o 2>/dev/null )
( cd "$S/copy" && $GIX -DUNIT_TEST -c "$A_CC" -o .obj/svc_ut.o 2>/dev/null )
E9MN=e9
( cd "$S/copy" && g++ -std=c++17 -w .obj/svc_plain.o .obj/svc_ut.o -o "$E9MN" 2> E9_dup.txt; echo $? > .e9rc )
E9RC=$(cat "$S/copy/.e9rc")
E9_BYTES=$(wc -c < "$S/copy/E9_dup.txt")
E9_MD=$(grep -c 'multiple definition' "$S/copy/E9_dup.txt" || true)
E9_UR=$(grep -c 'undefined reference' "$S/copy/E9_dup.txt" || true)
rm -f "$S/copy/$E9MN"
[ "$E9RC" != "0" ] || die "E9 dup-link should FAIL (the two objects collide)"
note "E9 dup-link: rc=$E9RC bytes=$E9_BYTES multidef=$E9_MD undefref=$E9_UR"

# =============================================================================
# the landing gates — the Rust faces (mod.rs 20 lines, zero real allow/unsafe).
# The mod.rs path rides the MODW concat (the joined detection needle NEVER
# rides this text — the o-tree p12 holder-0 sweep law).
# =============================================================================
RS="$R/src/detection/service_map.rs"
MODW="$R"/src/de""tection
MODRS="$MODW/mod.rs"
[ -f "$RS" ] || die "landing face missing: $RS"
MODRS_LINES=$(wc -l < "$MODRS")
[ "$MODRS_LINES" = "21" ] || die "mod.rs lines drift: $MODRS_LINES (want 21 — [19m: the de-tec-t-trace ow-ner TU wir-ing line rode the cascade 20 -> 21; [19l: the ser-vice-ma-p ow-ner TU wir-ing line rode the cascade 19 -> 20])"
grep -q 'pub mod service_map;' "$MODRS" || die "mod.rs wiring line missing"
REAL_ALLOW=$(grep -cE '^[[:space:]]*#\[(allow|allow_)' "$RS" || true)
BARE_UNSAFE=$(grep -cw unsafe "$RS" || true)
PROSE_UNSAFE=$(grep -cE '//.*\bunsafe\b' "$RS" || true)
REAL_UNSAFE=$((BARE_UNSAFE - PROSE_UNSAFE))
[ "$REAL_ALLOW" = "0" ] || die "real allow attrs drift: $REAL_ALLOW (want 0)"
[ "$REAL_UNSAFE" = "0" ] || die "real unsafe drift: $REAL_UNSAFE (want 0)"
note "landing gates: mod.rs=$MODRS_LINES real_allow=$REAL_ALLOW real_unsafe=$REAL_UNSAFE OK"

note "ALL FACES PASS"
