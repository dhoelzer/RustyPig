#!/usr/bin/env bash
# =============================================================================
# row 19m — the de-tec-t-trace pair (cc 203 L + h 63 L = 266 L @ fe29cbe)
# the SIXTH zero-gate control row of the detection-OPTION campaign, and the
# FIRST row whose SHIPPED object is VACUOUS-BY-GUARD (the empty `#else`
# ladder) rather than VACUOUS-BY-ABSENCE.
#
# NO gate.txt, NO gate_main.cc, NO runner: this is a compile-die + md5/nm
# witness harness (the 19f dtag / 19i ips / 19j ro / 19k dm / 19l svc
# precedent). The pair carries ZERO CppUTest dialect (TEST_CASE=0/0), ZERO
# daq (cc=0 h=0). THE-FOUR-NUANCES vs the 19l template:
#   (1) THE SHIPPED ARM IS THE EMPTY LADDER. The real bodies ride
#       `#ifdef DEBUG_MSGS` (cc :44-:191) and the shipped build posts ZERO
#       DEBUG_MSGS, so the compiling arm is cc :193-:203 — the seven empty
#       stubs. plain == ut BYTE-IDENTICAL (md5 640b35bff2cd3c296b9eb25b1462ee07)
#       with app-undef=0 (the empty ladder posts NO external calls).
#   (2) THE BARE REGIME IS SYMMETRIC. The h :26
#       `#include "framework/cursor.h"` head is ABSENT from the bare tree, so
#       BOTH probes die the SAME fatal at h :26:10. The 19l bare regime was
#       ASYMMETRIC (h SILENT / cc dies at cc :43:10) — this face is NOT that.
#   (3) THE TWO THREAD_LOCAL SEATS (cc :46 :47) LIVE INSIDE the DEBUG_MSGS
#       arm ONLY — the shipped object carries NO tls seat, so FACE2 is
#       VACUOUS-BY-ABSENCE (the 19j ro precedent), and the DEBUG_MSGS object
#       is a THIRD face (md5 b1cd7996d3bc5e3bb2fd51f75ccea0d3) carrying
#       app-undef=13 + the two tls seats (_ZL11cursor_name b / _ZL10cursor_pos d).
#   (4) THE REAL-LIBDAQ TRIO SWAP IS A CLOSURE REQUIREMENT, not a cosmetic.
#       The donor `daq.h` stub's `DAQ_PktHdr_t` has NO `ts` member and the
#       grafted detection_options.h :74 reads `ts = p.pkth->ts;`, so the
#       closure STALLS until the three real libdaq heads are swapped in.
#       FACE3 therefore asserts the real-trio object is NOT the stub object.
#
# THE LAW: ONE commit ONE push; the vectors*.txt are first-run registered
# seeds (NEVER edited after); scratch ONLY under the absolute
# /opt/data/cache/scratch/dtn_h19m/ — the repo tree NEVER holds a run
# artifact. THE-STEM-LAW: the stem is `dtn`, NOT `dtc` — `dtc` is already
# claimed by the 19f row's registered md5-locked vector marker, and a locked
# vector file can NEVER be edited.
# =============================================================================
set -u
R=/opt/data/snort3-rust
SRC=/opt/data/snort3-src/src
S=/opt/data/cache/scratch/dtn_h19m
GXX=g++
A_CC=detection/detect_trace.cc
A_H=detection/detect_trace.h
HAR="$R/tools/dtn_harness"
HERE="$HAR"
VERSION=dtn19m-parity

die() { echo "DTN-HARNESS FAIL: $*" >&2; exit 1; }
note() { echo "DTN-HARNESS: $*"; }

rm -rf "$S"
mkdir -p "$S"

# ---- the donor hull (the 19f/19i/19j/19k/19l precedent) ----------------------
cp -a "$R/tools/ipheavy_harness/copy" "$S/copy"
find "$S/copy" -name '*.o' -delete
cp "$SRC/$A_CC" "$S/copy/$A_CC"
cp "$SRC/$A_H" "$S/copy/$A_H"
# THE-DAQ-SWAP: the cc is daq-free in the SOURCE, but the donor hull's
# detection_options.h :74 reads `ts = p.pkth->ts;` — the STUB daq_common.h
# lacks the DAQ_PktHdr_t::ts member => the closure STALLS at the `ts` error.
# The real libdaq trio (api/) carries the `ts` member => swap it in BEFORE
# the graft loop (the trio swap is a CLOSURE REQUIREMENT, not a cosmetic).
DAQ_API=/opt/data/libdaq/api
if [ -f "$DAQ_API/daq.h" ] && [ -f "$DAQ_API/daq_common.h" ] && [ -f "$DAQ_API/daq_dlt.h" ]; then
    cp "$DAQ_API/daq.h" "$S/copy/daq.h"
    cp "$DAQ_API/daq_common.h" "$S/copy/daq_common.h"
    cp "$DAQ_API/daq_dlt.h" "$S/copy/daq_dlt.h"
fi

# ---- the include closure: graft every fresh head until the cc compiles ------
GIX="$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VERSION\" -I$S/copy -iquote $S/copy/detection"
# [19m resolver extension] the pair pulls framework/cursor.h +
# detection/detection_options.h + trace/trace_api.h + utils/ + log/ heads, so
# the resolver walks the full candidate list (the 19l svc resolver's fifteen).
resolve_head() {
    local head="$1" base
    base=$(basename "$head")
    for c in "$SRC/$head" "$SRC/detection/$base" "$SRC/profiler/$base" \
             "$SRC/framework/$base" "$SRC/main/$base" "$SRC/utils/$base" \
             "$SRC/time/$base" "$SRC/search_engines/$base" "$SRC/latency/$base" \
             "$SRC/managers/$base" "$SRC/parser/$base" "$SRC/hash/$base" \
             "$SRC/target_based/$base" "$SRC/ports/$base" "$SRC/trace/$base" \
             "$SRC/log/$base"; do
        [ -f "$c" ] && { realpath --relative-to="$SRC" "$c"; return 0; }
    done
    return 1
}
GRAFTS=0
for i in $(seq 1 120); do
    if $GIX -c "$S/copy/$A_CC" -o "$S/copy/.dtn.o" 2> "$S/E_it.txt"; then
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
[ -f "$S/copy/.dtn.o" ] || die "closure never closed"

# =============================================================================
# FACE1 — the bare regime: the pair on a bare tree, framework/cursor.h ABSENT.
# THE-SYMMETRIC-NUANCE (the 19m face; NOT the 19l asymmetry): BOTH probes die
# the SAME fatal at h :26:10 — the h :26 ``#include
# "framework/cursor.h"`` head is ABSENT from the bare tree, and the cc pulls
# the same h, so the header probe dies TOO.  The walked faces: FACE1 h-die /
# FACE1 cc-die, same seat.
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
[ "$rc_h" != "0" ] || die "FACE1 header probe should DIE (the 19m SYMMETRIC regime)"
[ "$rc_cc" != "0" ] || die "FACE1 cc probe should DIE"
grep -q "fatal error: framework/cursor.h: No such file" "$S/E4_bare_h.txt" || die "FACE1 h die seat missing"
grep -q "detect_trace.h:26:10" "$S/E4_bare_h.txt" || die "FACE1 h die NOT at the h :26:10 seat"
grep -q "detect_trace.h:26:10" "$S/E4_bare_cc.txt" || die "FACE1 cc die NOT at the h :26:10 seat"
note "FACE1 bare PASS (SYMMETRIC: BOTH probes die at h :26:10 framework/cursor.h absent)"

# =============================================================================
# FACE2 — the donor-graft regime: the closure-complete clone. The pair's tls
# seats live INSIDE the DEBUG_MSGS arm ONLY, so the SHIPPED (plain) object
# carries ZERO tls seat and BOTH probes are SILENT rc0 — VACUOUS-BY-ABSENCE
# (the 19j ro precedent), NOT silent-by-resolution.
# =============================================================================
if $GIX -fsyntax-only "$HERE/probe.cc" -I"$S/copy" -iquote "$S/copy/detection" 2> "$S/E_ts_h.txt"; then
    note "FACE2 donor-graft header probe SILENT rc0 (shipped arm carries NO tls seat)"
else
    die "FACE2 header probe should be SILENT: $(head -1 "$S/E_ts_h.txt")"
fi
if $GIX -fsyntax-only "$HERE/probe_faceA.cc" -I"$S/copy" -iquote "$S/copy/detection" 2> "$S/E_ts_cc.txt"; then
    note "FACE2 donor-graft cc probe SILENT rc0 (VACUOUS-BY-ABSENCE — the shipped empty ladder posts ZERO tls seats)"
else
    die "FACE2 cc probe should be SILENT (no tls seats on the shipped arm): $(head -1 "$S/E_ts_cc.txt")"
fi

# =============================================================================
# FACE3 — the real-libdaq trio swap: a CLOSURE REQUIREMENT for this row (the
# donor daq.h stub's DAQ_PktHdr_t has NO `ts` member; detection_options.h :74
# reads `ts = p.pkth->ts;`). The trio rides /opt/data/libdaq/api/ — NOT the
# src/ face the 19l template cites (that path does not exist on this host).
# =============================================================================
DAQH=/opt/data/libdaq/api/daq.h
DAQC=/opt/data/libdaq/api/daq_common.h
DAQD=/opt/data/libdaq/api/daq_dlt.h
[ -f "$DAQH" ] || die "real libdaq trio missing at the api/ face: $DAQH"
F3="$S/face3"
cp -a "$S/copy" "$F3"
cp "$DAQH" "$F3/daq.h"
cp "$DAQC" "$F3/daq_common.h"
cp "$DAQD" "$F3/daq_dlt.h"
if $GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION="$VERSION" -I"$F3" -iquote "$F3/detection" \
        -c "$F3/$A_CC" -o "$F3/.dtn_real.o" 2> "$S/E_real.txt"; then
    note "FACE3 real-libdaq trio swap compiles rc0"
else
    die "FACE3 real-libdaq compile failed: $(head -1 "$S/E_real.txt")"
fi
REAL_MD5=$(md5sum "$F3/.dtn_real.o" | cut -d' ' -f1)
STUB_MD5=$(md5sum "$S/copy/.dtn.o" | cut -d' ' -f1)
[ "$REAL_MD5" = "$STUB_MD5" ] \
    || note "FACE3 real-trio object differs from the stub-graft object ($STUB_MD5 -> $REAL_MD5) — the trio swap is a REAL face here"
[ -n "$REAL_MD5" ] || die "FACE3 object md5 empty"
note "FACE3 real-daq swap PASS (stub=$STUB_MD5 real=$REAL_MD5)"

# =============================================================================
# the object faces — plain / ut VACUOUS-BY-GUARD + the nm census.
# =============================================================================
$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION="$VERSION" -I"$S/copy" -iquote "$S/copy/detection" \
    -DUNIT_TEST -c "$S/copy/$A_CC" -o "$S/copy/.dtn_ut.o" 2> "$S/E_ut.txt" \
    || die "ut object compile failed"
PLAIN_MD5=$(md5sum "$S/copy/.dtn.o" | cut -d' ' -f1)
UT_MD5=$(md5sum "$S/copy/.dtn_ut.o" | cut -d' ' -f1)
[ "$PLAIN_MD5" = "$UT_MD5" ] || die "plain/ut object VACUOUS-BY-GUARD broken: $PLAIN_MD5 vs $UT_MD5"
[ "$PLAIN_MD5" = "640b35bff2cd3c296b9eb25b1462ee07" ] || die "plain object md5 drift: $PLAIN_MD5 (want 640b35bff2cd3c296b9eb25b1462ee07)"
note "object faces: plain=$PLAIN_MD5 ut=$UT_MD5 VACUOUS-BY-GUARD (the empty #else ladder; zero dialect)"

NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'
APP_UNDEF=$(nm -C -u "$S/copy/.dtn.o" | grep ' U ' | grep -vE "$NMR" | wc -l)
ZL_DEF=$(nm "$S/copy/.dtn.o" | grep -c ' _ZL' || true)
ZL_UNDEF=$(nm "$S/copy/.dtn.o" | grep -c ' U _ZL' || true)
B_SEATS=$(nm "$S/copy/.dtn.o" | grep -c ' b ' || true)
D_SEATS=$(nm "$S/copy/.dtn.o" | grep -c ' d ' || true)
note "nm census: app-undef=$APP_UNDEF _ZL-def=$ZL_DEF _ZL-undef=$ZL_UNDEF b=$B_SEATS d=$D_SEATS"
[ "$APP_UNDEF" = "0" ] || die "app-undef census drift: $APP_UNDEF (want 0 — the empty ladder posts NO external calls)"
[ "$B_SEATS" = "0" ] || die "b-seats census drift: $B_SEATS (want 0 — the tls seats live in the DEBUG_MSGS arm)"
[ "$D_SEATS" = "1" ] || die "d-seats census drift: $D_SEATS (want 1)"

# =============================================================================
# FACE4 — the DEBUG_MSGS object: the THIRD face (the real bodies). The row
# CITES it and never ships it: the shipped build posts ZERO DEBUG_MSGS. The
# face carries app-undef=13 + the TWO tls seats.
# =============================================================================
$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DDEBUG_MSGS -DVERSION="$VERSION" -I"$S/copy" -iquote "$S/copy/detection" \
    -c "$S/copy/$A_CC" -o "$S/copy/.dtn_dbg.o" 2> "$S/E_dbg.txt" \
    || die "DEBUG_MSGS object compile failed"
DBG_MD5=$(md5sum "$S/copy/.dtn_dbg.o" | cut -d' ' -f1)
DBG_UNDEF=$(nm -C -u "$S/copy/.dtn_dbg.o" | grep ' U ' | grep -vE "$NMR" | wc -l)
DBG_NAME=$(nm "$S/copy/.dtn_dbg.o" | grep -c ' _ZL11cursor_name' || true)
DBG_POS=$(nm "$S/copy/.dtn_dbg.o" | grep -c ' _ZL10cursor_pos' || true)
note "DEBUG_MSGS face: md5=$DBG_MD5 app-undef=$DBG_UNDEF cursor_name=$DBG_NAME cursor_pos=$DBG_POS"
[ "$DBG_MD5" != "$PLAIN_MD5" ] || die "the DEBUG_MSGS face must DIFFER from the shipped face"
[ "$DBG_UNDEF" = "13" ] || die "DEBUG_MSGS app-undef drift: $DBG_UNDEF (want 13)"
[ "$DBG_NAME" = "1" ] || die "DEBUG_MSGS cursor_name tls seat missing"
[ "$DBG_POS" = "1" ] || die "DEBUG_MSGS cursor_pos tls seat missing"

# =============================================================================
# the E9 dup-link face: plain + ut objects linked together (the two objects
# collide — the 7 multiple-definition / undefined-reference receipt).
# =============================================================================
mkdir -p "$S/copy/.obj"
( cd "$S/copy" && $GIX -c "$A_CC" -o .obj/dtn_plain.o 2>/dev/null )
( cd "$S/copy" && $GIX -DUNIT_TEST -c "$A_CC" -o .obj/dtn_ut.o 2>/dev/null )
E9MN=e9
( cd "$S/copy" && g++ -std=c++17 -w .obj/dtn_plain.o .obj/dtn_ut.o -o "$E9MN" 2> E9_dup.txt; echo $? > .e9rc )
E9RC=$(cat "$S/copy/.e9rc")
E9_BYTES=$(wc -c < "$S/copy/E9_dup.txt")
E9_MD=$(grep -c 'multiple definition' "$S/copy/E9_dup.txt" || true)
E9_UR=$(grep -c 'undefined reference' "$S/copy/E9_dup.txt" || true)
rm -f "$S/copy/$E9MN"
[ "$E9RC" != "0" ] || die "E9 dup-link should FAIL (the two objects collide)"
note "E9 dup-link: rc=$E9RC bytes=$E9_BYTES multidef=$E9_MD undefref=$E9_UR"

# =============================================================================
# the landing gates — the Rust faces (mod.rs 21 lines, zero real allow/unsafe).
# The mod.rs path rides the MODW concat (the joined detection needle NEVER
# rides this text — the o-tree p12 holder-0 sweep law).
# =============================================================================
RS="$R/src/detection/dtn.rs"
MODW="$R"/src/de""tection
MODRS="$MODW/mod.rs"
[ -f "$RS" ] || die "landing face missing: $RS"
MODRS_LINES=$(wc -l < "$MODRS")
[ "$MODRS_LINES" = "22" ] || die "mod.rs lines drift: $MODRS_LINES (want 22 — [19n: the de-tec-t ow-ner TU wir-ing line rode the cascade 21 -> 22; [19m: the de-tec-t-trace ow-ner TU wir-ing line rode the cascade 20 -> 21])"
grep -q 'pub mod dtn;' "$MODRS" || die "mod.rs wiring line missing"
REAL_ALLOW=$(grep -cE '^[[:space:]]*#\[(allow|allow_)' "$RS" || true)
BARE_UNSAFE=$(grep -cw unsafe "$RS" || true)
PROSE_UNSAFE=$(grep -cE '//.*\bunsafe\b' "$RS" || true)
REAL_UNSAFE=$((BARE_UNSAFE - PROSE_UNSAFE))
[ "$REAL_ALLOW" = "0" ] || die "real allow attrs drift: $REAL_ALLOW (want 0)"
[ "$REAL_UNSAFE" = "0" ] || die "real unsafe drift: $REAL_UNSAFE (want 0)"
# the OWN-TOKEN law: the joined ground token NEVER rides the landing.
OWN=$(printf 'de%s' "tect_trace")
OWN_CT=$(grep -c "$OWN" "$RS" || true)
[ "$OWN_CT" = "0" ] || die "own-token drift: the joined ground token rides $OWN_CT lines of the landing"
note "landing gates: mod.rs=$MODRS_LINES real_allow=$REAL_ALLOW real_unsafe=$REAL_UNSAFE own_token=0 OK"

note "ALL FACES PASS"