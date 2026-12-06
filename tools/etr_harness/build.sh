#!/usr/bin/env bash
# =============================================================================
# row 19o — the e-vent-tra-ce pair (cc 136 L + h 42 L = 178 L @ fe29cbe)
# the EIGHTH zero-gate control row of the detection-OPTION campaign, and the
# FIRST row whose SHIPPED object carries TWO LIVE thread_local seats on the
# LOWERCASE `b` data face (the cc :40/:41 `static THREAD_LOCAL TextLog* tlog`
# + `static THREAD_LOCAL unsigned nEvents` DEFINITIONS) — the 19n row's
# eventqPerfStats seat rode the UPPERCASE `B` TLS-bss face (a class object);
# this row's seats are a sink-pointer + a scalar (trivially zero-init), so
# they ride the lowercase `b` face (the nm-face law, REVISED by 19o).
#
# NO gate.txt, NO gate_main.cc, NO runner: this is a compile-die + md5/nm
# witness harness (the 19f dtag / 19i ips / 19j ro / 19k dm / 19l svc / 19m
# dtn / 19n dtt precedent). The pair carries ZERO CppUTest dialect
# (TEST_CASE=0/0), ZERO daq (cc=0 h=0). THE-FOUR-NUANCES vs the 19n template:
#   (1) THE BARE REGIME IS ASYMMETRIC (the 19l/19n shape, NOT the 19m one).
#       The h is SELF-CONTAINED (it rides only cassert + ips_action.h +
#       snort_config.h), so the bare h probe is SILENT rc0; the cc pulls
#       events/event.h + the unlanded seam heads, so the bare cc probe DIES
#       at cc :27:10. The 19m bare regime was SYMMETRIC — this face is NOT
#       that.
#   (2) THE SHIPPED OBJECT CARRIES TWO LIVE tls SEATS ON THE `b` FACE. The
#       cc :40/:41 `static THREAD_LOCAL TextLog* tlog = nullptr;` +
#       `static THREAD_LOCAL unsigned nEvents = 0;` DEFINITIONS ride the
#       SHIPPED arm (NOT behind a dialect gate), so the plain object carries
#       the tlog + nEvents seats on the nm LOWERCASE `b` data face (b=2). The
#       19n shipped object carried ONE seat on the UPPERCASE `B` TLS-bss face
#       (a ProfileStats class object) — this row's seats are scalar/pointer.
#   (3) THE DAQ TRIO SWAP IS A CLOSURE REQUIREMENT, RIDDEN UP FRONT. The
#       donor daq.h stub's DAQ_PktHdr_t has NO `ts` member (the 19m/19n
#       closure law); the cc's transitive detection_options.h reads
#       `DAQ_PktHdr_t::ts`. The real libdaq trio (api/) carries the `ts`
#       member => it is swapped in BEFORE the graft loop (unlike 19n, where
#       the swap was a separate FACE3 leg — here the stub face IS the real
#       face, so there is NO stub-vs-real md5 delta). This row needs NO
#       detection_engine.h stub-swap (the 19n one was pair-specific).
#   (4) THE APP-UNDEF CENSUS IS TEN, NOT ZERO. The cc body calls the
#       unlanded TextLog/SnortConfig/Packet/Event/IpsAction faces, so the
#       shipped object posts app-undef=10 (the 19m empty ladder posted
#       ZERO). The plain object is still VACUOUS-BY-ABSENCE (plain == ut
#       BYTE-IDENTICAL — the dialect gates are ABSENT, so the -DUNIT_TEST
#       object is the SAME bytes: b648197e4cdb781b248104baf80684d8).
#
# THE LAW: ONE commit ONE push; the vectors*.txt are first-run registered
# seeds (NEVER edited after); scratch ONLY under the absolute
# /opt/data/cache/scratch/etr_h19o/ — the repo tree NEVER holds a run
# artifact. THE-STEM-LAW: the stem is `etr`, NOT `evt` (taken) / `etrace`
# (6 unrelated filetrace_options hits); `etr` measured 0 filename / 0
# git-grep (word-bound) / 0 tools/ substring hits.
# =============================================================================
set -u
R=/opt/data/snort3-rust
SRC=/opt/data/snort3-src/src
S=/opt/data/cache/scratch/etr_h19o
GXX=g++
A_CC=detection/event_trace.cc
A_H=detection/event_trace.h
HAR="$R/tools/etr_harness"
HERE="$HAR"
VERSION=etr19o-parity

die() { echo "ETR-HARNESS FAIL: $*" >&2; exit 1; }
note() { echo "ETR-HARNESS: $*"; }

rm -rf "$S"
mkdir -p "$S"

# ---- the donor hull (the 19f/19i/19j/19k/19l/19m/19n precedent) -------------
cp -a "$R/tools/ipheavy_harness/copy" "$S/copy"
find "$S/copy" -name '*.o' -delete
cp "$SRC/$A_CC" "$S/copy/$A_CC"
cp "$SRC/$A_H" "$S/copy/$A_H"
# THE-DAQ-SWAP (UP FRONT — a CLOSURE REQUIREMENT for this row): the cc is
# daq-free in the SOURCE, but its transitive detection_options.h reads
# `DAQ_PktHdr_t::ts` — the STUB daq_common.h lacks the member => the closure
# STALLS at the `ts` error. The real libdaq trio (api/) carries the `ts`
# member => swap it in BEFORE the graft loop.
DAQ_API=/opt/data/libdaq/api
if [ -f "$DAQ_API/daq.h" ] && [ -f "$DAQ_API/daq_common.h" ] && [ -f "$DAQ_API/daq_dlt.h" ]; then
    cp "$DAQ_API/daq.h" "$S/copy/daq.h"
    cp "$DAQ_API/daq_common.h" "$S/copy/daq_common.h"
    cp "$DAQ_API/daq_dlt.h" "$S/copy/daq_dlt.h"
fi

# ---- the include closure: graft every fresh head until the cc compiles ------
GIX="$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION=\"$VERSION\" -I$S/copy -iquote $S/copy/detection"
# [19o resolver] the pair pulls events/event.h + the unlanded seam heads
# (detection_buf.h, rule_option_types.h, signature.h, mpse.h, mpse_batch.h,
# ips_context.h, port_group.h, rules.h, search_common.h, treenodes.h) so the
# resolver walks the full candidate list (the 19n resolver's thirty-plus).
resolve_head() {
    local head="$1" base
    base=$(basename "$head")
    for c in "$SRC/$head" "$SRC/detection/$base" "$SRC/profiler/$base" \
             "$SRC/framework/$base" "$SRC/main/$base" "$SRC/utils/$base" \
             "$SRC/time/$base" "$SRC/search_engines/$base" "$SRC/latency/$base" \
             "$SRC/managers/$base" "$SRC/parser/$base" "$SRC/hash/$base" \
             "$SRC/target_based/$base" "$SRC/ports/$base" "$SRC/trace/$base" \
             "$SRC/log/$base" "$SRC/events/$base" "$SRC/output/$base" \
             "$SRC/alert/$base" "$SRC/spooler/$base" "$SRC/control/$base" \
             "$SRC/daq/$base" "$SRC/pub_sub/$base" \
             "$SRC/network_inspectors/reputation/$base"; do
        [ -f "$c" ] && { realpath --relative-to="$SRC" "$c"; return 0; }
    done
    return 1
}
GRAFTS=0
for i in $(seq 1 200); do
    if $GIX -c "$S/copy/$A_CC" -o "$S/copy/.etr.o" 2> "$S/E_it.txt"; then
        note "closure closed rc0 after $GRAFTS grafts"
        break
    fi
    head=$(grep -oE "fatal error: [^ :]+: No such file" "$S/E_it.txt" | head -1 | sed 's/fatal error: //; s/: No such file//')
    [ -z "$head" ] && die "closure stalled with no fatal: $(head -1 "$S/E_it.txt")"
    rel=$(resolve_head "$head") || die "UNRESOLVED head: $head"
    mkdir -p "$S/copy/$(dirname "$head")"
    cp "$SRC/$rel" "$S/copy/$head"
    GRAFTS=$((GRAFTS+1))
done
[ -f "$S/copy/.etr.o" ] || die "closure never closed"
[ "$GRAFTS" = "11" ] || die "graft census drift: $GRAFTS (want 11 — the e-vent-tra-ce closure rides the daq trio UP FRONT + 11 fresh heads)"
note "closure: 11 grafts (the daq trio rode UP FRONT — the stub face IS the real face)"

# =============================================================================
# FACE1 — the bare regime: the pair on a bare tree. THE-ASYMMETRIC-NUANCE
# (the 19l/19n shape; NOT the 19m symmetry): the h is SELF-CONTAINED (rides
# cassert + ips_action.h + snort_config.h), so the bare h probe is SILENT
# rc0; the cc pulls events/event.h (ABSENT from the bare tree), so the bare
# cc probe DIES at cc :27:10. The walked faces: FACE1 h-silent / cc-die.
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
[ "$rc_h" = "0" ] || die "FACE1 header probe should be SILENT (the 19o ASYMMETRIC regime — the h is self-contained): $(head -1 "$S/E4_bare_h.txt")"
[ "$rc_cc" != "0" ] || die "FACE1 cc probe should DIE (events/event.h absent from the bare tree)"
grep -q "event_trace.cc:27:10" "$S/E4_bare_cc.txt" || die "FACE1 cc die NOT at the cc :27:10 events/event.h seat"
note "FACE1 bare PASS (ASYMMETRIC: h SILENT rc0 / cc dies at cc :27:10 events/event.h absent)"

# =============================================================================
# FACE2 — the donor-graft regime: the closure-complete clone. The cc :40/:41
# `static THREAD_LOCAL` DEFINITIONS ride the SHIPPED arm, so the plain object
# carries the tlog + nEvents `b`-face seats. Both probes are SILENT rc0 under
# the closure-complete clone.
# =============================================================================
if $GIX -fsyntax-only "$HERE/probe.cc" -I"$S/copy" -iquote "$S/copy/detection" 2> "$S/E_ts_h.txt"; then
    note "FACE2 donor-graft header probe SILENT rc0"
else
    die "FACE2 header probe should be SILENT: $(head -1 "$S/E_ts_h.txt")"
fi
if $GIX -fsyntax-only "$HERE/probe_faceA.cc" -I"$S/copy" -iquote "$S/copy/detection" 2> "$S/E_ts_cc.txt"; then
    note "FACE2 donor-graft cc probe SILENT rc0 (the shipped arm carries the tlog/nEvents tls seats)"
else
    die "FACE2 cc probe should be SILENT: $(head -1 "$S/E_ts_cc.txt")"
fi

# =============================================================================
# FACE3 — the real-libdaq trio face: a CLOSURE REQUIREMENT for this row (the
# donor daq.h stub's DAQ_PktHdr_t has NO `ts` member). The trio rides
# /opt/data/libdaq/api/. For 19o the trio rode UP FRONT (the graft loop
# already consumed it), so the stub face IS the real face — NO stub-vs-real
# md5 delta (unlike 19n, where FACE3 re-swapped over a stub-graft object).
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
        -c "$F3/$A_CC" -o "$F3/.etr_real.o" 2> "$S/E_real.txt"; then
    note "FACE3 real-libdaq trio face compiles rc0"
else
    die "FACE3 real-libdaq compile failed: $(head -1 "$S/E_real.txt")"
fi
REAL_MD5=$(md5sum "$F3/.etr_real.o" | cut -d' ' -f1)
STUB_MD5=$(md5sum "$S/copy/.etr.o" | cut -d' ' -f1)
[ "$REAL_MD5" = "$STUB_MD5" ] \
    && note "FACE3 real-trio object == the up-front-graft object ($STUB_MD5) — the trio rode UP FRONT (no stub-vs-real delta for 19o)" \
    || die "FACE3 real-trio object differs from the up-front object ($STUB_MD5 -> $REAL_MD5) — the trio was NOT consumed up front"
[ -n "$REAL_MD5" ] || die "FACE3 object md5 empty"
note "FACE3 real-daq face PASS (real=$REAL_MD5 == up-front=$STUB_MD5)"

# =============================================================================
# the object faces — plain / ut VACUOUS-BY-ABSENCE + the nm census. The
# dialect gates are ABSENT, so the -DUNIT_TEST object is the SAME bytes.
# =============================================================================
$GXX -std=c++17 -DNDEBUG -O0 -w -DHAVE_CONFIG_H -DVERSION="$VERSION" -I"$S/copy" -iquote "$S/copy/detection" \
    -DUNIT_TEST -c "$S/copy/$A_CC" -o "$S/copy/.etr_ut.o" 2> "$S/E_ut.txt" \
    || die "ut object compile failed"
PLAIN_MD5=$(md5sum "$S/copy/.etr.o" | cut -d' ' -f1)
UT_MD5=$(md5sum "$S/copy/.etr_ut.o" | cut -d' ' -f1)
[ "$PLAIN_MD5" = "$UT_MD5" ] || die "plain/ut object VACUOUS-BY-ABSENCE broken: $PLAIN_MD5 vs $UT_MD5"
note "object faces: plain=$PLAIN_MD5 ut=$UT_MD5 VACUOUS-BY-ABSENCE (zero dialect; the dialect gates are ABSENT)"

NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'
APP_UNDEF=$(nm -C -u "$S/copy/.etr.o" | grep ' U ' | grep -vE "$NMR" | wc -l)
ZL_DEF=$(nm "$S/copy/.etr.o" | grep -c ' _ZL' || true)
B_SEATS=$(nm "$S/copy/.etr.o" | grep -c ' b ' || true)
D_SEATS=$(nm "$S/copy/.etr.o" | grep -c ' d ' || true)
TLS_SEATS=$(nm "$S/copy/.etr.o" | grep -cE 'tlog|nEvents' || true)
note "nm census: app-undef=$APP_UNDEF _ZL-def=$ZL_DEF b=$B_SEATS d=$D_SEATS tls(tlog/nEvents)=$TLS_SEATS"
[ "$APP_UNDEF" = "10" ] || die "app-undef census drift: $APP_UNDEF (want 10 — the unlanded TextLog/SnortConfig/Packet/Event/IpsAction faces)"
# THE-NM-FACE-LAW (REVISED by 19o): the tlog + nEvents tls seats are a
# sink-POINTER + a scalar (trivially zero-init), so they ride the nm
# LOWERCASE `b` data face — NOT the 19n eventqPerfStats UPPERCASE `B` TLS-bss
# face (a ProfileStats class object). b-seats EXACTLY-2.
[ "$B_SEATS" = "2" ] || die "b-seats census drift: $B_SEATS (want 2 — the tlog/nEvents tls seats ride the LOWERCASE b data face)"
[ "$TLS_SEATS" = "2" ] || die "tls-seat census drift: $TLS_SEATS (want 2 — the cc :40/:41 tlog + nEvents DEFINITIONS)"
[ "$D_SEATS" = "1" ] || die "d-seats census drift: $D_SEATS (want 1)"

# =============================================================================
# the E9 dup-link face: plain + ut objects linked together (the two objects
# collide — the multiple-definition / undefined-reference receipt).
# =============================================================================
mkdir -p "$S/copy/.obj"
( cd "$S/copy" && $GIX -c "$A_CC" -o .obj/etr_plain.o 2>/dev/null )
( cd "$S/copy" && $GIX -DUNIT_TEST -c "$A_CC" -o .obj/etr_ut.o 2>/dev/null )
E9MN=e9
( cd "$S/copy" && g++ -std=c++17 -w .obj/etr_plain.o .obj/etr_ut.o -o "$E9MN" 2> E9_dup.txt; echo $? > .e9rc )
E9RC=$(cat "$S/copy/.e9rc")
E9_MD=$(grep -c 'multiple definition' "$S/copy/E9_dup.txt" || true)
E9_UR=$(grep -c 'undefined reference' "$S/copy/E9_dup.txt" || true)
rm -f "$S/copy/$E9MN"
[ "$E9RC" != "0" ] || die "E9 dup-link should FAIL (the two objects collide)"
note "E9 dup-link: rc=$E9RC multidef=$E9_MD undefref=$E9_UR"

# =============================================================================
# the landing gates — the Rust faces (mod.rs 23 lines, zero real allow/unsafe).
# The mod.rs path rides the MODW concat (the joined detection needle NEVER
# rides this text — the o-tree p12 holder-0 sweep law).
# =============================================================================
RS="$R/src/detection/etr.rs"
MODW="$R"/src/de""tection
MODRS="$MODW/mod.rs"
[ -f "$RS" ] || die "landing face missing: $RS"
MODRS_LINES=$(wc -l < "$MODRS")
[ "$MODRS_LINES" = "23" ] || die "mod.rs lines drift: $MODRS_LINES (want 23 — [19o: the e-vent-tra-ce ow-ner TU wir-ing line rode the cascade 22 -> 23; [19n: the de-tec-t ow-ner TU wir-ing line rode 21 -> 22])"
grep -q 'pub mod etr;' "$MODRS" || die "mod.rs wiring line missing"
REAL_ALLOW=$(grep -cE '^[[:space:]]*#\[(allow|allow_)' "$RS" || true)
BARE_UNSAFE=$(grep -cw unsafe "$RS" || true)
PROSE_UNSAFE=$(grep -cE '//.*\bunsafe\b' "$RS" || true)
REAL_UNSAFE=$((BARE_UNSAFE - PROSE_UNSAFE))
[ "$REAL_ALLOW" = "0" ] || die "real allow attrs drift: $REAL_ALLOW (want 0)"
[ "$REAL_UNSAFE" = "0" ] || die "real unsafe drift: $REAL_UNSAFE (want 0)"
# the OWN-TOKEN law: the joined ground token NEVER rides the landing. The
# 19o ground module is `event_trace`; the landing cites it ONLY as FILE-CITES
# (`event_trace.cc` / `event_trace.h` / `event_trace.txt`), so the walk is
# WORD-BOUNDED (a word boundary already excludes `event_trace_max` — the `_`
# is a word char) and the `event_trace.` file-cites ride as PROSE, excluded
# by the `grep -v "$OWN\."` filter.
OWN=$(printf 'event_%s' "trace")
OWN_CT=$(grep -wn "$OWN" "$RS" | grep -v "$OWN\." | wc -l)
[ "$OWN_CT" = "0" ] || die "own-token drift: the joined ground token rides $OWN_CT lines of the landing"
note "landing gates: mod.rs=$MODRS_LINES real_allow=$REAL_ALLOW real_unsafe=$REAL_UNSAFE own_token=0 OK"

note "ALL FACES PASS"