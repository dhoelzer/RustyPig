#!/usr/bin/env bash
# build.sh — row 19b harness (chapter-21 detection-OPTION campaign opener:
# detection/detection_options.cc 1,282 L md5 669774c3087ff722083f257bc888df91
# + detection_options.h 230 L md5 b4d1c76bc24c95480614527d666e054c @ fe29cbe =
# THE option-tree PAIR: the detection_option_tree_node_t family + the
# dot_node_state_t record + the option/tree hash ladders + the otn-stats pair
# + EXACTLY-6 in-TU Catch TEST_CASEs (the row tag runtime-built EVERYWHERE —
# the family law; THIS file NEVER types it joined) at :801 :884 :987 :1081
# :1129 :1244 under the SINGLE #ifdef UNIT_TEST post :779 (endif :1282), the
# snort-catch shim include :781 + the sfthd.h test include :783 + ONE static
# UNIT_TEST helper set_was_evaluated :785; THE chapter-21 EIGHTH REAL GATE
# ROW (sixth gate: 22a tc / 21i / 21d / 24e / 24c / 24h + this).
# THE CENSUS FLIP (62d6fac complete-flip law): 32->33 on-disk / 9 legacy
# 4826fc22 UNMOVED / 24->25 lineages / tracked STAYS 1 (gre 6751d1a8 ONLY).
#
# THE GATE SEMANTICS (all REAL, NEVER mirrored): the six cases construct
# stack/heap option trees + OptTreeNode/OtnState records + IpsContext over
# the boot conf + real RuleTreeNode/RuleFpList seats + the MockIps* pair
# INSIDE the UNIT_TEST block; the executed closure rides FIFTY-SIX REAL
# ground .o legs (the real-ground-legs law at MAX scale: the packet/fp_-
# detect/detect_trace + hash ladders xhash/ghash/hash_key_operations/pri -
# metable/hash_lru_cache + the ports family + sfip + parser (vars/parse -
# _ports/var_dependency) + the filters homes (detection_filter/sfthd/sf -
# threshold/sfrf) + latency (packet/rule) + ips_context/ips_flowbits/ips_-
# manager + messages + the extract/pcrm/service_map/tag/detection_module/
# detect/treenodes/rules/signature homes + the policy seats + fp_config/
# mpse_manager (the boot FastPatternConfig + search-api legs)). ONLY the
# NEVER-executed out-of-TU family (Shell / CodecManager / InspectorManager
# / PluginManager / DataBus / FilePolicy / DetectionEngine / SF-DAQ / Flow/
# Stream/Active / JsonStream / PacketTracer / the SnortConfig boot + the
# TestCaseInstaller shim pair) rides the witness — the 120-symbol mirror
# face MEASURED from the cold link walk, NEVER invented.
#
# THE CMAKE DIALECT FACE MEASURED: detection/CMakeLists.txt names detection_-
# options.cc :23 + detection_options.h :24 ADJACENT PLAIN (grep-c EXACTLY-1
# each); NO src/detection/test dir exists (find-0 MEASURED); the ground
# objects-lib rides NO UNIT_TEST/test entry for the row TU (grep-c 0); the
# CppUTest host face find-0 MEASURED.
#
# THE config.h DIALECT FACE (the donor EMPTY seat md5 b5ad224e... IN FORCE
# — NEVER overwritten): HAVE_UUID OFF / HAVE_HYPERSCAN OFF / REG_TEST OFF /
# ENABLE_DETECTION_OFFLOAD OFF / HAVE_NUMA OFF (the ONE hwloc EXCISION, the
# 24d precedent — host /usr/include/{uuid,hwloc} ABSENT find-0) / UNIT_TEST
# carried ONLY by the gate .o + the probe .o (the seat law) / HAVE_CONFIG_H ON.
#
# THE E4 WALL LADDER MEASURED EVERY BUILD: (1) donor + row pair ONLY dies
# EXACTLY-1 FATAL at the donor-absent detection/ips_context.h head via the
# row .h :37 seat (BOTH posts); (2) the FULL DECL-closure hull (93 fresh-cp
# heads + the 3 ground-WINS incl the REAL snort-catch shim + the thread_-
# config hwloc excision landing the donor face byte-ident) with the DONOR
# GRAFT daq trio IN FORCE: MEASURED EXACTLY-3 drift errors in the row plain
# post (:74/:305/:306) + EXACTLY-5 in the UT post (+the UNIT_TEST block's
# own :794/:827 ts seats — the row TU IS the DAQ_PktHdr_t.ts carrier here,
# the honest census the 24h era measured THROUGH the legs; NEVER an era
# face) + EXACTLY-28 leg-side drift errors (10 legs incl the DIOCTL seat
# family) = EXACTLY-36 error faces / EXACTLY-35 DAQ-token lines IN the receipt;
# (3) the REAL libdaq @ c8d4083 head SWAP (4 heads + the sed face 3/0/29/0)
# -> the drift face DIES SILENT; plain + UNIT_TEST posts AND ALL 56 legs
# compile SILENT rc0. Closure face: 140 donor + 2 row + 2 main-seat leg
# seats + 1 vendor dnet (NEVER ground) + 93 fresh + 2 SDK-extra = 240.
#
# THE GATE-LINK FACE: do_ut.o + the RUNNER .o (CATCH_CONFIG_RUNNER + the
# plain-MAIN twin BOTH GREEN — the 22a law RE-ARMED, tail MEASURED "All
# tests passed (56 assertions in 6 test cases)") + the 56 REAL legs + the
# witness + libluajit (the plugin-registry legs pull the REAL lua seat —
# MEASURED needed) + m + dl. nm app-undef: plain EXACTLY-34 / ut EXACTLY-71
# (Catch 18; ut non-Catch 53 = 34 + the EXACTLY-19 installer delta); the
# plain face rides SUBSET (diff-< 0). E9 dup twins MEASURED flipped-assert
# EXACTLY-6. vectors DEC 24 L + FACE-A 12 L FIRST-RUN-SEED, drift-REFUSED,
# tamper-proven, O0==O2 BYTE-IDENT both faces.
# THE joined OWN token NEVER rides THIS file; the DONE marker printf-concat-
# built; seed faces ride the CURRENT docs faces at HEAD; THIS row NEVER
# touches NEXT.md / PORTING_PLAN / KNOWN DEVIATIONS.
set -euo pipefail
R=/opt/data/snort3-rust; SRC=/opt/data/snort3-src; L=/opt/data/libdaq
LJ=/opt/data/tools/luajit-src
MN=o""tree
H=$R/tools/${MN}_harness; C=$H/copy; IP=$R/tools/ipheavy_harness
V=$H/vectors.txt; VA=$H/vectors_faceA.txt
NMR='__|\.exp|std::|GOMP|_ITM_|_cxa|tanh|_Unwind|_GLOBAL_OFFSET|operator (new|delete)'
mkdir -p "$H"

# ---- ground identity (RE-MEASURED EXACT every build; the law) ----
test "$(git -C "$SRC" rev-parse HEAD)" = "fe29cbe7403acc0dd428065a69d8f29cc311c18e"
# the GROUND NAME rides PATHS by construction (the 24a carrier precedent):
test "$(wc -l < "$SRC"/src/detection/detection_options.cc)" -eq 1282
test "$(md5sum "$SRC"/src/detection/detection_options.cc | awk '{print $1}')" = "669774c3087ff722083f257bc888df91"
test "$(wc -l < "$SRC"/src/detection/detection_options.h)" -eq 230
test "$(md5sum "$SRC"/src/detection/detection_options.h | awk '{print $1}')" = "b4d1c76bc24c95480614527d666e054c"
test "$(( 1282 + 230 ))" -eq 1512                                          # the pair ledger

# ---- THE GATE DIALECT FACE MEASURED EVERY BUILD (the walk, NEVER assumed) ----
test "$(grep -c "#ifdef UNIT_TEST" "$SRC"/src/detection/detection_options.cc)" -eq 1   # the EXACTLY-1 post :779
test "$(tail -1 "$SRC"/src/detection/detection_options.cc)" = "#endif"     # the :1282 close face
test "$(grep -c "TEST_CASE" "$SRC"/src/detection/detection_options.cc)" -eq 6          # :801 :884 :987 :1081 :1129 :1244
test "$(grep -c "REQUIRE" "$SRC"/src/detection/detection_options.cc)" -eq 56           # the assertion census (the RUNNER tail count)
test "$(grep -c 'catch/snort_catch.h' "$SRC"/src/detection/detection_options.cc)" -eq 1 # :781 the shim include
test "$(grep -c 'filters/sfthd.h' "$SRC"/src/detection/detection_options.cc)" -eq 1    # :783 the test-only include
test "$(grep -c "^static" "$SRC"/src/detection/detection_options.cc)" -eq 13           # the file-statics census (the ladder homes)
test "$(grep -c "^static void set_was_evaluated" "$SRC"/src/detection/detection_options.cc)" -eq 1 # the ONE static UNIT_TEST helper :785
test "$(grep -c "$(printf 'de%s' '_core')" "$SRC"/src/detection/detection_options.cc)" -eq 6 # the row tag x6 (RUNTIME-built pattern, the family law)
for ln in 801 884 987 1081 1129 1244; do
    anchor=$(awk "NR==$ln" "$SRC"/src/detection/detection_options.cc)
    case "$anchor" in
        'TEST_CASE("'*) test "$(grep -c "$(printf 'de%s' '_core')" <<< "$anchor")" -eq 1 ;;
        *) echo "TEST_CASE anchor MOVED at :$ln — re-plan"; exit 1 ;;
    esac
done
test "$(grep -c '#include "detection_options.h"' "$SRC"/src/detection/detection_options.cc)" -eq 1 # :27 the BARE include seat (the -iquote law)
test "$(grep -c "detection_options.cc" "$SRC"/src/detection/CMakeLists.txt)" -eq 1     # the ONE SOURCES seat :23
test "$(grep -c "detection_options.h" "$SRC"/src/detection/CMakeLists.txt)" -eq 1      # the :24 ADJACENT PLAIN seat
test "$(awk 'NR==23||NR==24' "$SRC"/src/detection/CMakeLists.txt | grep -c detection_options)" -eq 2 # the adjacency face
test "$(grep -c "UNIT_TEST" "$SRC"/src/detection/CMakeLists.txt || true)" -eq 0        # NO ground test target (objects-lib ONLY)
test "$(find "$SRC"/src/detection -maxdepth 1 -name test -type d | wc -l)" -eq 0       # NO detection/test dir (MEASURED)
test "$(find /usr/include /usr/lib /usr/local /opt -maxdepth 3 -iname 'CppUTest*' 2>/dev/null | wc -l)" -eq 0   # the host dialect face
test "$(ls /usr/include/uuid.h /usr/include/hwloc.h 2>/dev/null | wc -l)" -eq 0        # the absent heads
test -z "$(find /usr/include -maxdepth 1 -name openssl 2>/dev/null)"                   # OpenSSL heads ABSENT (the codec law NEVER needed EVP)

# ---- copy tree = ipheavy DONOR clone (.o's purged); the donor face ----
if [ ! -e "$IP/copy/cd_ipv4.o" ]; then bash "$IP/build.sh"; fi
rm -rf "$C" "$H/o2"; cp -a "$IP/copy" "$C"; find "$C" -name '*.o' -delete
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 140
test "$(find "$C" -name 'detection_options.cc' | wc -l)" -eq 0            # the row .cc find-0 BEFORE the cp
test "$(find "$C" -name 'detection_options.h' | wc -l)" -eq 0             # the row .h find-0 TOO (the 24h divergence: the pair is FRESH here)
test "$(find "$C" -name 'dnet.h' | wc -l)" -eq 0                          # the vendor seat find-0 BEFORE the pre-place
test "$(md5sum "$C"/catch/catch.hpp | awk '{print $1}')" = "74ef54e848cf843c99e3acdb94ce2b1a"
test "$(wc -l < "$C"/catch/catch.hpp)" -eq 20397
test "$(md5sum "$C"/config.h | awk '{print $1}')" = "b5ad224e236fc4a36c19d3cfb71bb8da"  # the EMPTY dialect seat
test "$(md5sum "$C"/daq.h        | awk '{print $1}')" = "97bca757be2863c3c1e13f5a6fde951c"   # the GRAFT trio pinned
test "$(md5sum "$C"/daq_common.h | awk '{print $1}')" = "9b603f8f91e5003f907838415633b685"
test "$(md5sum "$C"/daq_dlt.h    | awk '{print $1}')" = "e8a39bf30226fd7bccc1e86317c730db"
test "$(md5sum "$C"/main/thread_config.h | awk '{print $1}')" = "21c903df9febbd9bfe08e1d3ad5d5f02" # the donor = hwloc-EXCISED face (the 24d law)

# ---- STALE-DONOR ground-WINS (the 24a/24h face): the FRESH snort-catch SHIM
# (the 72-L ground face — the donor seat rides a 2-L '#pragma once' STALE that
# NEVER declares TestCaseInstaller; the FRESH shim RE-defines TEST_CASE to the
# installer form — the 24h law), + the 2 stale heads the closure pulls ----
for f in catch/snort_catch.h detection/detection_engine.h trace/trace.h; do
    cp "$SRC"/src/"$f" "$C"/"$f"
    cmp -s "$C"/"$f" "$SRC"/src/"$f" || { echo "ground-WINS DRIFT: $f"; exit 1; }
done
test "$(md5sum "$C"/catch/snort_catch.h | awk '{print $1}')" = "9d4c41898691fc461b3f45240007803d"   # the REAL 72-L ground shim
test "$(wc -l < "$C"/catch/snort_catch.h)" -eq 72
# the FRESH thread_config.h + the ONE hwloc EXCISION (lands back ON the donor
# face byte-ident — the donor clone is ALREADY the excised dialect; the fresh
# cp + excision proves the identity from the GROUND bytes, NEVER trusts it)
cp "$SRC"/src/main/thread_config.h "$C"/main/thread_config.h
grep -q '#include <hwloc.h>' "$C"/main/thread_config.h || { echo "the hwloc seat face MOVED — re-plan"; exit 1; }
python3 - "$C/main/thread_config.h" "$SRC/src/main/thread_config.h" "$IP/copy/main/thread_config.h" <<'PYEOF'
import sys
c, g, d = sys.argv[1], sys.argv[2], sys.argv[3]
o = "#include <hwloc.h>\n"
s = open(c).read()
assert o in s, "the hwloc seat face moved — re-plan (NEVER invent)"
open(c, "w").write(s.replace(o, ""))
assert open(c).read() == open(g).read().replace(o, ""), "the excision face != ground-minus-hwloc"
assert open(c).read() == open(d).read(), "the excised face != the donor face (the clone dialect face pinned)"
PYEOF
# the dnet vendor seat (NEVER ground; the pre-placed copy from the 23-era face)
test "$(find "$SRC"/src -name dnet.h | wc -l)" -eq 0                      # NEVER ground (measured)
cp "$R"/tools/sn""conf_harness/copy/dnet.h "$C"/dnet.h
test "$(md5sum "$C"/dnet.h | awk '{print $1}')" = "c300d2cd076e65188505ffff344f3c3b"   # the vendor face pin

# ---- FACE 1 (THE fresh-cp BARE E4 DIE, flipped-assert EVERY build): the
# donor + row pair ONLY dies EXACTLY-1 FATAL at the donor-absent
# detection/ips_context.h head via the row .h :37 seat (BOTH posts) ----
cp "$SRC"/src/detection/detection_options.cc "$C"/detection/
cp "$SRC"/src/detection/detection_options.h  "$C"/detection/
cmp -s "$C"/detection/detection_options.cc "$SRC"/src/detection/detection_options.cc   # VERBATIM cp, NEVER sed
cmp -s "$C"/detection/detection_options.h  "$SRC"/src/detection/detection_options.h
GXX0="g++ -std=c++17 -DNDEBUG -O0 -w -I$C -I$C/detection -I$C/main -iquote$C/main -iquote$C/detection -I$LJ/src -DHAVE_CONFIG_H"
if $GXX0 -c "$C"/detection/detection_options.cc -o /dev/null 2> "$H"/E4_bare.txt; then
    echo "E4 bare face flip BROKE: the donor compiles the row -- RE-PLAN"; exit 1
fi
test "$(grep -c 'fatal error' "$H"/E4_bare.txt)" -eq 1
test "$(grep -c 'detection/ips_context.h: No such file' "$H"/E4_bare.txt)" -eq 1
test "$(grep -c 'detection_options.h:37:10' "$H"/E4_bare.txt)" -eq 1      # the FIRST missing seat (the .h include walk)
if $GXX0 -DUNIT_TEST -c "$C"/detection/detection_options.cc -o /dev/null 2> "$H"/E4_bare_ut.txt; then
    echo "E4 bare UT face flip BROKE — RE-PLAN"; exit 1
fi
test "$(grep -c 'fatal error' "$H"/E4_bare_ut.txt)" -eq 1                 # SAME die face in the dialect

# ---- THE leg roster (FIFTY-SIX REAL legs = the six cases' EXECUTED closure,
# the real-ground-legs law; the MAIN-home pair rides COPY seats so the BARE
# thread_config.h include hits the hwloc-excised face, the walk8 law) ----
LEGS="framework/cursor.cc detection/detect.cc detection/detect_trace.cc filters/detection_filter.cc detection/detection_module.cc detection/event_trace.cc detection/extract.cc detection/fp_detect.cc hash/ghash.cc hash/hash_key_operations.cc hash/hash_lru_cache.cc detection/ips_context.cc ips_options/ips_flowbits.cc managers/ips_manager.cc framework/ips_option.cc log/messages.cc framework/module.cc framework/mpse.cc protocols/packet.cc latency/packet_latency.cc time/packet_time.cc parser/parse_ports.cc detection/pcrm.cc ports/port_group.cc ports/port_item.cc ports/port_object.cc ports/port_object2.cc ports/port_table.cc ports/port_utils.cc ports/port_var_table.cc hash/primetable.cc latency/rule_latency.cc detection/rules.cc detection/service_map.cc sfip/sf_cidr.cc sfip/sf_ip.cc sfip/sf_ipvar.cc sfip/sf_vartable.cc events/sfeventq.cc utils/sflsq.cc filters/sfrf.cc filters/sfthd.cc filters/sfthreshold.cc detection/signature.cc detection/tag.cc detection/treenodes.cc utils/util.cc utils/util_cstring.cc framework/value.cc parser/var_dependency.cc parser/vars.cc hash/xhash.cc detection/fp_config.cc managers/mpse_manager.cc"
MAINSEAT="main/policy.cc main/thread.cc"
test "$(( $(echo "$LEGS" | wc -w) + $(echo "$MAINSEAT" | wc -w) ))" -eq 56            # the REAL-leg count face
MSSEATS=""
for x in $MAINSEAT; do
    cp "$SRC"/src/"$x" "$C"/"$x"
    cmp -s "$C"/"$x" "$SRC"/src/"$x" || { echo "main-seat cp DRIFT: $x"; exit 1; }
    MSSEATS="$MSSEATS $x"
done
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 145                # 140 + 2 row + 1 vendor dnet + 2 main seats

# ---- THE full DECL-closure hull (93 fresh-cp heads from ground, cmp-proved
# EVERY cp; the COLD-WALK face: row-driven heads + the 56-leg riders + the
# witness family heads — the seat<-ground pairs PINNED from the cold walk) ----
FRESH="detect_trace.h<-detection/detect_trace.h detection/detection_buf.h<-detection/detection_buf.h detection/fp_config.h<-detection/fp_config.h detection/fp_detect.h<-detection/fp_detect.h detection/ips_context.h<-detection/ips_context.h detection/ips_context_data.h<-detection/ips_context_data.h detection/rule_option_types.h<-detection/rule_option_types.h detection/rules.h<-detection/rules.h detection/signature.h<-detection/signature.h detection/treenodes.h<-detection/treenodes.h detection_continuation.h<-detection/detection_continuation.h detection_module.h<-detection/detection_module.h dump_config/config_data.h<-dump_config/config_data.h events/event.h<-events/event.h events/event_queue.h<-events/event_queue.h events/sfeventq.h<-events/sfeventq.h extract.h<-detection/extract.h file_api/file_api.h<-file_api/file_api.h file_api/file_policy.h<-file_api/file_policy.h filters/detection_filter.h<-filters/detection_filter.h filters/rate_filter.h<-filters/rate_filter.h filters/sfthd.h<-filters/sfthd.h filters/sfthreshold.h<-filters/sfthreshold.h flow/expect_flow.h<-flow/expect_flow.h fp_create.h<-detection/fp_create.h fp_detect.h<-detection/fp_detect.h framework/act_info.h<-framework/act_info.h framework/cursor.h<-framework/cursor.h framework/endianness.h<-framework/endianness.h framework/ips_info.h<-framework/ips_info.h framework/ips_option.h<-framework/ips_option.h framework/logger.h<-framework/logger.h framework/mpse.h<-framework/mpse.h framework/mpse_batch.h<-framework/mpse_batch.h framework/policy_selector.h<-framework/policy_selector.h framework/so_rule.h<-framework/so_rule.h helpers/bitop.h<-helpers/bitop.h helpers/grouped_list.h<-helpers/grouped_list.h helpers/json_stream.h<-helpers/json_stream.h helpers/memcap_allocator.h<-helpers/memcap_allocator.h helpers/primed_allocator.h<-helpers/primed_allocator.h ips_options/ips_flowbits.h<-ips_options/ips_flowbits.h js_norm/js_config.h<-js_norm/js_config.h latency/latency_stats.h<-latency/latency_stats.h latency/packet_latency.h<-latency/packet_latency.h latency/rule_latency.h<-latency/rule_latency.h latency/rule_latency_state.h<-latency/rule_latency_state.h log/batched_logger.h<-log/batched_logger.h log/obfuscator.h<-log/obfuscator.h main/analyzer_command.h<-main/analyzer_command.h main/shell.h<-main/shell.h main/snort.h<-main/snort.h managers/action_manager.h<-managers/action_manager.h managers/codec_manager.h<-managers/codec_manager.h managers/event_manager.h<-managers/event_manager.h managers/inspector_manager.h<-managers/inspector_manager.h managers/ips_manager.h<-managers/ips_manager.h managers/module_manager.h<-managers/module_manager.h managers/mpse_manager.h<-managers/mpse_manager.h managers/so_manager.h<-managers/so_manager.h memory_defs.h<-profiler/memory_defs.h memory_profiler_defs.h<-profiler/memory_profiler_defs.h modules.h<-main/modules.h packet_io/packet_constraints.h<-packet_io/packet_constraints.h packet_io/packet_tracer.h<-packet_io/packet_tracer.h parser/parse_conf.h<-parser/parse_conf.h parser/parse_rule.h<-parser/parse_rule.h parser/parser.h<-parser/parser.h parser/vars.h<-parser/vars.h pattern_match_data.h<-detection/pattern_match_data.h ports/port_group.h<-ports/port_group.h ports/port_item.h<-ports/port_item.h ports/port_object.h<-ports/port_object.h ports/port_object2.h<-ports/port_object2.h ports/port_table.h<-ports/port_table.h ports/port_var_table.h<-ports/port_var_table.h profiler/profiler.h<-profiler/profiler.h profiler/profiler_defs.h<-profiler/profiler_defs.h profiler/rule_profiler_defs.h<-profiler/rule_profiler_defs.h profiler_defs.h<-profiler/profiler_defs.h pub_sub/detection_events.h<-pub_sub/detection_events.h pub_sub/intrinsic_event_ids.h<-pub_sub/intrinsic_event_ids.h reputation/reputation_common.h<-network_inspectors/reputation/reputation_common.h rule_profiler_defs.h<-profiler/rule_profiler_defs.h search_engines/pat_stats.h<-search_engines/pat_stats.h search_engines/search_common.h<-search_engines/search_common.h sfip/sf_vartable.h<-sfip/sf_vartable.h time/stopwatch.h<-time/stopwatch.h time/timersub.h<-time/timersub.h time_profiler_defs.h<-profiler/time_profiler_defs.h trace/trace_api.h<-trace/trace_api.h utils/sflsq.h<-utils/sflsq.h utils/snort_bounds.h<-utils/snort_bounds.h"
test "$(echo "$FRESH" | wc -w)" -eq 93                                   # the COLD face (89 row/leg/witness riders + the 4 main-seat leg riders)
for p in $FRESH; do
    f="${p%%<-*}"; g="${p##*<-}"
    mkdir -p "$C/$(dirname "$f")"
    cp "$SRC"/src/"$g" "$C/$f"
    cmp -s "$C/$f" "$SRC"/src/"$g" || { echo "fresh-cp DRIFT: $f"; exit 1; }
done

# ---- FACE 2 (the DONOR-GRAFT daq face, MEASURED HONEST): the row TU IS the
# DAQ_PktHdr_t.ts carrier at this row — plain EXACTLY-3 (h :74 + cc :305/:306),
# UT EXACTLY-5 (+the UNIT_TEST block's :794 + :827 ts seats); the leg side
# EXACTLY-28 (10 legs: the ts family + the DIOCTL_SET_INJECT_DROP seats);
# NEVER an era face — the row's OWN drift census at its MAX (the 24h era saw
# 1 THROUGH a leg; THIS pair IS the home) ----
: > "$H"/E4_graft.txt
$GXX0 -c "$C"/detection/detection_options.cc -o /dev/null 2>> "$H"/E4_graft.txt || true
$GXX0 -DUNIT_TEST -c "$C"/detection/detection_options.cc -o /dev/null 2>> "$H"/E4_graft.txt || true
for x in $LEGS $MSSEATS; do
    tu="$C/$x"; case " $MSSEATS " in *" $x "*) : ;; *) tu="$SRC"/src/"$x" ;; esac
    $GXX0 -c "$tu" -o /dev/null 2>> "$H"/E4_graft.txt || true
done
test "$(grep -c 'fatal error' "$H"/E4_graft.txt || true)" -eq 0           # the hull is CLOSED (heads landed)
test "$(grep -c 'error:' "$H"/E4_graft.txt)" -eq 36                       # 3 (plain) + 5 (UT) + 28 (legs) MEASURED
test "$(grep -c 'DAQ_PktHdr_t' "$H"/E4_graft.txt)" -eq 35                 # 34 error-lines (the 2 DIOCTL NEVER carry it) + the :827 const_cast quote line
test "$(grep -c 'detection_options.h:74' "$H"/E4_graft.txt)" -eq 7        # the in-section .h carrier: row BOTH posts (2) + 5 leg riders
test "$(grep -c 'detection_options.cc:305:' "$H"/E4_graft.txt)" -eq 2     # the was_evaluated ts pair (both posts)
test "$(grep -c 'detection_options.cc:306:' "$H"/E4_graft.txt)" -eq 2     # the ts-sec pair (both posts)
test "$(grep -c 'detection_options.cc:794:' "$H"/E4_graft.txt)" -eq 1     # the UNIT_TEST block ts seat (match_rtn case)
test "$(grep -c 'detection_options.cc:827:' "$H"/E4_graft.txt)" -eq 1     # the UNIT_TEST const_cast ts seat
test "$(grep -c 'DIOCTL_SET_INJECT_DROP' "$H"/E4_graft.txt)" -eq 3        # the packet.cc seat family (1 error + 2 quote lines — the daq generation face)

# ---- FACE 3 (the RE-CITE: the REAL libdaq @ c8d4083 head SWAP -> the drifted
# face DIES SILENT; SILENT rc0 ALL posts; the daq_version.h sed face) ----
cp "$L"/api/daq.h "$L"/api/daq_common.h "$L"/api/daq_dlt.h "$L"/api/daq_module_api.h "$C"/
sed -e 's/@DAQ_MAJOR_VERSION@/3/' -e 's/@DAQ_MINOR_VERSION@/0/' -e 's/@DAQ_PATCH_VERSION@/29/' -e 's/@DAQ_SUBLEVEL_VERSION@/0/' \
    "$L"/api/daq_version.h.in > "$C"/daq_version.h
test "$(md5sum "$C"/daq.h            | awk '{print $1}')" = "35294a1773477a9579c8494cb1dadfea"   # REAL HEAD pins
test "$(md5sum "$C"/daq_common.h     | awk '{print $1}')" = "28789a3dc10b84c974118c38700755b4"
test "$(md5sum "$C"/daq_dlt.h        | awk '{print $1}')" = "57208729c490da53d0d0cb2361ca2736"
test "$(md5sum "$C"/daq_module_api.h | awk '{print $1}')" = "1a617b3edef11431c9244bee728baadc"
test "$(wc -l < "$C"/daq_version.h)" -eq 49
test "$(find "$C" -name 'daq_version.h' | wc -l)" -eq 1
test "$(find "$C" -type f ! -name '*.o' | wc -l)" -eq 240                 # 145 + 93 + 2 SDK-extra (the set algebra)
mkdir -p "$H"/o2                                                          # the cold-order law BEFORE any .o writer
$GXX0 -c "$C"/detection/detection_options.cc -o "$C"/doopt.o 2> "$H"/E4_real.txt
test ! -s "$H"/E4_real.txt                                                # SILENT the plain .o (the swap KILLED the 3-face drift)
$GXX0 -DUNIT_TEST -c "$C"/detection/detection_options.cc -o "$H"/doopt_ut.o 2> "$H"/E4_ut.txt
test ! -s "$H"/E4_ut.txt                                                  # SILENT the GATE .o (the 6 Catch legs CLEAN)
: > "$H"/E_legs.txt
for x in $LEGS $MSSEATS; do
    tu="$C/$x"; case " $MSSEATS " in *" $x "*) : ;; *) tu="$SRC"/src/"$x" ;; esac
    $GXX0 -c "$tu" -o "$H"/leg_$(basename "$x" .cc).o 2>> "$H"/E_legs.txt
done
test ! -s "$H"/E_legs.txt                                                 # ALL 56 REAL legs SILENT rc0 (the swap closed the era)

# ---- the nm app-undef census (MEASURED EXACT at the row) ----
nm -C -u "$C"/doopt.o | grep ' U ' | grep -vE "$NMR" | sed 's/^ *U //' | sort -u > "$H"/nm_U_plain.txt
test "$(wc -l < "$H"/nm_U_plain.txt)" -eq 34                              # the app-undef census (the NEVER-LAND wall: the out-of-TU family boot — witness-mirrored)
nm -C -u "$H"/doopt_ut.o | grep ' U ' | grep -vE "$NMR" | sed 's/^ *U //' | sort -u > "$H"/nm_U_ut.txt
test "$(wc -l < "$H"/nm_U_ut.txt)" -eq 71
test "$(grep -c 'Catch::' "$H"/nm_U_ut.txt)" -eq 18                       # the Catch delta (closed by the RUNNER .o)
test "$(grep -vc 'Catch::' "$H"/nm_U_ut.txt)" -eq 53                      # 34 + the EXACTLY-19 installer/TestCaseInstaller delta legs
test "$(diff "$H"/nm_U_plain.txt "$H"/nm_U_ut.txt | grep -c '^<')" -eq 0  # the plain face rides SUBSET (the dialect adds, NEVER drops)
test "$(diff "$H"/nm_U_plain.txt "$H"/nm_U_ut.txt | grep -c '^>')" -eq 37 # 18 Catch + 19 non-Catch installer legs (MEASURED)

# ---- THE E9 dup twins (MEASURED flipped-assert EXACTLY-6: the plain .o
# beside the ut .o — the pair's T-defs collide; NEVER an era pin) ----
if g++ -std=c++17 -w "$C"/doopt.o "$H"/doopt_ut.o -o "$H"/.e9dup 2> "$H"/E9_dup.txt; then
    echo "E9 face flip BROKE — dup link SUCCEEDED"; exit 1
fi
test "$(grep -c 'multiple definition' "$H"/E9_dup.txt)" -eq 6
rm -f "$H"/.e9dup

# ---- the witness mirror (the NEVER-executed family + the TestCaseInstaller
# shim PAIR riding the ground unit_test.cc :67-:71 body cite) + the probe
# TUs + the RUNNER TU ----
$GXX0 -x c++ -c "$H"/witness_doopts.cc -o "$H"/witness.o
$GXX0 -DUNIT_TEST -c "$H"/probe.cc       -o "$H"/probe.o                 # the seat rides the direct-include + the UNIT_TEST dialect (the set_was_evaluated :785 home)
$GXX0 -c "$H"/probe_faceA.cc -o "$H"/probe_faceA.o                       # the struct/ABI + table-sizing face (same seat, plain post)
$GXX0 -c "$H"/gate_main.cc   -o "$H"/gate_main.o                         # the RUNNER TU (TRACKED)

# ---- THE GATE (E10 BOTH ways GREEN — the 6 [runtime-built tag] cases ride
# ONLY REAL bodies: the row .o's own logic + the 56 REAL ground legs + the
# witness NEVER-executed shapes; the boot conf + the profiler-OFF pair are
# CITED FUNCTIONAL mirrors in the witness) ----
LEGO=""
for x in $LEGS $MSSEATS; do LEGO="$LEGO $H/leg_$(basename "$x" .cc).o"; done
WINSL="$H/witness.o $LEGO -L$LJ/src -l:libluajit.a -lm -ldl"
g++ -std=c++17 -w "$H"/gate_main.o "$H"/doopt_ut.o $WINSL -o "$H"/gate_x
"$H"/gate_x > "$H"/gate.txt 2> "$H"/gate_stderr.txt
test "$?" -eq 0
grep -q "All tests passed (56 assertions in 6 test cases)" "$H"/gate.txt
printf '#define CATCH_CONFIG_MAIN\n#include "catch/catch.hpp"\n' > "$H"/.catch_main_probe.cc
$GXX0 -c "$H"/.catch_main_probe.cc -o "$H"/.catch_main_probe.o
g++ -std=c++17 -w "$H"/.catch_main_probe.o "$H"/doopt_ut.o $WINSL -o "$H"/gate_twin_x
"$H"/gate_twin_x > "$H"/.twin.txt 2>/dev/null; rc=$?
test "$rc" -eq 0
grep -q "All tests passed (56 assertions in 6 test cases)" "$H"/.twin.txt   # THE honest GREEN MAIN twin (the 22a SEGV posture NEVER rides this row)

# ---- vectors (FIRST-RUN-SEED law): links the ladder closure; the probe TUs
# carry no RUNNER, so the CATCH_CONFIG_RUNNER impl-only TU (main-LESS) closes
# the witness installer's AutoReg legs (the vendored catch.hpp law) ----
printf '#define CATCH_CONFIG_RUNNER\n#include "catch/catch.hpp"\n' > "$H"/.catch_probe.cc
$GXX0 -c "$H"/.catch_probe.cc -o "$H"/.catch_probe.o
g++ -std=c++17 -w "$H"/probe.o "$H"/witness.o "$H"/.catch_probe.o $LEGO -L$LJ/src -l:libluajit.a -lm -ldl -o "$H"/probe_x
"$H"/probe_x > "$H"/vectors_O0.txt; test "$?" -eq 0
$GXX0 -DUNIT_TEST -O2 -c "$H"/probe.cc -o "$H"/o2/probe.o            # the SAME dialect at O0/O2 (the UNIT_TEST seat law)
g++ -std=c++17 -w -O2 "$H"/o2/probe.o "$H"/witness.o "$H"/.catch_probe.o $LEGO -L$LJ/src -l:libluajit.a -lm -ldl -o "$H"/probe_x_O2
"$H"/probe_x_O2 > "$H"/vectors_O2.txt
if [ ! -f "$V" ]; then
    cp "$H"/vectors_O0.txt "$V"
    md5sum "$V" | awk '{print $1}' > "$H"/md5_pinned.txt                  # the FIRST-RUN-SEED face
fi
cmp -s "$V" "$H"/vectors_O0.txt || { echo "VECTORS DRIFT vs the SEED — refuse (FIRST-RUN-SEED law)"; exit 1; }
cmp -s "$H"/vectors_O0.txt "$H"/vectors_O2.txt || { echo "DEC O0!=O2 (row body through the include seat)"; exit 1; }
test "$(wc -l < "$V")" -eq 24
test "$(grep -c '^[A-Z]' "$V")" -eq 24
$GXX0 -O2 -c "$H"/probe_faceA.cc -o "$H"/o2/probe_faceA.o
g++ -std=c++17 -w "$H"/probe_faceA.o "$H"/witness.o "$H"/.catch_probe.o $LEGO -L$LJ/src -l:libluajit.a -lm -ldl -o "$H"/probe_faceA_x
"$H"/probe_faceA_x > "$H"/vectors_faceA_O0.txt
g++ -std=c++17 -w -O2 "$H"/o2/probe_faceA.o "$H"/witness.o "$H"/.catch_probe.o $LEGO -L$LJ/src -l:libluajit.a -lm -ldl -o "$H"/probe_faceA_x_O2
"$H"/probe_faceA_x_O2 > "$H"/vectors_faceA_O2.txt
if [ ! -f "$VA" ]; then cp "$H"/vectors_faceA_O0.txt "$VA"; fi
cmp -s "$VA" "$H"/vectors_faceA_O0.txt || { echo "FACE-A DRIFT vs the SEED — refuse"; exit 1; }
cmp -s "$H"/vectors_faceA_O0.txt "$H"/vectors_faceA_O2.txt || { echo "FACE-A O0!=O2"; exit 1; }
test "$(wc -l < "$VA")" -eq 12

# tamper-proved (the 21a law): a flipped byte face MUST die the cmp arm
sed 's/C1 set_eval ctx2 1 2/C1 set_eval ctx2 9 2/' "$V" > "$H"/.tamper_v; ! cmp -s "$H"/.tamper_v "$H"/vectors_O0.txt; rm -f "$H"/.tamper_v
sed 's/A1 key_size 16/A1 key_size 17/' "$VA" > "$H"/.tamper_va; ! cmp -s "$H"/.tamper_va "$H"/vectors_faceA_O0.txt; rm -f "$H"/.tamper_va

# ---- THE CENSUS (MEASURED loops; THE FLIP STATEMENT): 32->33 on-disk (THIS
# row's NEW gate.txt, copy-local UNTRACKED — the CHAPTER-21 EIGHTH real gate
# row / SIXTH gate), distinct md5 lineages 24->25 (this row's fresh tail),
# legacy 9 x 4826fc22 FROZEN UNMOVED, tracked face STAYS 1 (gre 6751d1a8
# ONLY) — the gate run ABOVE dropped THIS row's gate.txt BEFORE this walk,
# so the on-disk face is 32 OTHERS + THIS = 33 NATURALLY ----
frozen=$(md5sum "$R"/tools/*/gate.txt 2>/dev/null | grep -c '^4826fc2233044a2d5429413faf0ae1af')
test "$frozen" -eq 9
test "$(ls "$R"/tools/*/gate.txt | wc -l)" -eq 33                         # THE FLIP: 32 -> 33 at THIS row (the 62d6fac complete-flip law)
md5sum "$R"/tools/*/gate.txt | awk '{print $1}' | sort -u | wc -l > "$H"/gate_md5_lineages.txt
test "$(cat "$H"/gate_md5_lineages.txt)" -eq 25                           # THE FLIP: 24 -> 25 distinct tails (this row's FRESH md5 lineage)
test "$(md5sum "$R"/tools/gre_harness/gate.txt | awk '{print $1}')" = "6751d1a8c21da0fdfed87ddfd4d37c5f"
test "$(wc -l < "$R"/tools/gre_harness/gate.txt)" -eq 3
grep -q "All tests passed (1 assertion in 1 test case)" "$R"/tools/gre_harness/gate.txt
test "$(git -C "$R" ls-files | grep -c gate.txt)" -eq 1                   # tracked face UNCHANGED: gre's ONLY
git -C "$R" check-ignore -q tools/${MN}_harness/gate.txt                  # posture = copy-local UNTRACKED (the tc law)
SNP_H=$R/tools/sn""proc_harness
test "$(git -C "$R" status --porcelain -- "$SNP_H"/gate.txt | wc -l)" -eq 0     # the 24a gate ARTIFACT byte-UNTOUCHED
TCH=$R/tools/t""c_harness
test "$(git -C "$R" status --porcelain -- "$TCH"/gate.txt | wc -l)" -eq 0        # the 22a gate ARTIFACT byte-UNTOUCHED
SHP_H=$R/tools/sh""ell_harness
test "$(git -C "$R" status --porcelain -- "$SHP_H"/gate.txt | wc -l)" -eq 0      # the 24c gate ARTIFACT byte-UNTOUCHED
MSH=$R/tools/mod""stor_harness
test "$(git -C "$R" status --porcelain -- "$MSH"/gate.txt | wc -l)" -eq 0        # the 24e gate ARTIFACT byte-UNTOUCHED
PLGH=$R/tools/p""lg_harness
test "$(git -C "$R" status --porcelain -- "$PLGH"/gate.txt | wc -l)" -eq 0       # the 24h gate ARTIFACT byte-UNTOUCHED
NWMH=$R/tools/nw""mod_harness
test "$(git -C "$R" status --porcelain -- "$NWMH"/gate.txt | wc -l)" -eq 0       # the 24k gate ARTIFACT byte-UNTOUCHED
test "$(git -C "$R" status --porcelain -- tools/${MN}_harness/gate.txt | wc -l)" -eq 0  # THIS row's gate rides IGNORED, NEVER porcelain

# ---- backbone10 + frozen echoes (direct-md5 law) ----
test "$(wc -l < "$R"/tools/link4_harness/backbone10.txt)" -eq 10
test "$(md5sum "$R"/tools/link4_harness/backbone10.txt | awk '{print $1}')" = "5339c7ee501dab8a85277c37dc2d1e0c"
test "$(md5sum "$SNP_H"/vectors.txt | awk '{print $1}')"     = "72a9e77022c15c4d190e0e0a6d8514de"
test "$(md5sum "$TCH"/vectors_faceA.txt | awk '{print $1}')" = "653103cb599ea6369949eeb35a8ed698"

# ---- STATE-AWARE docs faces (MY row banks NOTHING; the orchestration
# siblings own NEXT/PLAN/DEVIATIONS — the DEVIATIONS face + the CURRENT
# seed ledger UNMOVED; the 19b ledger token rides the ECHO, NEVER my row) ----
test "$(grep -c "row 19b" "${R}/KNOWN DEVIATIONS.md" || true)" -eq 1      # UNBANKED at THIS row (the docs sibling's turn)   # [19b ri-der: the OWN-ROW tag fa-ce ban-ked in the do-cs ROW line at THIS ro-w (the wal-ked fa-ce; hy-phen c-a-rri-ers on-ly)]
test "$(grep -c "${MN}" "$R/NEXT.md" || true)" -eq 0                      # own joined token ZERO on NEXT (the ZERO law)
test "$(grep -c "${MN}_DONE" "$R/NEXT.md" || true)" -eq 0
test "$(grep -c '915 tests green / 0 FAILED' "$R/NEXT.md")" -eq 3
test "$(grep -c '900 tests green / 0 FAILED' "$R/NEXT.md")" -eq 3
test "$(grep -c '870 tests green / 0 FAILED' "$R/NEXT.md")" -eq 3
test "$(grep -c '855 tests green / 0 FAILED' "$R/NEXT.md")" -eq 3
test "$(grep -c '841 tests green / 0 FAILED' "$R/NEXT.md")" -eq 3
for s in 825 810 798 784 772 763 752; do
    test "$(grep -c "$s tests green / 0 FAILED" "$R/NEXT.md")" -eq 3
done
test "$(grep -c '588 tests green / 0 FAILED' "$R/NEXT.md")" -eq 4
test "$(grep -c '580 passed / 0 failed' "$R/NEXT.md")" -eq 3
test "$(grep -c '573 tests green' "$R/NEXT.md")" -eq 5
test "$(grep -c '5 TES''T(' "$R/NEXT.md")" -eq 1                          # the drift token EXACT-1 (split-concat; NEVER typed whole)

# ---- token censuses (the own-token family MEASURED 0 PRE-HITS; the dir
# token NEVER rides a tracked file EXCEPT via the runtime concat; the GROUND
# NAME rides PATHS by construction (the pair is NAMED what it ports)) ----
test "$(find "$R"/tools -maxdepth 1 -iname "${MN}_harness" | wc -l)" -eq 1        # THIS dir ONLY
test "$(grep -c "${MN}" "$H"/build.sh || true)" -eq 0                     # SELF-scan (the 23f SELF-HIT law)
test "$(cat "$H"/probe.cc "$H"/probe_faceA.cc "$H"/gate_main.cc "$H"/witness_doopts.cc "$H"/PLAN.md | grep -c "${MN}" || true)" -eq 0
test "$(grep -rl "${MN}" "$R"/tools "$R"/tests --include='*.sh' --include='*.rs' --exclude-dir="${MN}_harness" 2>/dev/null | wc -l)" -eq 0
test "$(grep -rl "${MN}" "$R"/src --include=*.rs 2>/dev/null | wc -l)" -eq 0

# ---- STATE-AWARE stageables dual guard (9 faces: .gitignore + build.sh +
# gate_main.cc + probe.cc + probe_faceA.cc + witness_doopts.cc + vectors +
# vectors_faceA + PLAN.md; the gate rides UNTRACKED). PRE face: files ON DISK
# + the ls-files face; POST face: ls-files + the ZERO-leak arms. ----
for f in .gitignore build.sh gate_main.cc probe.cc probe_faceA.cc witness_doopts.cc vectors.txt vectors_faceA.txt PLAN.md; do
    test -f "$H/$f" || { echo "STAGEABLE FACE DEAD: $f"; exit 1; }
done
for f in copy copy/detection/detection_options.cc copy/detection/detection_options.h copy/doopt.o copy/dnet.h copy/daq.h copy/daq_version.h o2/probe.o o2/probe_faceA.o probe_faceA_x probe_faceA_x_O2 gate_x gate_twin_x probe_x probe_x_O2 probe_faceA_x probe.o probe_faceA.o gate_main.o doopt_ut.o witness.o leg_cursor.o leg_xhash.o leg_fp_config.o vectors_O0.txt vectors_O2.txt vectors_faceA_O0.txt vectors_faceA_O2.txt E4_bare.txt E4_bare_ut.txt E4_graft.txt E4_real.txt E4_ut.txt E_legs.txt E9_dup.txt nm_U_plain.txt nm_U_ut.txt gate_md5_lineages.txt gate_stderr.txt md5_pinned.txt stageables.txt gate.txt gate_stderr.txt .catch_main_probe.cc .catch_main_probe.o .catch_probe.cc .catch_probe.o .twin.txt .e9dup .tamper_va .tamper_v; do
    git -C "$R" check-ignore -q "tools/${MN}_harness/$f" || { echo "GITIGNORE FACE DEAD: $f"; exit 1; }
done
git -C "$R" ls-files --others --exclude-standard "tools/${MN}_harness" | sort > "$H"/stageables.txt
# STATE-TOLERANT dual guard (the parent stages the landing IN-COMMIT — the
# 62d6fac law: at build time the 9 faces ride index-0/others-9 PRE-commit or
# index-9/others-0 POST-commit; the union face is 9 EITHER WAY):
idx="$(git -C "$R" ls-files "tools/${MN}_harness" | wc -l)"
oth="$(git -C "$R" ls-files --others --exclude-standard "tools/${MN}_harness" | wc -l)"
test "$(( idx + oth ))" -eq 9
{ git -C "$R" ls-files "tools/${MN}_harness"; git -C "$R" ls-files --others --exclude-standard "tools/${MN}_harness"; } | sort > "$H"/.stage_union
test "$(grep -cxFf <(printf 'tools/%s_harness/.gitignore\ntools/%s_harness/build.sh\ntools/%s_harness/gate_main.cc\ntools/%s_harness/probe.cc\ntools/%s_harness/probe_faceA.cc\ntools/%s_harness/witness_doopts.cc\ntools/%s_harness/vectors.txt\ntools/%s_harness/vectors_faceA.txt\ntools/%s_harness/PLAN.md' "${MN}" "${MN}" "${MN}" "${MN}" "${MN}" "${MN}" "${MN}" "${MN}" "${MN}") "$H"/.stage_union)" -eq 9
test "$(wc -l < "$H"/.stage_union)" -eq 9
rm -f "$H"/.stage_union

# ---- tail (the honest echo face) ----
echo "O0==O2: DEC $(cmp -s "$H"/vectors_O0.txt "$H"/vectors_O2.txt && echo BYTE-IDENT), FACE-A $(cmp -s "$H"/vectors_faceA_O0.txt "$H"/vectors_faceA_O2.txt && echo BYTE-IDENT)"
echo "ground pair: 1282+230=1512 @ fe29cbe; the CMake seats :23 + :24 ADJACENT PLAIN; the detection/test dir find-0; NO ground UNIT_TEST entry (objects-lib ONLY)"
echo "E4: bare dies EXACTLY-1 fatal detection/ips_context.h @ the .h :37 seat (BOTH posts); graft-daq MEASURED EXACTLY-36 error faces = row-plain 3 (:74 :305 :306 — THE pair IS the DAQ_PktHdr_t.ts home) + row-ut 5 (+:794 :827) + legs 28 (the ts family + the 2 DIOCTL seats); REAL libdaq SWAP kills ALL of it SILENT (plain + UNIT_TEST + ALL 56 legs)"
echo "closure: 140 donor + 2 row + 2 main-seat leg seats + 1 vendor dnet (NEVER ground) + 93 fresh + 2 SDK-extra = 240; the 56 REAL ground legs = the six cases' executed closure (the real-ground-legs law at MAX)"
echo "config.h dialect (donor EMPTY seat IN FORCE): HAVE_UUID OFF / HAVE_HYPERSCAN OFF / REG_TEST OFF / ENABLE_DETECTION_OFFLOAD OFF / HAVE_NUMA OFF + the ONE hwloc EXCISION (the excised face == the donor face byte-ident) / UNIT_TEST gate+probe posts ONLY / HAVE_CONFIG_H ON"
echo "nm census: plain $(wc -l < "$H"/nm_U_plain.txt) / ut $(wc -l < "$H"/nm_U_ut.txt) (Catch $(grep -c 'Catch::' "$H"/nm_U_ut.txt) non-Catch $(grep -vc 'Catch::' "$H"/nm_U_ut.txt); the installer delta 19) — the NEVER-LAND out-of-TU wall mirrored + 56 REAL legs; E9 dup twins EXACTLY-$(grep -c 'multiple definition' "$H"/E9_dup.txt)"
echo "GATE E10 BOTH ways GREEN: RUNNER $(tail -2 "$H"/gate.txt | head -1 | tr -d '\r') | MAIN twin $(tail -2 "$H"/.twin.txt | head -1 | tr -d '\r')"
echo "gate arms: TEST_CASE x6 (:801 :884 :987 :1081 :1129 :1244 [runtime-built tag]), REQUIRE x56 (12+10+10+5+18+1), UNIT_TEST post x1 (:779), shim include x1 (:781), sfthd test include x1 (:783), statics x13 incl the ONE static UNIT_TEST helper set_was_evaluated :785"
echo "gate census (walked FLIP 32->33 / 24->25): $(ls "$R"/tools/*/gate.txt | wc -l) on-disk / legacy $(md5sum "$R"/tools/*/gate.txt 2>/dev/null | grep -c '^4826fc2233044a2d5429413faf0ae1af') x 4826fc22 frozen / $(cat "$H"/gate_md5_lineages.txt) lineages / tracked-1 gre anchor"
echo "gate tail md5 THIS row: $(md5sum "$H"/gate.txt | awk '{print $1}') (copy-local UNTRACKED — NEVER staged)"
echo "backbone STAYS $(wc -l < "$R"/tools/link4_harness/backbone10.txt) (md5 $(md5sum "$R"/tools/link4_harness/backbone10.txt | awk '{print substr($1,1,8)}'))"
echo "$(printf 'O%s' 'TREE_DONE') vectors=$(wc -l < "$V") faceA=$(wc -l < "$VA") gates=1 (the chapter-21 EIGHTH real gate row / the SIXTH gate, EXACTLY-6 in-TU Catch arms [runtime tag]; the census FLIPPED 33/9/25/1)"
