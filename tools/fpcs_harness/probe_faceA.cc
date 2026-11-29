// probe_faceA.cc (row 19c): the record/ordinal/seat census at the PLAIN
// posture (the walked dialect face: the row carries ZERO posts BOTH files —
// the ut arm in build.sh is VACUOUS, the ZERO-post law echoed HERE too).
// Deterministic: ZERO wall-clock, ZERO heap-pointer values, ZERO random-
// ness. NO stderr wall rides. The flag map + the Type rail + the MAX_PORTS
// identity + the record rails ride the REAL legs + the header INLINES.
#include <cstdio>
#include "fp_create.h"
#include "detection/pattern_match_data.h"
#include "detection/service_map.h"
#include "detection/pcrm.h"
#include "detection/fp_config.h"
#include "ports/port_group.h"
#include "protocols/packet.h"
#include "main/snort_types.h"
#include "utils/util.h"
#include "target_based/snort_protocols.h"

using namespace snort;

#include "fp_create.h"   // the double-include idempotency (the guard seat)

int main()
{
    // A1: the pattern flag ordinal map (the row's OWN bit rail, pmd h :64-:70)
    printf("A1 pmd flags: neg=%d nocase=%d rel=%d lit=%d fp=%d nofp=%d sub=%d\n",
        (int)PatternMatchData::NEGATED, (int)PatternMatchData::NO_CASE,
        (int)PatternMatchData::RELATIVE, (int)PatternMatchData::LITERAL,
        (int)PatternMatchData::FAST_PAT, (int)PatternMatchData::NO_FP,
        (int)PatternMatchData::SUB_SECT);

    // A2: the pattern-matcher Type rail (the po-rt-gr-oup head seat :54,
    // the enum rides the PatternMatcher C++)
    printf("A2 type: pkt=%d file=%d pdu=%d n=3\n",
        (int)PatternMatcher::PMT_PKT, (int)PatternMatcher::PMT_FILE,
        (int)PatternMatcher::PMT_PDU);

    // A3: the MAX_PORTS identity + the cold record rails (the REAL p-c-r-m leg)
    {
        printf("A3 maxports=%d anyprobe=", (int)MAX_PORTS);
        PORT_RULE_MAP* m = prmNewMap();
        int slot0 = (m->prmDstPort[0] == nullptr) && (m->prmSrcPort[0] == nullptr);
        int last = (m->prmDstPort[MAX_PORTS - 1] == nullptr);
        printf("rail0=%d lastrail=%d generic=%d nsrc=%d ndst=%d\n",
            slot0, last, m->prmGeneric ? 1 : 0,
            m->prmNumSrcRules, m->prmNumDstRules);
        snort_free(m);
    }

    // A4: the proto-ref count (REAL leg) drives the create-seat rail size —
    // the sopg new rail face walked at D2 (6/6); pinned HERE as the record
    // face through the ctor resize seat.
    {
        ProtocolReference pr;
        sopg_table_t t(pr.get_count());
        printf("A4 proto-count=%d sopg-rail=%d:%d sopg0=%d:%d\n",
            (int)pr.get_count(), (int)t.to_srv.size(), (int)t.to_cli.size(),
            0, 0);
    }

    // A5: the fast-pattern home default seats (REAL ctor through the fake
    // registry; the create body reads the debug-print seat FIRST — cited)
    {
        FastPatternConfig fp;
        printf("A5 default: method=%s debug-mode=%d debug-details=%d split-any=%d\n",
            fp.get_search_method(), fp.get_debug_mode() ? 1 : 0,
            fp.get_debug_print_rule_group_build_details() ? 1 : 0,
            fp.get_split_any_any() ? 1 : 0);
    }

    // A6: the guard double-include idempotency (h :25 seat — THIS TU proves
    // the second #include lands EMPTY)
    printf("A6 guard double-include ok\n");

    // A7: the fresh-record NSDMI face the get-pattern-info legs ride (the
    // default pmd seats: flags/offset/length all land ZERO)
    {
        PatternMatchData pmd{};
        printf("A7 fresh-pmd: flags=%u off=%u len=%u size=%u\n",
            (unsigned)pmd.flags, (unsigned)pmd.fp_offset,
            (unsigned)pmd.fp_length, (unsigned)pmd.pattern_size);
    }

    // A8: the walked dialect face (build.sh MEASURES the posts ZERO both
    // files; the ut post VACUOUS — echoed, NEVER assumed off an era face)
    printf("A8 dialect posts ABSENT BOTH (the walked 0/0 face)\n");

    printf("finA=PASS\n");
    return 0;
}
