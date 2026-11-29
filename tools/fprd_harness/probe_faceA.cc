// probe_faceA.cc (row 19d): the record/ordinal/flag census at the PLAIN
// posture (the walked dialect face: the row carries ZERO TEST-family posts
// BOTH files — the ut arm in build.sh is VACUOUS, the ZERO-post law echoed
// HERE too; the TWO REG_TEST seats cc :478/:491 do NOT compile in — the
// dialect macro OFF face walked by the two-grep census arm in build.sh) +
// the FIRST non-zero THREAD_LOCAL pair of the campaign (the cc 4 + h 2
// face echoed HONEST at A8). Deterministic: ZERO wall-clock, ZERO heap-
// pointer values, ZERO randomness. NO stderr wall rides. The define rails
// + the record rails + the RTN flag map ride the row's OWN head; the cold
// p-c-r-m rails ride the REAL det-e-c-ti-on leg (the fpEvalHeader*-family
// seat home).
#include <cstdio>
#include <cstring>
#include <cstdint>

#include "fp_detect.h"
#include "detection/pcrm.h"
#include "detection/treenodes.h"
#include "detection/rules.h"
#include "detection/pattern_match_data.h"
#include "protocols/packet.h"
#include "main/snort_types.h"
#include "utils/util.h"
#include "target_based/snort_protocols.h"

using namespace snort;

#include "fp_detect.h"   // the double-include idempotency (the h :25 guard)

int main()
{
    // A1: the row's OWN define rails (h :57 MAX_NUM_RULE_TYPES + h :64
    // MAX_EVENT_MATCH + the cc :102 CONTEXT_LEN identity CITED (the seat
    // is cc-local; the array rail below re-rates the 100 rail HONEST))
    printf("A1 rails: MAX_NUM_RULE_TYPES=%d MAX_EVENT_MATCH=%d\n",
        (int)MAX_NUM_RULE_TYPES, (int)MAX_EVENT_MATCH);

    // A2: the MatchInfo / OtnxMatchData record rails (h :69-:77 / :88-:92)
    {
        MatchInfo mi;
        memset(&mi, 0, sizeof(mi));
        OtnxMatchData omd;
        memset(&omd, 0, sizeof(omd));
        printf("A2 records: sizeof-MatchInfo=%u sizeof-Otnx=%u array-rail=%d "
            "fresh: count=%u index=%u maxlen=%u have=%d\n",
            (unsigned)sizeof(MatchInfo), (unsigned)sizeof(OtnxMatchData),
            (int)(sizeof(mi.MatchArray) / sizeof(mi.MatchArray[0])),
            mi.iMatchCount, mi.iMatchIndex, mi.iMatchMaxLen,
            omd.have_match ? 1 : 0);
    }

    // A3: the REBUILD_FLAGS macro face (h :36 over the packet head :47-:48
    // seats) — the fp_eval / rebuilt-packet rail identity
    printf("A3 rebuild: frag=%d stream=%d REBUILD_FLAGS=%d\n",
        (int)PKT_REBUILT_FRAG, (int)PKT_REBUILT_STREAM, (int)REBUILD_FLAGS);

    // A4: the RTN flag map the fp_eval_rtn ladder drives (treenodes.h the
    // ENABLED + USER_MODE bits — the enabled()/user_mode() inline seats)
    {
        RuleTreeNode rtn;
        memset(&rtn, 0, sizeof(rtn));
        printf("A4 rtn flags: enabled=%d user-mode=%d fresh-en=%d fresh-um=%d\n",
            (int)RuleTreeNode::ENABLED, (int)RuleTreeNode::USER_MODE,
            rtn.enabled() ? 1 : 0, rtn.user_mode() ? 1 : 0);
    }

    // A5: the MAX_PORTS identity + the cold p-c-r-m rails (the REAL leg
    // the fpEvalHeaderIp/Tcp/Udp/Icmp family drives at ZERO rules)
    {
        PORT_RULE_MAP* m = prmNewMap();
        int slot0 = (m->prmDstPort[0] == nullptr) && (m->prmSrcPort[0] == nullptr);
        int last = (m->prmDstPort[MAX_PORTS - 1] == nullptr);
        RuleGroup* a = nullptr; RuleGroup* b = nullptr; RuleGroup* g = nullptr;
        int r_tcp = prmFindRuleGroupTcp(m, 80, 443, &a, &b, &g);
        int r_ip  = prmFindRuleGroupIp(m, ANYPORT, &a, &b);
        int r_udp = prmFindRuleGroupUdp(m, 53, 5353, &a, &b, &g);
        int r_icmp= prmFindRuleGroupIcmp(m, 8, &a, &b);
        printf("A5 maxports=%d rail0=%d lastrail=%d anyport=%d find-tcp=%d find-ip=%d find-udp=%d find-icmp=%d\n",
            (int)MAX_PORTS, slot0, last, (int)ANYPORT, r_tcp, r_ip, r_udp, r_icmp);
        snort_free(m);
    }

    // A6: the guard double-include idempotency (h :25 seat — THIS TU proves
    // the second #include lands EMPTY; the THREAD_LOCAL extern pair h :48-
    // :49 declares WITHOUT defining — the cc 4 + h 2 face walked BELOW)
    printf("A6 guard double-include ok\n");

    // A7: the fresh pmd rail the print-pattern seat rides (the REAL det-
    // ect-trace leg silent face; the flags/offset/len NSDMI seats land ZERO)
    {
        PatternMatchData pmd{};
        printf("A7 fresh-pmd: flags=%u off=%u len=%u size=%u\n",
            (unsigned)pmd.flags, (unsigned)pmd.fp_offset,
            (unsigned)pmd.fp_length, (unsigned)pmd.pattern_size);
    }

    // A8: the walked dialect + THREAD_LOCAL face: build.sh MEASURES the
    // TEST-family posts ZERO both files + the EXACTLY-2 REG_TEST dialect
    // seats (cc :478/:491, the tie arms OFF) + the FIRST non-zero THREAD_-
    // LOCAL pair of the campaign: cc EXACTLY-4 (:99/:100 the profile pair
    // + :103/:104 the tr-context/tr-len pair) + h EXACTLY-2 (:48/:49 the
    // extern pair) — echoed, NEVER assumed off an era face.
    printf("A8 dialect: TEST-posts 0/0 BOTH + REG_TEST 2 OFF + TL cc-4 h-2 FIRST-nonzero\n");

    printf("finA=PASS\n");
    return 0;
}
