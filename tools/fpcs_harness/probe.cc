// probe.cc (row 19c): the DEC ladder for the instantiator/boot PAIR — the
// extern trio of the row (h :56-:58) REACHED THROUGH the real seats, + the
// REAL ground legs the ladder closes (the m-an-ag-e-r-s mpse-man-ag-e-r,
// det-e-c-ti-o-n fp-config / servi-ce-map / pc-r-m / fp-ut-ils / det-e-c-t-
// trace + the ta-r-g-e-t ba-s-e-d pr-o-t-o-c-o-l ref + u-t-i-l-s + ha-s-h
// homes). THE NINTH ZE-R-O-GA-TE CO-NTRO-L: ZE-R-O dialect posts (the
// walked 0/0 face) — the ladder rides the PLAIN posture ONLY. The 47 file-
// statics (incl the can-build decision seat cc :1532) are object-local and
// UNREACHABLE by name (the E9 twin law — NEVER mirrored): the honest face
// is their DEFINED-in-object nm seats + the SAME decision table RE-RIDDEN
// leg-by-leg through the REAL parallel_compiles + set_search_method seats.
// The get-pattern-info leg (cc :1681) is the row's RICHEST deterministic
// face: the K ladder (hex/txt windows + the isprint dot map + the user/-
// negated opts legs on a REAL Patter-n-Mat-c-h-Dat-a from the FRESH head).
// The create extern rides its ZE-R-O-rule early return (the mirror rule-
// count 0 -> the sopg-shape new seat through the REAL servi-ce-map leg: six
// slots) + the delete extern walks EVERY owned-pointer seat EMPTY over the
// ONE witness-shape Snor-tConf-i-g (the CITED shape-init deviation) incl
// the dangling-retention face at the sopg seat (free NEVER nulls — the
// measured C face, echo-only). Eval-order law: every side-effecting call
// is stored into a LOCAL before its printf (the trunc face), deterministic.
// NO fork legs (ZERO exit-0 printers on the reachable face — ZERO 'X '
// receipts). NO stderr wall rides HERE. The hyperscan block NEVER compiles
// in (HAVE_HYPERSCAN OFF, the config seat face). Determinism: ZERO wall-
// clock values, ZERO heap-pointer values, ZERO randomness in the vectors.
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <string>

#include "detection/fp_create.h"
#include "pattern_match_data.h"
#include "framework/mpse.h"
#include "detection/fp_config.h"
#include "main/snort_config.h"
#include "managers/mpse_manager.h"
#include "detection/service_map.h"
#include "detection/pcrm.h"
#include "utils/util.h"

using namespace snort;   // the row's OWN dialect seat (cc :64 the same using)

static int w_start_hits = 0;
static void w_start() { ++w_start_hits; printf("W start-hook fired hits=%d\n", w_start_hits); }

// the get-pattern-info format ladder (the row's OWN extern body, cc :1681)
static void gpi(const char* tag, const char* pat, unsigned psz,
                unsigned fpo, unsigned fpl, unsigned flags)
{
    PatternMatchData pmd;
    pmd.pattern_buf = pat;
    pmd.pattern_size = psz;
    pmd.fp_offset = static_cast<uint16_t>(fpo);
    pmd.fp_length = static_cast<uint16_t>(fpl);
    pmd.flags = static_cast<uint16_t>(flags);
    std::string hex, txt, opts;
    get_pattern_info(&pmd, hex, txt, opts);
    printf("K %s hex=[%s] txt=[%s] opts=[%s]\n", tag, hex.c_str(), txt.c_str(), opts.c_str());
}

int main()
{
    printf("Q row19c-dec-ladder\n");

    // ---- D1 the delete extern's null-sc ELSE seat (cc :1658-:1660) ----
    fpDeleteFastPacketDetection(nullptr);
    printf("D1 delete-null returned (the cc :1659 ELSE)\n");

    SnortConfig sc;                       // the CITED witness shape ctor
    // ---- D2 the create extern's ZE-R-O-rule ladder: the get-count mirror
    // 0 -> the sopg-shape new seat (REAL six slots) + the early return ----
    int rc = fpCreateFastPacketDetection(&sc);
    printf("D2 rc=%d sopg=%d srv=%d cli=%d\n", rc, sc.sopgTable ? 1 : 0,
        sc.sopgTable ? (int)sc.sopgTable->to_srv.size() : -1,
        sc.sopgTable ? (int)sc.sopgTable->to_cli.size() : -1);

    // ---- D3 the delete extern over the shape record: every owned seat
    // EMPTY; the sopg seat keeps its (freed) POINTER — the measured cc
    // :1671 free-without-null face (pointer VALUE NEVER printed) ----
    fpDeleteFastPacketDetection(&sc);
    printf("D3 delete-shape: sopg-retained=%d prm-null=%d otn-tables=%d\n",
        sc.sopgTable ? 1 : 0,
        (sc.prmIpRTNX == nullptr && sc.prmTcpRTNX == nullptr &&
         sc.prmUdpRTNX == nullptr && sc.prmIcmpRTNX == nullptr) ? 1 : 0,
        (sc.detection_option_hash_table == nullptr) ? 1 : 0);

    // ---- the K ladder: get-pattern-info format legs (the row's REAL body) ----
    gpi("empty", "", 0, 0, 0, 0);
    gpi("abc", "abc", 3, 0, 3, 0);
    gpi("window", "abcd", 4, 1, 2, 0);                    // the slice window
    gpi("nonprint", "a\x01" "b\x7f" "c", 5, 0, 5, 0);     // the isprint dot
    unsigned fpf = PatternMatchData::FAST_PAT;
    gpi("user", "xy", 2, 0, 2, fpf);
    gpi("neg", "xy", 2, 0, 2, static_cast<unsigned>(PatternMatchData::NEGATED));
    gpi("both", "xy", 2, 0, 2, fpf | PatternMatchData::NEGATED);

    // ---- K6/K7 the set-max truncation ladder (the REAL detection/fp-config
    // .cc leg; the eval-order law: the trunc read rides AFTER the three
    // set-max calls — stored in LOCALS before the printf) ----
    {
        FastPatternConfig fp;                 // the REAL ctor (fake registry)
        unsigned a = fp.set_max(3);           // under-limit
        fp.set_max_pattern_len(4);
        unsigned b = fp.set_max(9);           // truncated to 4
        unsigned c = fp.set_max(4);           // exact edge
        int trunc = fp.get_num_patterns_truncated();
        fp.set_max_pattern_len(0);
        unsigned d = fp.set_max(99999);       // the no-limit rail
        printf("K6 max: %u %u %u trunc=%d nolimit=%u\n", a, b, c, trunc, d);
    }

    // ---- D4 the method seats through the fake engine registry (REAL legs):
    // the ctor lands the default engine + the switch + the MISS FALSE arm ----
    {
        FastPatternConfig fp;
        const char* m0 = fp.get_search_method();
        bool ok_bc = fp.set_search_method("bc");
        bool bad = fp.set_search_method("zznope");
        const char* m1 = fp.get_search_method();
        int rx = MpseManager::is_regex_capable(fp.get_search_api()) ? 1 : 0;
        int mt = MpseManager::parallel_compiles(fp.get_search_api()) ? 1 : 0;
        printf("D4 method %s->%s ok-bc=%d miss=%d regex=%d mtbld=%d\n",
            m0, m1, ok_bc ? 1 : 0, bad ? 1 : 0, rx, mt);
    }

    // ---- D5 the can-build decision table RE-RIDDEN leg-by-leg (the two
    // REAL legs the file-static body ANDs; the static ITSELF NEVER rides —
    // the DEFINED-in-object seat is pinned by the build.sh nm arm) ----
    {
        MpseApi api_mt, api_no;
        memset(&api_mt, 0, sizeof(api_mt)); memset(&api_no, 0, sizeof(api_no));
        api_mt.flags = MPSE_MTBLD;
        api_no.flags = MPSE_BASE;
        printf("D5 pc-mt=%d pc-base=%d (the parallel-compiles seats, REAL leg)\n",
            MpseManager::parallel_compiles(&api_mt) ? 1 : 0,
            MpseManager::parallel_compiles(&api_no) ? 1 : 0);
    }

    // ---- D6 the start-hook seat (the REAL m-p-s-e manager start call the
    // boot ladder rides; the probe supplies its OWN api — deterministic) ----
    {
        MpseApi api; memset(&api, 0, sizeof(api));
        api.start = w_start;
        MpseManager::start_search_engine(&api);
        printf("D6 start-hits=%d (the real start seat)\n", w_start_hits);
    }

    // ---- D7 the servi-ce-map home (the REAL det-e-c-ti-o-n leg): the
    // new/free round trip through the REAL GHash home + both nullptr arms ----
    {
        srmm_table_t* t = ServiceMapNew();
        int ok = (t != nullptr) && (t->to_srv != nullptr) && (t->to_cli != nullptr);
        ServiceMapFree(t);
        ServiceMapFree(nullptr);
        sopg_table_t sg(7);                       // the ctor resize rail face
        printf("D7 svc-map=%d free-arm-survived sopg7=%d:%d\n",
            ok, (int)sg.to_srv.size(), (int)sg.to_cli.size());
    }

    // ---- D8 the p-c-r-m home (the REAL leg) + the cold-map lookup legs
    // the row's InitRuleMap family drives at boot: ZERO group faces ----
    {
        PORT_RULE_MAP* m = prmNewMap();
        int zeroed = 1;
        for (int i = 0; i < snort::MAX_PORTS; ++i)
            zeroed &= (m->prmSrcPort[i] == nullptr) && (m->prmDstPort[i] == nullptr);
        zeroed &= (m->prmGeneric == nullptr) && (m->prmNumDstRules == 0) && (m->prmNumSrcRules == 0);
        RuleGroup* a = nullptr; RuleGroup* b = nullptr; RuleGroup* g = nullptr;
        int r1 = prmFindRuleGroupTcp(m, 443, 80, &a, &b, &g);
        int r2 = prmFindRuleGroupIp(m, 9, &a, &b);
        snort_free(m);
        printf("D8 cold-map zeros=%d find-tcp=%d find-ip=%d ports=%d\n",
            zeroed, r1, r2, snort::MAX_PORTS);
    }

    // ---- cited NF walls (NEVER fired — the census faces ride witness+nm) ----
    printf("NF the full boot wall (rulebook + compile counting + ParseError arithmetic) NEVER fires (ZERO rules ride)\n");
    printf("NF the hyperscan serialize/deserialize block NEVER compiles in (HAVE_HYPERSCAN OFF, the config seat face)\n");
    printf("NF print-nfp-info + the warn-rule ParseWarning wall NEVER fires (no OTN rides)\n");
    printf("NF the trace print family NEVER fires (detection-trace nullptr, the witness seat)\n");
    printf("NF the port-object finalize/iterate/dup walls NEVER fire (ZERO port groups ride)\n");

    printf("fin=PASS\n");
    return 0;
}
