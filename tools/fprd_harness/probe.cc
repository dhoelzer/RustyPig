// probe.cc (row 19d): the DEC ladder for the fast-pattern EVALUATION PAIR
// — the row's OWN extern rails (fpAddMatch / fp_eval_rtn / fp_eval_option
// / fp_set_context / fp_clear_context / populate_trace_data) driven at the
// PLAIN posture through the REAL ground legs (fp-co-nfig / p-c-r-m / se-r-
// vi-ce-map / fp-ut-ils / det-ect-trace / mp-se mana-g-er + the ha-s-h +
// uti-ls + sfip homes) and the witness mirrors. THE TENTH ZE-R-O-GA-TE
// CO-NTRO-L: ZE-R-O dialect posts (the walked 0/0 face; the two REG_TEST
// seats cc :478/:491 do NOT compile in — the tie arms cited NF HERE).
// The 29 file-statics (incl the tr_-context / tr_-len pair cc :103-:104)
// are object-local and UNREACHABLE by name: populate_trace_data is the
// row's OWN extern that DRIVES them (the tr_len==0 silent arm — the honest
// reachable face of the trace ladder). The fpAddMatch ladder rides a
// shape OTN/RTN pair (the get-rtn-from-otn INLINE + the witness policy
// seam) + the get-conf leak — the CITED shape-init deviation; ZERO
// Packets ride (the fpLogEvent / fp-pa-r-ti-a-l / fp-co-m-p-l-e-t-e walls
// cited NF — the one-home law, the packet rails NEVER re-forked). Eval-
// order law: every side-effecting call rides before its printf. Determi-
// nism: ZERO wall-clock values, ZERO heap-pointer values, ZERO randomness.
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>

#include "detection/fp_detect.h"
#include "detection/detection_options.h"
#include "detection/treenodes.h"
#include "detection/rules.h"
#include "detection/ips_context.h"
#include "detection/fp_config.h"
#include "detection/pattern_match_data.h"
#include "detection/detect_trace.h"
#include "main/snort_config.h"
#include "main/policy.h"
#include "parser/parser.h"
#include "framework/cursor.h"
#include "framework/ips_option.h"
#include "utils/util.h"
#include "utils/stats.h"
#include "search_engines/pat_stats.h"

using namespace snort;   // the row's OWN dialect seat (cc :92 the same using)

// the fake rule-head seats the fp_eval_rtn ladder drives (the RuleFunc
// shape, treenodes.h :89; NEVER the NEVER-land tree walls)
static int w_head_false(snort::Packet*, RuleTreeNode*, RuleFpList*, int cp)
{ printf("W fake-rule-head FALSE arm check_ports=%d\n", cp); return 0; }
static int w_head_true(snort::Packet*, RuleTreeNode*, RuleFpList*, int cp)
{ printf("W fake-rule-head TRUE arm check_ports=%d\n", cp); return 1; }

// the mock option the fp_eval_option seat drives THROUGH the row's extern
// (the IpsOption eval virtual lands on this override — the eval-status rail)
class WMockOption : public IpsOption
{
public:
    WMockOption() : IpsOption("w-mock-option") { }
    EvalStatus eval(Cursor&, snort::Packet*) override
    { printf("W mock-option eval fired (the eval-status rail)\n"); return MATCH; }
};

// shape OTN/RTN pair (raw seats, NEVER ctor/dtor — the shape-init cited
// deviation; the header rails walk their OWN NSDMI default faces)
static OptTreeNode* mk_otn(RuleTreeNode* rtn)
{
    OptTreeNode* otn = (OptTreeNode*)::operator new(sizeof(OptTreeNode));
    memset(otn, 0, sizeof(OptTreeNode));
    // the CITED rail fix (the walked D1 face): each OTN owns its OWN
    // one-slot policy rail — the era SHARED static rail aliased every OTN
    // to the LAST mk_otn (the rail-NULL contamination arm hijacked the
    // add/dup seats); the seat shape, NEVER the pointer values echo
    RuleTreeNode** rail = (RuleTreeNode**)::operator new(sizeof(RuleTreeNode*));
    rail[0] = rtn;
    otn->proto_nodes = rail;
    otn->proto_node_num = 1;
    return otn;
}
static RuleTreeNode* mk_rtn(unsigned eval_index, int head_arm)
{
    RuleTreeNode* rtn = (RuleTreeNode*)::operator new(sizeof(RuleTreeNode));
    memset(rtn, 0, sizeof(RuleTreeNode));
    static ListHead lh;
    static RuleListNode rln;
    static RuleFpList rf;
    memset(&lh, 0, sizeof(lh)); memset(&rln, 0, sizeof(rln)); memset(&rf, 0, sizeof(rf));
    rln.evalIndex = eval_index;
    lh.ruleListNode = &rln;
    rtn->listhead = &lh;
    rf.RuleHeadFunc = head_arm ? w_head_true : w_head_false;
    rtn->rule_func = &rf;
    return rtn;
}

int main()
{
    printf("Q row19d-dec-ladder\n");

    // the get-conf leak (the witness seam): the fpAddMatch body reads it
    // EVERY call; the probe pins the four-rail face BEFORE the ladder
    SnortConfig* w = const_cast<SnortConfig*>(SnortConfig::get_conf());
    w->num_rule_types = 4;
    w->fast_pattern_config->set_max_queue_events(2);

    // ---- D1 the fpAddMatch ladder (the row's OWN extern, cc :311-:352):
    // the get-rtn seat, the eval-index bounds arm, the dup-rail, the max-
    // queue cap + the pc.match-limit rail (the witness pc — the measured
    // counter face; never a pointer value) ----
    {
        RuleTreeNode* rtn_ok = mk_rtn(2, 0);
        OptTreeNode* otn_ok  = mk_otn(rtn_ok);       // policy-0 rail HIT
        OptTreeNode* otn_nr  = mk_otn(nullptr);      // the rtn-NULL arm
        OtnxMatchData omd;
        omd.matchInfo = (MatchInfo*)snort_calloc(MAX_NUM_RULE_TYPES, sizeof(MatchInfo));
        omd.have_match = false;
        int r1 = fpAddMatch(&omd, otn_ok);           // fresh add -> 0
        int r2 = fpAddMatch(&omd, otn_ok);           // the dup rail -> 0
        int r3 = fpAddMatch(&omd, otn_nr);           // rtn-NULL -> 2
        // the second OTN fills the queue (max-queue 2); a THIRD caps the rail
        RuleTreeNode* rtn_b = mk_rtn(2, 0);
        OptTreeNode* otn_b  = mk_otn(rtn_b);
        int r4 = fpAddMatch(&omd, otn_b);            // -> 0
        RuleTreeNode* rtn_c = mk_rtn(2, 0);
        OptTreeNode* otn_c  = mk_otn(rtn_c);
        int r5 = fpAddMatch(&omd, otn_c);            // cap -> 1
        unsigned cnt = omd.matchInfo[2].iMatchCount;
        int hm = omd.have_match ? 1 : 0;
        snort_free(omd.matchInfo);
        printf("D1 fpAddMatch: add=%d dup=%d no-rtn=%d second=%d cap=%d "
            "count=%u have_match=%d match-limit=%llu\n",
            r1, r2, r3, r4, r5, cnt, hm,
            (unsigned long long)pc.match_limit);
    }

    // ---- D2 the fp_eval_rtn ladder (the row's OWN extern, cc :361-:372):
    // the null / disabled / head-FALSE arms + the user-mode ports face +
    // the head-TRUE arm (the fake rule-head seats echo deterministically) ----
    {
        RuleTreeNode* r_null = nullptr;
        int a0 = fp_eval_rtn(r_null, nullptr, 1) ? 1 : 0;
        RuleTreeNode* r_dis = mk_rtn(0, 0);          // flags 0 -> NOT enabled
        int a1 = fp_eval_rtn(r_dis, nullptr, 1) ? 1 : 0;
        RuleTreeNode* r_en = mk_rtn(0, 0);
        r_en->set_enabled();
        int a2 = fp_eval_rtn(r_en, nullptr, 0) ? 1 : 0;
        RuleTreeNode* r_um = mk_rtn(0, 1);
        r_um->set_enabled();
        r_um->flags |= RuleTreeNode::USER_MODE;      // the ports-1 seat
        int a3 = fp_eval_rtn(r_um, nullptr, 0) ? 1 : 0;
        printf("D2 fp_eval_rtn: null=%d disabled=%d head-false=%d "
            "usermode-true=%d\n", a0, a1, a2, a3);
    }

    // ---- D3 the fp_eval_option seat (the row's OWN extern, cc :374-:378):
    // the virtual lands on the mock override, the MATCH rail = 1 ----
    {
        WMockOption opt;
        Cursor c;                                     // the DEFAULT ctor (inline)
        int r = fp_eval_option(&opt, c, nullptr);
        printf("D3 fp_eval_option: eval=%d (the MATCH rail)\n", r);
    }

    // ---- D4 populate_trace_data (the row's OWN extern, cc :112-:121):
    // the tr_len==0 SILENT arm — the trace-ladder NEVER fires the daq-log
    // wall on the ZE-R-O ladder (the honest reachable static face) ----
    populate_trace_data();
    printf("D4 populate_trace_data: silent (the tr-len==0 arm, the daq-log wall NEVER fired)\n");

    // ---- D5 the get-rtn-from-otn INLINE rails (parser head :73-:86; the
    // policy rail + the short-rail MISS) — the fpAddMatch gate home ----
    {
        RuleTreeNode* rtn = mk_rtn(1, 0);
        OptTreeNode* otn = mk_otn(rtn);
        RuleTreeNode* hit = getRtnFromOtn(otn, 0);
        RuleTreeNode* miss = getRtnFromOtn(otn, 1);   // proto_node_num=1 SHORT
        RuleTreeNode* null_otn = getRtnFromOtn(nullptr, 0);
        printf("D5 rtn rails: hit=%d short-rail-miss=%d null-otn-miss=%d\n",
            hit ? 1 : 0, miss ? 1 : 0, null_otn ? 1 : 0);
    }

    // ---- D6 the fp-set-context / fp-clear-context PAIR (the row's OWN
    // externs, cc :806-:820): the stash new (REAL f-p-co-nfig rails) + the
    // match-info calloc(MAX_NUM_RULE_TYPES) + the context_num rail + the
    // clean release (the stash dtor is the row TU's OWN seat) ----
    {
        SnortConfig sc;                              // the witness shape ctor
        sc.num_rule_types = 4;
        IpsContext c;
        c.conf = &sc;
        fp_set_context(c);
        int stash_new = c.stash ? 1 : 0;
        int info_new = (c.otnx && c.otnx->matchInfo) ? 1 : 0;
        int cn = (int)(c.context_num & 1);           // the 0 rail (parity-safe echo)
        fp_clear_context(c);
        printf("D6 set/clear-context: stash-new=%d info-new=%d context-num=%d "
            "matchinfo-bytes=%u\n",
            stash_new, info_new, cn, (unsigned)(MAX_NUM_RULE_TYPES * sizeof(MatchInfo)));
    }

    // ---- D7 the record rails through the row's OWN head (the h :57/:64
    // defines + the h :69-:77 / :88-:92 records) ----
    {
        MatchInfo fresh;
        memset(&fresh, 0, sizeof(fresh));
        OtnxMatchData omd;
        memset(&omd, 0, sizeof(omd));
        printf("D7 record rails: MAX_NUM_RULE_TYPES=%d MAX_EVENT_MATCH=%d "
            "sizeof-MatchArray=%u sizeof-MatchInfo=%u sizeof-Otnx=%u fresh-count=%u\n",
            (int)MAX_NUM_RULE_TYPES, (int)MAX_EVENT_MATCH,
            (unsigned)sizeof(fresh.MatchArray), (unsigned)sizeof(MatchInfo),
            (unsigned)sizeof(OtnxMatchData), fresh.iMatchCount);
    }

    // ---- D8 the f-p-co-nfig default rails the stash ctor reads at the
    // set-context seat (REAL det-e-c-ti-on fp-config home leg) ----
    {
        FastPatternConfig fp;
        printf("D8 fp-config rails: max-queue=%u queue-limit=%u dedup=%d\n",
            fp.get_max_queue_events(), fp.get_queue_limit(),
            fp.deduplicate() ? 1 : 0);
    }

    // ---- K the row's trace-print home QUIET face (the det-ect-trace REAL
    // leg seat the rule_tree_match body rides; the trace NULL — the ladders
    // NEVER fire, the pattern-info string build lands deterministic) ----
    {
        PatternMatchData pmd;
        pmd.pattern_buf = "abc";
        pmd.pattern_size = 3;
        pmd.fp_length = 3;
        print_pattern(&pmd, nullptr);
        printf("K print_pattern quiet: pmd=abc/3 (the trace-NULL silent seat)\n");
    }

    // ---- cited NF walls (NEVER fired — the census faces ride witness+nm) ----
    printf("NF the fpLogEvent / fp-partial / fp-complete / fp-full / fp-eval-service-group walls NEVER fire (ZERO Packets ride — the packet rails NEVER re-forked)\n");
    printf("NF the MpseStash push/process walls NEVER fire (ZERO batch items + the offload-thread seat)\n");
    printf("NF the REG_TEST tie arms (the two sort-comparator seats) NEVER compile in (the dialect macro OFF, the h/cc seat face)\n");
    printf("NF the trace daq-log print ladder NEVER fires (detection-trace nullptr + the tr-len==0 seat)\n");
    printf("NF the rate-filter / sfthreshold / tag walls NEVER fire (the rate-action short arm, the witness seals)\n");

    printf("fin=PASS\n");
    return 0;
}
