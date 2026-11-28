// probe.cc (row 19b): the DEC ladder over the REAL row bodies. The row TU
// rides the DIRECT-INCLUDE seat (the file-static ladder faces: the
// was_evaluated/set_was_evaluated pair :296 + :785, the tree hash/
// compare pair :142 + :175, the allocate seams :251 + :256, the
// skip_on_retry face :429, the otn-stats pair :673 + :717, the free seat
// :756 ride there — the include-trick the row family licenses, NEVER a
// mirror). THE UNIT_TEST dialect rides this TU (the single static
// UNIT_TEST helper at :785 + the six [runtime-built tag] TEST_CASE registrars
// close the AutoReg legs through the main-LESS impl-only RUNNER .o, the
// cases NEVER run here — the plg probe law). The 56 REAL ground legs
// carry the executed closure (the packet.cc reset home + the
// detect_trace/debug_log homes + the xhash/hash_key_operations/
// primetable ladders + the policy seats); the witness rides ONLY the
// never-executed out-of-TU family. Deterministic: fixed pseudo-pointer
// option data (values NEVER printed), literal-only ts bumps, ZERO
// wall-clock reads.
#include "detection_options.cc"
#include <cstdio>
#include <unordered_map>

using namespace snort;

int main()
{
    SnortConfig* sc = const_cast<SnortConfig*>(SnortConfig::get_conf());

    // ---- the was_evaluated/set ladder (REAL bodies :296 + :785) ----
    Packet p;
    detection_option_tree_node_t node(RULE_OPTION_TYPE_OTHER, nullptr);
    dot_node_state_t st;
    uint64_t cnum = 0;
    set_was_evaluated(node, &p, st, cnum);
    printf("C1 set_eval ctx2 %d %llu\n",
        (int)was_evaluated(&node, st, cnum, &p), (unsigned long long)cnum);
    node.is_relative = 1;
    printf("C2 relative %d\n", (int)was_evaluated(&node, st, cnum, &p));
    node.is_relative = 0;
    const_cast<DAQ_PktHdr_t*>(p.pkth)->ts.tv_sec += 1;
    printf("C3 ts_diff %d\n", (int)was_evaluated(&node, st, cnum, &p));
    const_cast<DAQ_PktHdr_t*>(p.pkth)->ts.tv_sec -= 1;
    st.last_check.run_num += 1;
    printf("C4 run_diff %d\n", (int)was_evaluated(&node, st, cnum, &p));
    st.last_check.context_num += 7;
    printf("C5 ctx_diff %d\n", (int)was_evaluated(&node, st, cnum, &p));
    set_was_evaluated(node, &p, st, cnum);
    p.packet_flags ^= PKT_REBUILT_STREAM;
    printf("C6 rebuild_diff %d\n", (int)was_evaluated(&node, st, cnum, &p));
    p.packet_flags |= PKT_ALLOW_MULTIPLE_DETECT;
    set_was_evaluated(node, &p, st, cnum);
    printf("C7 multi_detect %d\n", (int)was_evaluated(&node, st, cnum, &p));
    p.packet_flags &= ~PKT_ALLOW_MULTIPLE_DETECT;
    set_was_evaluated(node, &p, st, cnum);
    st.last_check.flowbit_failed = 1;
    printf("C8 flowbit_failed %d\n", (int)was_evaluated(&node, st, cnum, &p));

    // ---- the tree hash/compare ladder (fixed pseudo-pointers) ----
    auto* a = new detection_option_tree_node_t(RULE_OPTION_TYPE_CONTENT, (void*)0x2A10);
    auto* b = new detection_option_tree_node_t(RULE_OPTION_TYPE_FLOWBIT, (void*)0x2B20);
    auto* c = new detection_option_tree_node_t(RULE_OPTION_TYPE_OTHER, (void*)0x2C30);
    auto* root = new detection_option_tree_node_t(RULE_OPTION_TYPE_LEAF_NODE, (void*)0x1000);
    root->num_children = 3;
    root->children = (detection_option_tree_node_t**)snort_calloc(3, sizeof(detection_option_tree_node_t*));
    root->children[0] = a; root->children[1] = b; root->children[2] = c;
    printf("C9 hash_leaf %u\n", detection_option_tree_hash(a));
    printf("C10 hash_root %u\n", detection_option_tree_hash(root));
    auto* twin = new detection_option_tree_node_t(RULE_OPTION_TYPE_LEAF_NODE, (void*)0x1000);
    twin->num_children = 3;
    twin->children = (detection_option_tree_node_t**)snort_calloc(3, sizeof(detection_option_tree_node_t*));
    twin->children[0] = new detection_option_tree_node_t(RULE_OPTION_TYPE_CONTENT, (void*)0x2A10);
    twin->children[1] = new detection_option_tree_node_t(RULE_OPTION_TYPE_FLOWBIT, (void*)0x2B20);
    twin->children[2] = new detection_option_tree_node_t(RULE_OPTION_TYPE_OTHER, (void*)0x2C30);
    printf("C11 hash_twin_eq %u %d\n", detection_option_tree_hash(twin),
        (int)detection_option_tree_compare(root, twin));
    ((detection_option_tree_node_t*)twin->children[1])->option_data = (void*)0x2B21;
    printf("C12 differ_child %d\n", (int)detection_option_tree_compare(root, twin));
    delete twin;
    delete root;

    // ---- the add_detection_option seam (REAL xhash legs; reuse faces) ----
    MockIpsOptRead opt1("probe_opt1");
    MockIpsOptRead opt2("probe_opt1");
    MockIpsOptRead opt3("probe_opt2");
    void* r1 = add_detection_option(sc, RULE_OPTION_TYPE_OTHER, &opt1);
    void* r2 = add_detection_option(sc, RULE_OPTION_TYPE_OTHER, &opt2);
    void* r3 = add_detection_option(sc, RULE_OPTION_TYPE_CONTENT, &opt3);
    printf("C13 add_absent_reuse %d %d\n", (int)(r1 == nullptr), (int)(r2 == (void*)&opt1));
    printf("C14 type_distinct_nodes3 %d %u\n", (int)(r3 == nullptr),
        sc->detection_option_hash_table->get_num_nodes());

    // ---- the allocate seams (REAL ctor faces through the seat statics) ----
    DetectionOptionHash* ht = allocate_option_hash_table();
    DetectionOptionTreeHash* tt = allocate_tree_hash_table();
    printf("C15 tables_empty_full %u %u %d %d\n", ht->get_num_nodes(),
        tt->get_num_nodes(), (int)ht->full(), (int)tt->full());
    delete ht;
    delete tt;

    // ---- the add_detection_option_tree seam (REAL tree-hash insert) ----
    auto* ln = new detection_option_tree_node_t(RULE_OPTION_TYPE_LEAF_NODE, (void*)0x8001);
    void* t1 = add_detection_option_tree(sc, ln);
    void* t2 = add_detection_option_tree(sc, ln);
    printf("C16 tree_add_reuse %d %d\n", (int)(t1 == nullptr), (int)(t2 == ln));
    printf("C17 tree_nodes_keylen %u %u\n",
        sc->detection_option_tree_hash_table->get_num_nodes(),
        (unsigned)sizeof(detection_option_key_t));

    // ---- the skip_on_retry face (:429, REAL body arms) ----
    detection_option_tree_node_t kid(RULE_OPTION_TYPE_OTHER, nullptr);
    dot_node_state_t kst;
    int res = 0;
    kid.num_children = 2;
    detection_option_tree_node_t leaf(RULE_OPTION_TYPE_LEAF_NODE, nullptr);
    printf("C18 skip_leaf %d\n", (int)skip_on_retry(&node, &leaf, &kst, 1, res));
    kst.result = 2;
    printf("C19 skip_all_subopts %d\n", (int)skip_on_retry(&node, &kid, &kst, 1, res));
    kst.result = 0;
    kid.option_type = RULE_OPTION_TYPE_FLOWBIT; kid.is_relative = 0;
    // the dtor children-loop NEVER rides a null array (the gate cases
    // always pair num_children with the calloc'd children — the seat
    // law; the probe resets the ordinal so the exit dtor dies clean)
    kid.num_children = 0;
    printf("C20 skip_not_content %d res0 %d\n",
        (int)skip_on_retry(&node, &kid, &kst, 1, res), res);

    // ---- the otn-stats pair (:673 + :717 through the seat; the gate
    // case at :1244 rides THIS pair — the REAL ladder) ----
    OptTreeNode otn;
    otn.state = new OtnState[1]();
    auto* l2 = new detection_option_tree_node_t(RULE_OPTION_TYPE_LEAF_NODE, &otn);
    l2->state[0].elapsed = TO_DURATION(l2->state[0].elapsed, 111);
    l2->state[0].checks = 1;
    l2->state[0].latency_timeouts = 2;
    auto* m2 = new detection_option_tree_node_t(RULE_OPTION_TYPE_OTHER, nullptr);
    m2->state[0].elapsed = TO_DURATION(m2->state[0].elapsed, 222);
    m2->state[0].checks = 1;
    m2->num_children = 1;
    m2->children = (detection_option_tree_node_t**)snort_calloc(1, sizeof(detection_option_tree_node_t*));
    m2->children[0] = l2;
    auto* r2n = new detection_option_tree_node_t(RULE_OPTION_TYPE_OTHER, nullptr);
    r2n->state[0].elapsed = TO_DURATION(r2n->state[0].elapsed, 333);
    r2n->state[0].checks = 1;
    r2n->num_children = 1;
    r2n->children = (detection_option_tree_node_t**)snort_calloc(1, sizeof(detection_option_tree_node_t*));
    r2n->children[0] = m2;
    std::unordered_map<SigInfo*, OtnState> entries;
    detection_option_node_update_otn_stats(r2n, nullptr, 0, entries);
    printf("C21 stats_total checks %llu timeouts %d\n",
        (unsigned long long)entries[&otn.sigInfo].checks,
        (int)entries[&otn.sigInfo].latency_timeouts);
    detection_option_node_reset_otn_stats(r2n, 0);
    printf("C22 reset_zero %d %d\n", (int)r2n->state[0].checks,
        (int)otn.state[0].checks);
    delete r2n;
    delete[] otn.state;
    otn.state = nullptr;

    // ---- the free-seat face (free_detection_option_root, :756) ----
    auto* froot = new detection_option_tree_root_t();
    void* rp = froot;
    free_detection_option_root(&rp);
    printf("C23 root_freed %d\n", (int)(rp == nullptr));
    free_detection_option_root(nullptr);
    printf("C24 null_safe 1\n");
    return 0;
}
