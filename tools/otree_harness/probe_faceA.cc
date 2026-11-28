// probe_faceA.cc (row 19b): the row-struct C-ABI + state-record + the
// option-hash TABLE-SIZING face (the allocate_option_hash_table/
// allocate_tree_hash_table seam) + the REAL-SDK ts seat face (THE drift
// carrier re-pinned through the swapped heads). Same direct-include seat
// as the DEC ladder (the seat statics + both table classes ride there);
// NEVER-executed family on the witness, executed closure on the 56 REAL
// legs. Deterministic: sizes/offsets/ordinals/tick-arithmetic ONLY; the
// host ABI + the pinned SDK + the pinned enum faces; ZERO pointers,
// ZERO clock reads.
#include "detection_options.cc"
#include <cstdio>

using namespace snort;

int main()
{
    // ---- the row key + ordinal face (the seat constants) ----
    printf("A1 key_size %lu ordinals %d %d %d %d\n",
        (unsigned long)sizeof(detection_option_key_t),
        (int)RULE_OPTION_TYPE_LEAF_NODE, (int)RULE_OPTION_TYPE_CONTENT,
        (int)RULE_OPTION_TYPE_FLOWBIT, (int)RULE_OPTION_TYPE_OTHER);

    // ---- the tree-node family sizes + node field offsets ----
    printf("A2 bud %lu node %lu root %lu\n",
        (unsigned long)sizeof(detection_option_tree_bud_t),
        (unsigned long)sizeof(detection_option_tree_node_t),
        (unsigned long)sizeof(detection_option_tree_root_t));
    printf("A3 node_offsets evaluate %lu option_data %lu state %lu is_relative %lu option_type %lu\n",
        (unsigned long)offsetof(detection_option_tree_node_t, evaluate),
        (unsigned long)offsetof(detection_option_tree_node_t, option_data),
        (unsigned long)offsetof(detection_option_tree_node_t, state),
        (unsigned long)offsetof(detection_option_tree_node_t, is_relative),
        (unsigned long)offsetof(detection_option_tree_node_t, option_type));

    // ---- the per-packet state record (the drift carrier lives HERE) ----
    printf("A4 node_state %lu eval_data %lu\n",
        (unsigned long)sizeof(dot_node_state_t),
        (unsigned long)sizeof(detection_option_eval_data_t));
    printf("A5 state_offsets result %lu ts_sec %lu ts_usec %lu ctx %lu rebuild %lu run %lu res %lu fbit %lu conts %lu context_num %lu run_num %lu\n",
        (unsigned long)offsetof(dot_node_state_t, result),
        (unsigned long)offsetof(dot_node_state_t, last_check.ts.tv_sec),
        (unsigned long)offsetof(dot_node_state_t, last_check.ts.tv_usec),
        (unsigned long)offsetof(dot_node_state_t, last_check.context_num),
        (unsigned long)offsetof(dot_node_state_t, last_check.rebuild_flag),
        (unsigned long)offsetof(dot_node_state_t, last_check.run_num),
        (unsigned long)offsetof(dot_node_state_t, last_check.result),
        (unsigned long)offsetof(dot_node_state_t, last_check.flowbit_failed),
        (unsigned long)offsetof(dot_node_state_t, conts),
        (unsigned long)offsetof(dot_node_state_t, context_num),
        (unsigned long)offsetof(dot_node_state_t, run_num));

    // ---- the OtnState record (alignas 64, the treenodes.h law) ----
    printf("A6 otn_state %lu align64 %d ordinals %d %d %d %d\n",
        (unsigned long)sizeof(OtnState), (int)(alignof(OtnState) == 64),
        (int)IpsOption::NO_MATCH, (int)IpsOption::MATCH,
        (int)IpsOption::NO_ALERT, (int)IpsOption::FAILED_BIT);
    dot_node_state_t st;
    st.update(7_ticks, true);
    st.update(5_ticks, false);
    printf("A7 state_ticks %lld %lld %lld checks %llu\n",
        (long long)st.elapsed.count(), (long long)st.elapsed_match.count(),
        (long long)st.elapsed_no_match.count(), (unsigned long long)st.checks);
    st.reset_profiling();
    printf("A8 reset_zero %d %d %d\n", (int)st.elapsed.count(),
        (int)st.checks, (int)st.elapsed_match.count());

    // ---- the option-hash TABLE-SIZING face (the allocate seams) ----
    printf("A9 hash_rows %d %d\n", HASH_RULE_OPTIONS, HASH_RULE_TREE);
    DetectionOptionHash* ht = allocate_option_hash_table();
    DetectionOptionTreeHash* tt = allocate_tree_hash_table();
    printf("A10 tables_empty %u %u full %d %d memcap %lu %lu\n",
        ht->get_num_nodes(), tt->get_num_nodes(), (int)ht->full(),
        (int)tt->full(), ht->get_memcap(), tt->get_memcap());
    delete ht;
    delete tt;

    // ---- the per-thread state ARRAY face (the ThreadConfig = 1 mirror
    // sizes the fresh node's state array — the FUNCTIONAL boot face) ----
    detection_option_tree_node_t node(RULE_OPTION_TYPE_OTHER, nullptr);
    printf("A11 state_array_zeroed %d %d\n", (int)(node.state[0].checks == 0),
        (int)(node.state[0].elapsed == CLOCK_ZERO));

    // ---- the REAL-SDK daemon header seat (the drift carrier face,
    // post-swap: the ts member EXISTS here) ----
    printf("A12 daq_hdr %lu ts_off %lu ts_size %lu\n",
        (unsigned long)sizeof(DAQ_PktHdr_t),
        (unsigned long)offsetof(DAQ_PktHdr_t, ts),
        (unsigned long)sizeof(((DAQ_PktHdr_t*)0)->ts));
    return 0;
}
