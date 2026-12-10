//! profiler/ rows: 130 = profiler_nodes (the profiler node tree: ProfilerNode + ProfilerNodeMap).
//!              131 = profiler_tree_builder (the profiler tree builder: ProfilerBuilder + Entry).
//!              132 = rule_profiler_defs (the rule profiler definitions: OutType + RuleProfilerConfig + RuleContext + RulePause).
pub mod profiler_nodes;
pub mod profiler_tree_builder;  // row 131 — profiler/profiler_tree_builder.h (77 L), md5 b70f0b5cd9c943d6bc159554e8aac28e
pub mod rule_profiler_defs;     // row 132 — profiler/rule_profiler_defs.h (122 L), md5 0695c0f0fe21b962d5b2e8f4b572ffe6
pub mod rule_profiler;           // row 133 — profiler/rule_profiler.h (116 L), md5 bc60819c3a471842533dc1ae9a72f837
pub mod profiler_stats_table;   // row 134 — profiler/profiler_stats_table.h (98 L), md5 b444b95417f049464b1bcbf2d38f3958
pub mod json_view;             // row 135 — profiler/json_view.h (33 L), md5 94eca3dbce66aa3fb810c55035b0a126
pub mod profiler_module;       // row 136 — profiler/profiler_module.h (43 L), md5 ef5ba49f09472b09e30061aeef1e4fa7
pub mod profiler_impl;         // row 137 — profiler/profiler_impl.h (62 L), md5 eda260688a404cc2c9d242c2fffb2964
pub mod profiler_printer;      // row 138 — profiler/profiler_printer.h (186 L), md5 05f333a4479e735fbd724cbb386f5c65
pub mod table_view;            // row 139 — profiler/table_view.h (33 L), md5 0da71925c0a9936bc21f93a5f8fa0e37
pub mod memory_context;        // row 140 — profiler/memory_context.h (33 L), md5 c2a63cec0262ff36382d92dc73bc8096
pub mod memory_profiler_active_context; // row 141 — profiler/memory_profiler_active_context.h (39 L), md5 2f02b3c5d2b5df5007f0fd458bcb8987
pub mod time_profiler;            // row 142 — profiler/time_profiler.h (31 L), md5 3a652c8a3619efd6142301cf4e41aa0f
pub mod memory_defs;              // row 143 — profiler/memory_defs.h (111 L), md5 4ee6bf7baedad60a686048bb94efd983
pub mod memory_profiler_defs;     // row 144 — profiler/memory_profiler_defs.h (72 L), md5 0b66567d2118f7e39bf03fbd27c57fa3
pub mod memory_profiler;        // row 145 — profiler/memory_profiler.h (29 L), md5 5c4987a57b7b4086890a858906961258
pub mod time_profiler_defs;     // row 146 — profiler/time_profiler_defs.h (168 L), md5 689345258eb372e4bc90991513cfcc8d
pub mod profiler_defs;       // row 147 — profiler/profiler_defs.h (176 L), md5 40df2bc88451b0fd905414c95b8d831c
pub mod active_context;      // row 148 — profiler/active_context.h (66 L), md5 2ce132b293147d97d8e9dbff93535e60
pub mod profiler;
