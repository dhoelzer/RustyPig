//! Row 89 opens the `normalize/` sub-chapter.
pub mod norm_stats;
pub mod normalize;

pub mod norm_module; // row 1051 — network_inspectors/normalize/norm_module.h (65 L)
pub mod norm_module_impls; // Phase 3 unit 14 — norm_module.cc pure-config subset (cc :33-:346)

pub mod norm; // row 1057 — network_inspectors/normalize/norm.h (93 L)
pub mod normalize_impls; // Phase 3 unit 15 — normalize.cc pure-config subset (cc :38-:274)
pub mod normalize_stubs;
