//! Port map of snort3 src/utils/.

pub mod util_cstring;
pub mod util;
pub mod util_net;
pub mod util_unfold;
pub mod bits;
pub mod cfmt;
pub mod sflsq;
pub mod stats;
pub mod jsnorm_tables;
pub mod chunk;
pub mod jsnorm;
pub mod cpp_macros;
pub mod snort_bounds;
pub mod snort_pcre;
pub mod util_jsnorm;

pub mod safec; // row 1049 — utils/safec.h (42 L)

pub mod dnet_header; // row 1050 — utils/dnet_header.h (52 L)

pub mod endian; // U65 — utils/endian.h (76 L) — endian swap + unaligned LE/BE load helpers
