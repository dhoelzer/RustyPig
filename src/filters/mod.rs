//! Row 64 — the `filters/` chapter opener.
//!
//! Ground: `src/filters/` (8 files, 4658 L).  Row 64 ports `sfthd.cc`
//! (883 L, md5 `c303eed84e0194f388af8438f1000b9e`), the thresholding
//! CORE every other filters file rides.  Later filter rows
//! (`detection_filter.cc`, `sfthreshold.cc`, …) will join this module.

pub mod detection_filter;
pub mod sfthreshold;
pub mod rate_filter;
pub mod sfrf;
pub mod sfthd;
