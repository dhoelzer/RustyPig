//! `framework/act_info.h` (44 L, md5 `140b9558ee7b71c9c990bb81c2bac269`).
//!
//! The action information interfaces for Snort (enables keeping OTN private).
//! Ground: `/opt/data/snort3-src/src/framework/act_info.h`.
//!
//! Deviations:
//! - The C `ActInfo` class — folded to a plain Rust struct.
//! - `OptTreeNode`, `IpsAction` — folded as raw pointers or omitted per the KD sections.

use std::os::raw::c_void;

/// `ActInfo` (act_info.h:33-43).
pub struct ActInfo {
    pub otn: *const c_void,  // const struct OptTreeNode*
    pub log: bool,
}

impl ActInfo {
    /// Constructor (act_info.h:36-39).
    pub fn new(_otn: *const c_void, log: bool) -> Self {
        Self { otn: _otn, log }
    }
}
