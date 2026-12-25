//! Port of snort3 src/network_inspectors/appid/appid_flow_data.h (31 L).
//! Ground: network_inspectors/appid/appid_flow_data.h :1-:31
//! md5 ba1468b0531a38c2f7451f01b646a1aa
//!
//! Ground class (h:25-30): `class AppIdFlowData { AppIdFlowData() =
//! default; virtual ~AppIdFlowData() = default; }` — an empty marker
//! base with a virtual destructor, the polymorphic anchor for the
//! appid flow-data subclasses. The ground name is `AppIdFlowData` (h:25);
//! the old port stub spelling `AppidFlowData` had ZERO consumers, so the
//! ground spelling wins (identifier law).

/// Port of the ground `class AppIdFlowData` (h:25-30). Empty marker
/// base; the virtual destructor folds to Rust drop semantics (no fields
/// to drop, so a plain unit struct is faithful).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AppIdFlowData {}

impl AppIdFlowData {
    /// Ground `AppIdFlowData() = default` (h:27).
    pub fn new() -> Self {
        Self {}
    }
}
