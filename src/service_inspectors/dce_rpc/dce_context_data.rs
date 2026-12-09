// dce_context_data helpers - ported from service_inspectors/dce_rpc/dce_context_data.h
use std::os::raw::c_void;

pub struct DceContextData {
    // Stub: C integration point.
}

impl DceContextData {
    pub fn new() -> Self {
        Self {}
    }
}

/// Session data type alias (ground dce_context_data.h: DCE2 context/session data).
/// Full port deferred; alias keeps dce_co's EPT-map handler signature compiling.
pub type DceRpcSsnData = DceContextData;
