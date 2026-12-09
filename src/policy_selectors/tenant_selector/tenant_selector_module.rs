// tenant_selector_module helpers - ported from policy_selectors/tenant_selector/tenant_selector_module.h
use std::os::raw::c_void;

pub struct TenantSelectorModule {
    // Stub: C integration point.
}

impl TenantSelectorModule {
    pub fn new() -> Self {
        Self {}
    }
}
