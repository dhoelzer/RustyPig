//! ips_context_chain.h — IPS context chain (row 981).
//!
//! Ground: ips_context_chain.h :20-:53 (54 L),
//! ips_context_chain.cc :1-:120 (120 L).
//!
//! IpsContextChain maintains dependencies between IpsContexts, ensuring
//! only the tips of dependency chains are processed, enforcing strict
//! processing order.

/// IpsContextChain (ips_context_chain.h :33-:52).
#[derive(Debug, Default)]
pub struct IpsContextChain {
    front: *mut std::os::raw::c_void,
    back: *mut std::os::raw::c_void,
}

impl IpsContextChain {
    /// Create a new empty chain (ips_context_chain.h :36-:37).
    pub fn new() -> Self {
        Self {
            front: std::ptr::null_mut(),
            back: std::ptr::null_mut(),
        }
    }

    /// Abort the chain (ips_context_chain.h :36-:37).
    pub fn abort(&mut self) {
        self.front = std::ptr::null_mut();
        self.back = std::ptr::null_mut();
    }

    /// Get the front context (ips_context_chain.h :39-:41).
    pub fn front(&self) -> *mut std::os::raw::c_void {
        self.front
    }

    /// Get the back context (ips_context_chain.h :43-:45).
    pub fn back(&self) -> *mut std::os::raw::c_void {
        self.back
    }

    /// Pop from the chain (ips_context_chain.cc).
    pub fn pop(&mut self) {
        // Placeholder — will be implemented when IpsContext is landed
    }

    /// Push back onto the chain (ips_context_chain.cc).
    pub fn push_back(&mut self, _ctx: *mut std::os::raw::c_void) {
        // Placeholder — will be implemented when IpsContext is landed
    }
}
