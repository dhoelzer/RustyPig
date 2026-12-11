#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! search_tool.h — search tool (row 987).
//!
//! Ground: search_tool.h :20-:70 (70 L),
//! search_tool.cc :1-:176 (176 L).
//!
//! SearchTool uses hyperscan if configured with search_engine.search_method
//! else uses ac_full. Offload is not supported for search tool.

/// SearchTool (search_tool.h :37-:68).
#[derive(Debug)]
pub struct SearchTool {
    // mpsegrp is un-landed (depends on MpseGroup)
    _placeholder: *mut std::os::raw::c_void,
    max_len: u32,
    multi_match: bool,
}

impl SearchTool {
    /// Create a new search tool (search_tool.h :40).
    pub fn new(_multi_match: bool, _method: Option<&str>) -> Self {
        Self {
            _placeholder: std::ptr::null_mut(),
            max_len: 0,
            multi_match: _multi_match,
        }
    }

    /// Get the method name (search_tool.h :43).
    pub fn get_method(&self) -> &'static str {
        "ac_full"
    }

    /// Add a pattern (search_tool.h :45-:49).
    pub fn add(
        &mut self,
        _pattern: *const std::os::raw::c_char,
        _len: u32,
        _s_id: i32,
        _no_case: bool,
        _literal: bool,
    ) {
        // Placeholder — will be implemented when MpseGroup is landed
    }

    /// Prepare the search tool (search_tool.h :51).
    pub fn prep(&mut self) {
        // Placeholder — will be implemented when MpseGroup is landed
    }

    /// Reload the search tool (search_tool.h :52).
    pub fn reload(&mut self) {
        // Placeholder — will be implemented when MpseGroup is landed
    }

    /// Find a pattern (search_tool.h :55-:56).
    pub fn find(
        &self,
        _s: *const std::os::raw::c_char,
        _s_len: u32,
    ) -> i32 {
        // Placeholder — will be implemented when MpseGroup is landed
        0
    }

    /// Find all patterns (search_tool.h :61-:62).
    pub fn find_all(
        &self,
        _s: *const std::os::raw::c_char,
        _s_len: u32,
    ) -> i32 {
        // Placeholder — will be implemented when MpseGroup is landed
        0
    }
}
