//! detect_trace.h — detection trace utility (row 989).
//!
//! Ground: detect_trace.h :21-:62 (63 L),
//! detect_trace.cc :1-:203 (203 L).
//!
//! Detection trace utility for logging detection events and packet info.

/// Trace types (detect_trace.h :40-:52).
pub const TRACE_OPTION_TREE: u32 = 0;
pub const TRACE_FP_INFO: u32 = 1;
pub const TRACE_DETECTION_ENGINE: u32 = 2;
pub const TRACE_RULE_EVAL: u32 = 3;
pub const TRACE_BUFFER: u32 = 4;
pub const TRACE_RULE_VARS: u32 = 5;
pub const TRACE_FP_SEARCH: u32 = 6;
pub const TRACE_PKT_DETECTION: u32 = 7;
pub const TRACE_TAG: u32 = 8;
pub const TRACE_CONT: u32 = 9;

/// Clear trace cursor info (detect_trace.h :54).
pub fn clear_trace_cursor_info() {
    // Placeholder — will be implemented when Cursor is landed
}

/// Print packet info (detect_trace.h :55).
pub fn print_pkt_info(_p: *mut std::os::raw::c_void, _label: &str) {
    // Placeholder — will be implemented when Packet is landed
}

/// Print pattern (detect_trace.h :56).
pub fn print_pattern(_pmd: *const std::os::raw::c_void, _pkt: *mut std::os::raw::c_void) {
    // Placeholder — will be implemented when PatternMatchData and Packet are landed
}

/// Dump buffer (detect_trace.h :57).
pub fn dump_buffer(_buff: *const u8, _len: u32, _pkt: *mut std::os::raw::c_void) {
    // Placeholder — will be implemented when Packet is landed
}

/// Node eval trace (detect_trace.h :58).
pub fn node_eval_trace(
    _node: *const std::os::raw::c_void,
    _cursor: *const std::os::raw::c_void,
    _pkt: *mut std::os::raw::c_void,
) {
    // Placeholder — will be implemented when detection_option_tree_node_t, Cursor, and Packet are landed
}

/// IPS variables trace (detect_trace.h :59).
pub fn ips_variables_trace(_p: *const std::os::raw::c_void) {
    // Placeholder — will be implemented when Packet is landed
}

/// Print option tree (detect_trace.h :60).
pub fn print_option_tree(_node: *mut std::os::raw::c_void, _level: i32) {
    // Placeholder — will be implemented when detection_option_tree_node_t is landed
}
