//! detect.h — detection main loop hooks and alert functions (row 985).
//!
//! Ground: detect.h :21-:49 (50 L),
//! detect.cc :1-:155 (155 L).
//!
//! Main loop hooks (snort_ignore, snort_log) and alert functions
//! (CallLogFuncs, CallAlertFuncs, enable_tags, check_tags).

/// Check if packet should be ignored (detect.h :38).
pub fn snort_ignore(_pkt: *mut std::os::raw::c_void) -> bool {
    // Placeholder — will be implemented when Packet is landed
    false
}

/// Check if packet should be logged (detect.h :39).
pub fn snort_log(_pkt: *mut std::os::raw::c_void) -> bool {
    // Placeholder — will be implemented when Packet is landed
    false
}

/// Call log functions (detect.h :42-:43).
pub fn call_log_funcs(
    _pkt: *mut std::os::raw::c_void,
    _otn: *const std::os::raw::c_void,
    _list_head: *mut std::os::raw::c_void,
) {
    // Placeholder — will be implemented when Packet, OptTreeNode, ListHead are landed
}

/// Call alert functions (detect.h :44).
pub fn call_alert_funcs(
    _pkt: *mut std::os::raw::c_void,
    _otn: *const std::os::raw::c_void,
    _list_head: *mut std::os::raw::c_void,
) {
    // Placeholder — will be implemented when Packet, OptTreeNode, ListHead are landed
}

/// Enable tags (detect.h :46).
pub fn enable_tags() {
    // Placeholder — will be implemented when tag system is landed
}

/// Check tags (detect.h :47).
pub fn check_tags(_pkt: *mut std::os::raw::c_void) {
    // Placeholder — will be implemented when Packet and tag system are landed
}
