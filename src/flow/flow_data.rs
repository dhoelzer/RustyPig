//! flow_data.h — flow data (row 991).
//!
//! Ground: flow_data.h :20-:121 (122 L),
//! flow_data.cc :1-:161 (161 L).
//!
//! FlowData is how inspectors maintain flow state. Use Flow::set/get_flow_data()
//! to attach to a flow.

/// FlowData ID counter (flow_data.h :81).
static mut FLOW_DATA_ID: u32 = 0;

/// Create a new FlowData ID (flow_data.h :48).
pub fn create_flow_data_id() -> u32 {
    unsafe {
        FLOW_DATA_ID += 1;
        FLOW_DATA_ID
    }
}

/// FlowData (flow_data.h :40-:83).
#[derive(Debug)]
pub struct FlowData {
    id: u32,
    // plugin is un-landed (depends on Plugin)
    _placeholder: *mut std::os::raw::c_void,
    owner_flow: *mut std::os::raw::c_void,
}

impl FlowData {
    /// Create a new FlowData (flow_data.h :61-:62).
    pub fn new(id: u32, _mod_name: Option<&str>) -> Self {
        Self {
            id,
            _placeholder: std::ptr::null_mut(),
            owner_flow: std::ptr::null_mut(),
        }
    }

    /// Get the ID (flow_data.h :45-:46).
    pub fn get_id(&self) -> u32 {
        self.id
    }

    /// Set the flow (flow_data.h :73).
    pub fn set_flow(&mut self, f: *mut std::os::raw::c_void) {
        self.owner_flow = f;
    }

    /// Handle expected packet (flow_data.h :50-:51).
    pub fn handle_expected(&mut self, _pkt: *mut std::os::raw::c_void) {
        // Placeholder — will be implemented when Packet is landed
    }

    /// Handle retransmit packet (flow_data.h :52-:53).
    pub fn handle_retransmit(&mut self, _pkt: *mut std::os::raw::c_void) {
        // Placeholder — will be implemented when Packet is landed
    }

    /// Handle EOF packet (flow_data.h :54-:55).
    pub fn handle_eof(&mut self, _pkt: *mut std::os::raw::c_void) {
        // Placeholder — will be implemented when Packet is landed
    }

    /// Size of (flow_data.h :57-:58).
    pub fn size_of(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

/// FlowDataHandlerType (flow_data.h :106-:110).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowDataHandlerType {
    Retransmit,
    Eof,
}

/// FLOW_DATA_INCREMENTS constant (flow_data.h :114).
pub const FLOW_DATA_INCREMENTS: u32 = 7;

/// FlowDataStore (flow_data.h :90-:119).
#[derive(Debug)]
pub struct FlowDataStore {
    // flow_data vector is un-landed (depends on FlowData)
    _placeholder: *mut std::os::raw::c_void,
    owner_flow: *const std::os::raw::c_void,
}

impl FlowDataStore {
    /// Create a new FlowDataStore (flow_data.h :95).
    pub fn new(f: *const std::os::raw::c_void) -> Self {
        Self {
            _placeholder: std::ptr::null_mut(),
            owner_flow: f,
        }
    }

    /// Set FlowData (flow_data.h :98).
    pub fn set(&mut self, _data: *mut FlowData) {
        // Placeholder — will be implemented when FlowData vector is landed
    }

    /// Get FlowData (flow_data.h :99).
    pub fn get(&self, _id: u32) -> *mut FlowData {
        // Placeholder — will be implemented when FlowData vector is landed
        std::ptr::null_mut()
    }

    /// Erase FlowData (flow_data.h :101).
    pub fn erase(&mut self, _id: u32) {
        // Placeholder — will be implemented when FlowData vector is landed
    }

    /// Clear all FlowData (flow_data.h :102).
    pub fn clear(&mut self) {
        // Placeholder — will be implemented when FlowData vector is landed
    }

    /// Check if empty (flow_data.h :104).
    pub fn empty(&self) -> bool {
        // Placeholder — will be implemented when FlowData vector is landed
        true
    }

    /// Call handlers (flow_data.h :112).
    pub fn call_handlers(&self, _pkt: *mut std::os::raw::c_void, _type: FlowDataHandlerType) {
        // Placeholder — will be implemented when FlowData vector is landed
    }
}
