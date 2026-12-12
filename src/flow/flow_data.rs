#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! flow_data.h — flow data (row 991).
//!
//! Ground: flow_data.h :20-:121 (122 L),
//! flow_data.cc :1-:161 (161 L).
//!
//! FlowData is how inspectors maintain flow state. Use Flow::set/get_flow_data()
//! to attach to a flow.
//!
//! Revised 2026-12-12: FlowDataStore rewritten from placeholder to full impl
//! with sorted Vec<*mut FlowData> container, set/erase/get/clear/call_handlers.

use std::os::raw::c_void;

/// FlowData ID counter (flow_data.h :81).
/// DEVIATION: ground uses std::shared_ptr<Plugin>; Rust uses a *mut c_void placeholder.
#[derive(Debug)]
pub struct FlowData {
    /// ground: unsigned id (flow_data.h :84)
    id: u32,
    /// ground: std::shared_ptr<Plugin> plugin (flow_data.h :83)
    /// DEVIATION: un-landed; *mut c_void placeholder
    plugin: *mut c_void,
    /// ground: Flow* owner_flow (flow_data.h :75)
    pub owner_flow: *mut crate::flow::flow::Flow,
}

impl FlowData {
    /// ground: FlowData(unsigned u) (flow_data.cc :143-:146)
    /// DEVIATION: Rust makes this public (ground is protected); needed for
    /// testing and for FlowDataStore to create entries.
    pub fn new(id: u32) -> Self {
        Self {
            id,
            plugin: std::ptr::null_mut(),
            owner_flow: std::ptr::null_mut(),
        }
    }

    /// ground: FlowData(unsigned u, const char* name) (flow_data.cc :148-:151)
    /// DEVIATION: Plugin lookup deferred; plugin stays null.
    pub fn new_with_module(id: u32, _mod_name: &str) -> Self {
        // ground: plugin = PluginManager::get_plugin(name);
        // DEVIATION: PluginManager not landed
        Self {
            id,
            plugin: std::ptr::null_mut(),
            owner_flow: std::ptr::null_mut(),
        }
    }

    /// ground: unsigned get_id() const (flow_data.h :45-:46)
    /// Body: return id;
    pub fn get_id(&self) -> u32 {
        self.id
    }

    /// ground: static unsigned create_flow_data_id() (flow_data.cc :131-:133)
    /// Body: return ++flow_data_id;
    /// DEVIATION: NOT ported here — the canonical `create_flow_data_id` lives
    /// at `crate::framework::survivor_flow_data::create_flow_data_id()` (one-home
    /// law: exactly ONE `pub fn create_flow_data_id` in src/). Call that path
    /// directly when needed.

    /// ground: virtual void handle_expected(Packet*) { } (flow_data.h :49-:50)
    pub fn handle_expected(&mut self, _pkt: *mut c_void) {
        // ground: empty virtual; subclass overrides
    }

    /// ground: virtual void handle_retransmit(Packet*) { } (flow_data.h :51-:52)
    pub fn handle_retransmit(&mut self, _pkt: *mut c_void) {
        // ground: empty virtual; subclass overrides
    }

    /// ground: virtual void handle_eof(Packet*) { } (flow_data.h :53-:54)
    pub fn handle_eof(&mut self, _pkt: *mut c_void) {
        // ground: empty virtual; subclass overrides
    }

    /// ground: virtual size_t size_of() const (flow_data.h :56-:57)
    /// Body: return sizeof(FlowData);
    /// DEVIATION: ground uses virtual dispatch for subclass overrides; Rust
    /// returns the base size (subclass overrides would need trait objects).
    pub fn size_of(&self) -> usize {
        std::mem::size_of::<Self>()
    }

    /// ground: void set_flow(Flow* f) (flow_data.h :73)
    /// Body: owner_flow = f;
    pub fn set_flow(&mut self, f: *mut crate::flow::flow::Flow) {
        self.owner_flow = f;
    }

    /// ground: void init(unsigned) (flow_data.cc :135-:138)
    /// DEVIATION: ground is private + friend FlowDataStore; Rust is pub(crate).
    pub(crate) fn init(&mut self, u: u32) {
        debug_assert!(u > 0);
        self.id = u;
    }
}

/// FlowDataHandlerType (flow_data.h :106-:110).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowDataHandlerType {
    /// ground: HANDLER_RETRANSMIT (flow_data.h :108)
    Retransmit = 0,
    /// ground: HANDLER_EOF (flow_data.h :109)
    Eof = 1,
}

/// FLOW_DATA_INCREMENTS constant (flow_data.h :114).
pub const FLOW_DATA_INCREMENTS: usize = 7;

/// FlowDataStore (flow_data.h :90-:119).
/// Ground: std::vector<FlowData*> flow_data (flow_data.h :116) — sorted by id.
/// Ground: Flow* const owner_flow (flow_data.h :117).
/// DEVIATION: Rust uses Vec<*mut FlowData> (same as ground) instead of HashMap;
/// ground's sorted-vector + lower_bound pattern is preserved.
#[derive(Debug)]
pub struct FlowDataStore {
    /// ground: std::vector<FlowData*> flow_data (flow_data.h :116)
    /// Invariant: sorted by id (ground uses std::lower_bound for lookup).
    flow_data: Vec<*mut FlowData>,
    /// ground: Flow* const owner_flow (flow_data.h :117)
    owner_flow: *mut crate::flow::flow::Flow,
}

impl FlowDataStore {
    /// ground: explicit FlowDataStore(Flow* f) : owner_flow(f) { } (flow_data.h :95)
    pub fn new(f: *mut crate::flow::flow::Flow) -> Self {
        Self {
            flow_data: Vec::new(),
            owner_flow: f,
        }
    }

    /// Post-construction owner attach. DEVIATION: ground sets owner_flow via the
    /// ctor (`FlowDataStore flow_data{this}` at flow.h:497); Rust cannot form a
    /// self-pointer inside Flow's struct literal, so Flow::new() calls this
    /// after the Flow exists. The seat is a raw pointer, so no borrow conflict.
    pub fn set_owner(&mut self, f: *mut crate::flow::flow::Flow) {
        self.owner_flow = f;
    }

    /// ground: void set(FlowData*) (flow_data.cc :37-:65)
    /// Body: lower_bound insert into sorted vector; replace existing or emplace;
    ///       fd->set_flow(owner_flow); owner_flow->add_mem(fd->size_of()).
    /// DEVIATION (accounting): ground dereferences owner_flow unconditionally;
    /// Rust null-guards it because tests construct FlowDataStore::new(null)
    /// (ground would crash there). Null owner => accounting skipped.
    pub fn set(&mut self, fd: *mut FlowData) {
        debug_assert!(!fd.is_null());
        let id = unsafe { (*fd).get_id() };

        // ground cc :41-:42: if (flow_data.size() == flow_data.capacity())
        //                      flow_data.reserve(flow_data.size() + FLOW_DATA_INCREMENTS);
        if self.flow_data.len() == self.flow_data.capacity() {
            self.flow_data.reserve(self.flow_data.len() + FLOW_DATA_INCREMENTS);
        }

        // ground cc :43-:46: const auto lower = std::lower_bound(flow_data.begin(),
        //                  flow_data.end(), id, [](const FlowData* the_fd, unsigned id)
        //                  { return the_fd->get_id() < id; });
        let pos = self.flow_data
            .binary_search_by(|&ptr| unsafe { (*ptr).get_id().cmp(&id) });

        match pos {
            Ok(idx) => {
                // ground cc :51-:57: replacing existing entry
                let old_fd = self.flow_data[idx];
                self.flow_data[idx] = fd;
                // ground cc :54: owner_flow->sub_mem(lower_fd->size_of());
                unsafe {
                    if !self.owner_flow.is_null() && !old_fd.is_null() {
                        (*self.owner_flow).sub_mem((*old_fd).size_of());
                    }
                }
                // ground cc :56: delete lower_fd;
                // DEVIATION: Rust cannot safely delete raw pointers; leak the old
                // entry (ground uses delete; Rust has no equivalent without a
                // proper ownership story). (No drop() needed: raw pointers are
                // Copy and dropping them is a no-op.)
            }
            Err(insert_idx) => {
                // ground cc :59: flow_data.emplace(lower, fd);
                self.flow_data.insert(insert_idx, fd);
            }
        }

        // ground cc :63: fd->set_flow(owner_flow);
        // ground cc :64: owner_flow->add_mem(fd->size_of());
        unsafe {
            (*fd).set_flow(self.owner_flow);
            if !self.owner_flow.is_null() {
                (*self.owner_flow).add_mem((*fd).size_of());
            }
        }
    }

    /// ground: FlowData* get(unsigned) const (flow_data.cc :100-:108)
    /// Body: lower_bound; return matching or nullptr.
    pub fn get(&self, id: u32) -> *mut FlowData {
        let pos = self.flow_data
            .binary_search_by(|&ptr| unsafe { (*ptr).get_id().cmp(&id) });

        match pos {
            Ok(idx) => self.flow_data[idx],
            Err(_) => std::ptr::null_mut(),
        }
    }

    /// ground: void erase(unsigned) (flow_data.cc :67-:78)
    /// Body: lower_bound; if match, sub_mem + erase + delete.
    /// DEVIATION: Rust cannot safely delete raw pointers. Null-owner guard on
    /// sub_mem (see set()).
    pub fn erase(&mut self, id: u32) {
        let pos = self.flow_data
            .binary_search_by(|&ptr| unsafe { (*ptr).get_id().cmp(&id) });

        if let Ok(idx) = pos {
            let fd = self.flow_data.remove(idx);
            // ground cc :73: owner_flow->sub_mem(lower_fd->size_of());
            unsafe {
                if !self.owner_flow.is_null() && !fd.is_null() {
                    (*self.owner_flow).sub_mem((*fd).size_of());
                }
            }
            // ground cc :75: delete lower_fd;
            // DEVIATION: Rust cannot safely delete; leak. (No drop() needed:
            // raw pointers are Copy and dropping them is a no-op.)
        }
    }

    /// ground: void clear() (flow_data.cc :80-:91)
    /// Body: while (!flow_data.empty()) { fd = back; pop_back; sub_mem; delete; }
    /// DEVIATION: Rust cannot safely delete raw pointers. Null-owner guard on
    /// sub_mem (see set()).
    pub fn clear(&mut self) {
        while let Some(fd) = self.flow_data.pop() {
            // ground cc :87: owner_flow->sub_mem(fd->size_of());
            unsafe {
                if !self.owner_flow.is_null() && !fd.is_null() {
                    (*self.owner_flow).sub_mem((*fd).size_of());
                }
            }
            // ground cc :88: delete fd;
            // DEVIATION: Rust cannot safely delete; leak. (No drop() needed:
            // raw pointers are Copy and dropping them is a no-op.)
        }
    }

    /// ground: bool empty() const (flow_data.cc :93-:94)
    /// Body: return flow_data.empty();
    pub fn empty(&self) -> bool {
        self.flow_data.is_empty()
    }

    /// ground: void call_handlers(Packet*, FlowDataHandlerType) const
    /// (flow_data.cc :96-:121)
    /// Body: make temp vector of ptrs; for each, dispatch handle_retransmit/handle_eof.
    /// DEVIATION: Packet not landed; pkt is *mut c_void.
    pub fn call_handlers(&self, pkt: *mut c_void, handler_type: FlowDataHandlerType) {
        // ground cc :99-:104: make temp vector
        let fd_ptrs: Vec<*mut FlowData> = self.flow_data.clone();

        // ground cc :106-:119: for each, dispatch
        for &fd in &fd_ptrs {
            debug_assert!(!fd.is_null());
            unsafe {
                match handler_type {
                    FlowDataHandlerType::Retransmit => {
                        // ground cc :110: fd->handle_retransmit(p);
                        (*fd).handle_retransmit(pkt);
                    }
                    FlowDataHandlerType::Eof => {
                        // ground cc :113: fd->handle_eof(p);
                        (*fd).handle_eof(pkt);
                    }
                }
            }
        }
    }

    /// Get the number of flow data entries (convenience; ground has no explicit
    /// size() but the vector's size() is implied).
    pub fn len(&self) -> usize {
        self.flow_data.len()
    }
}

impl Drop for FlowDataStore {
    /// ground: ~FlowDataStore() { clear(); } (flow_data.cc :33-:34)
    fn drop(&mut self) {
        self.clear();
    }
}