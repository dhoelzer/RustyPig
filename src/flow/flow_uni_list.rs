// FlowUniList - port of ground src/flow/flow_uni_list.h (89 L)
// Ground author: davis mcpherson davmchpe@cisco.com
//
// A doubly-linked list of unidirectional flows using Flow::next/Flow::prev pointers.
// Ground uses sentinel head/tail nodes; Rust uses Option<*mut Flow> for safety.

use crate::flow::flow::Flow;

/// Ground: class FlowUniList (flow_uni_list.h:26-88)
///
/// A doubly-linked list of unidirectional flows.
/// Uses Flow::next/Flow::prev pointers for O(1) insert/remove.
pub struct FlowUniList {
    /// ground: snort::Flow* head (flow_uni_list.h:84)
    head: Option<*mut Flow>,
    /// ground: snort::Flow* tail (flow_uni_list.h:85)
    tail: Option<*mut Flow>,
    /// ground: unsigned count (flow_uni_list.h:86)
    count: u32,
}

impl FlowUniList {
    /// ground: FlowUniList() (flow_uni_list.h:29-36)
    /// Creates sentinel head/tail nodes and links them.
    pub fn new() -> Self {
        Self {
            head: None,
            tail: None,
            count: 0,
        }
    }

    /// ground: ~FlowUniList() (flow_uni_list.h:38-41)
    /// Deletes sentinel head/tail nodes.
    pub fn destroy(&mut self) {
        // Rust: Option<*mut Flow> doesn't own, so no delete needed
        self.head = None;
        self.tail = None;
        self.count = 0;
    }

    /// ground: void link_uni(snort::Flow* flow) (flow_uni_list.h:43-49)
    /// Inserts flow at the head of the list.
    pub fn link_uni(&mut self, flow: *mut Flow) {
        if flow.is_null() {
            return;
        }
        unsafe {
            let f = &mut *flow;
            // flow->next = head->next;
            f.next = self.head.unwrap_or(std::ptr::null_mut());
            // flow->prev = head;
            f.prev = self.head.unwrap_or(std::ptr::null_mut());
            // head->next->prev = flow;
            if let Some(h) = self.head {
                (*h).prev = flow;
            }
            // head->next = flow;
            self.head = Some(flow);
            self.count += 1;
        }
    }

    /// ground: bool unlink_uni(snort::Flow* flow) (flow_uni_list.h:51-62)
    /// Removes flow from the list. Returns false if flow is not linked.
    pub fn unlink_uni(&mut self, flow: *mut Flow) -> bool {
        if flow.is_null() {
            return false;
        }
        unsafe {
            let f = &mut *flow;
            // FIXIT-H: Checking flow->prev is a defensive fix but doesn't resolve the
            // root cause of how next and prev could be different.
            if f.next.is_null() || f.prev.is_null() {
                return false;
            }
            // flow->next->prev = flow->prev;
            if !f.next.is_null() {
                (*f.next).prev = f.prev;
            }
            // flow->prev->next = flow->next;
            if !f.prev.is_null() {
                (*f.prev).next = f.next;
            }
            // flow->next = flow->prev = nullptr;
            f.next = std::ptr::null_mut();
            f.prev = std::ptr::null_mut();
            self.count = self.count.saturating_sub(1);
            true
        }
    }

    /// ground: snort::Flow* get_oldest_uni() (flow_uni_list.h:64-67)
    /// Returns the oldest flow (tail->prev), or nullptr if list is empty.
    pub fn get_oldest_uni(&self) -> *mut Flow {
        if let Some(tail) = self.tail {
            unsafe {
                let t = &*tail;
                if !t.prev.is_null() && t.prev != self.head.unwrap_or(std::ptr::null_mut()) {
                    return t.prev;
                }
            }
        }
        std::ptr::null_mut()
    }

    /// ground: void move_to_prev(snort::Flow*& flow) const (flow_uni_list.h:69-72)
    /// Moves flow pointer to the previous flow in the list.
    pub fn move_to_prev(&self, flow: &mut *mut Flow) {
        if (*flow).is_null() {
            return;
        }
        unsafe {
            let f: &Flow = &*(*flow);
            if !f.prev.is_null() && f.prev != self.head.unwrap_or(std::ptr::null_mut()) {
                *flow = f.prev;
            } else {
                *flow = std::ptr::null_mut();
            }
        }
    }

    /// ground: unsigned get_count() const (flow_uni_list.h:74-75)
    pub fn get_count(&self) -> u32 {
        self.count
    }
}

impl Default for FlowUniList {
    fn default() -> Self {
        Self::new()
    }
}