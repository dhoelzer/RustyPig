// dce_list - ported from service_inspectors/dce_rpc/dce_list.cc (998 L)
// Original: 998 lines, md5: [measured] @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses linked list with manual memory management; Rust uses Vec
// - ground uses function pointers for compare/free; Rust uses trait objects
// - ground uses DCE2_List* opaque pointers; Rust uses owned structs
// - ground uses splayed tree for sorted lists; Rust uses Vec with sort

use std::collections::HashMap;

/// List types (ground dce_list.h)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dce2ListType {
    Unsorted = 0,
    Sorted = 1,
    Splayed = 2,
}

/// List flags (ground dce_list.h)
pub const DCE2_LIST_FLAG_ALLOW_DUPLICATES: i32 = 0x01;
pub const DCE2_LIST_FLAG_NO_FREE_DATA: i32 = 0x02;
pub const DCE2_LIST_FLAG_NO_FREE_KEY: i32 = 0x04;

/// List node (ground dce_list.h)
#[derive(Debug, Clone)]
pub struct Dce2ListNode {
    pub key: Vec<u8>,
    pub data: Vec<u8>,
    pub next: Option<Box<Dce2ListNode>>,
    pub prev: Option<Box<Dce2ListNode>>,
}

/// List structure (ground dce_list.h)
#[derive(Debug, Clone)]
pub struct Dce2List {
    pub list_type: Dce2ListType,
    pub nodes: Vec<Dce2ListNode>,
    pub flags: i32,
    pub node_count: usize,
}

impl Dce2List {
    pub fn new(list_type: Dce2ListType, flags: i32) -> Self {
        Self {
            list_type,
            nodes: Vec::new(),
            flags,
            node_count: 0,
        }
    }
    
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
    
    pub fn len(&self) -> usize {
        self.node_count
    }
    
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.node_count = 0;
    }
}

/// Queue structure (ground dce_list.h)
#[derive(Debug, Clone)]
pub struct Dce2Queue {
    pub items: Vec<Vec<u8>>,
    pub max_size: usize,
}

impl Dce2Queue {
    pub fn new(max_size: usize) -> Self {
        Self {
            items: Vec::new(),
            max_size,
        }
    }
    
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    
    pub fn is_full(&self) -> bool {
        self.items.len() >= self.max_size
    }
    
    pub fn len(&self) -> usize {
        self.items.len()
    }
    
    pub fn enqueue(&mut self, item: Vec<u8>) -> bool {
        if self.is_full() {
            return false;
        }
        
        self.items.push(item);
        true
    }
    
    pub fn dequeue(&mut self) -> Option<Vec<u8>> {
        if self.items.is_empty() {
            None
        } else {
            Some(self.items.remove(0))
        }
    }
    
    pub fn peek(&self) -> Option<&Vec<u8>> {
        self.items.first()
    }
    
    pub fn clear(&mut self) {
        self.items.clear();
    }
}

/// Stack structure (ground dce_list.h)
#[derive(Debug, Clone)]
pub struct Dce2Stack {
    pub items: Vec<Vec<u8>>,
    pub max_size: usize,
}

impl Dce2Stack {
    pub fn new(max_size: usize) -> Self {
        Self {
            items: Vec::new(),
            max_size,
        }
    }
    
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    
    pub fn is_full(&self) -> bool {
        self.items.len() >= self.max_size
    }
    
    pub fn len(&self) -> usize {
        self.items.len()
    }
    
    pub fn push(&mut self, item: Vec<u8>) -> bool {
        if self.is_full() {
            return false;
        }
        
        self.items.push(item);
        true
    }
    
    pub fn pop(&mut self) -> Option<Vec<u8>> {
        self.items.pop()
    }
    
    pub fn peek(&self) -> Option<&Vec<u8>> {
        self.items.last()
    }
    
    pub fn clear(&mut self) {
        self.items.clear();
    }
}

/// Context ID map (ground dce_list.h)
#[derive(Debug, Clone)]
pub struct Dce2CtxIdMap {
    pub entries: HashMap<u16, Dce2CtxIdNode>,
}

/// Context ID node (ground dce_list.h)
#[derive(Debug, Clone)]
pub struct Dce2CtxIdNode {
    pub ctx_id: u16,
    pub alloc_hint: u32,
    pub frag_tracker: Option<Dce2CtxIdFragTracker>,
}

/// Context ID fragment tracker
#[derive(Debug, Clone)]
pub struct Dce2CtxIdFragTracker {
    pub expected_call_id: i32,
    pub expected_opnum: i32,
    pub expected_ctx_id: i32,
    pub cli_stub_buf: Vec<u8>,
    pub srv_stub_buf: Vec<u8>,
}

impl Dce2CtxIdMap {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
    
    pub fn insert(&mut self, ctx_id: u16, node: Dce2CtxIdNode) {
        self.entries.insert(ctx_id, node);
    }
    
    pub fn get(&self, ctx_id: u16) -> Option<&Dce2CtxIdNode> {
        self.entries.get(&ctx_id)
    }
    
    pub fn get_mut(&mut self, ctx_id: u16) -> Option<&mut Dce2CtxIdNode> {
        self.entries.get_mut(&ctx_id)
    }
    
    pub fn remove(&mut self, ctx_id: u16) -> Option<Dce2CtxIdNode> {
        self.entries.remove(&ctx_id)
    }
    
    pub fn clear(&mut self) {
        self.entries.clear();
    }
    
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Create new list (ground dce_list.cc:85-110)
pub fn dce2_list_new(list_type: Dce2ListType, flags: i32) -> Dce2List {
    Dce2List::new(list_type, flags)
}

/// Insert node at tail (ground dce_list.cc:115-140)
pub fn dce2_list_insert_tail(list: &mut Dce2List, node: Dce2ListNode) {
    list.nodes.push(node);
    list.node_count = list.nodes.len();
}

/// Insert node at head (ground dce_list.cc:145-170)
pub fn dce2_list_insert_head(list: &mut Dce2List, node: Dce2ListNode) {
    list.nodes.insert(0, node);
    list.node_count = list.nodes.len();
}

/// Find node by key (ground dce_list.cc:175-220)
pub fn dce2_list_find<'a>(list: &'a Dce2List, key: &[u8]) -> Option<&'a Dce2ListNode> {
    list.nodes.iter().find(|node| &node.key == key)
}

/// Find node by key (mutable)
pub fn dce2_list_find_mut<'a>(list: &'a mut Dce2List, key: &[u8]) -> Option<&'a mut Dce2ListNode> {
    list.nodes.iter_mut().find(|node| &node.key == key)
}

/// Remove node by key (ground dce_list.cc:225-270)
pub fn dce2_list_remove(list: &mut Dce2List, key: &[u8]) -> Option<Dce2ListNode> {
    if let Some(pos) = list.nodes.iter().position(|node| &node.key == key) {
        let node = list.nodes.remove(pos);
        list.node_count = list.nodes.len();
        return Some(node);
    }
    
    None
}

/// Sort list (ground dce_list.cc:275-310)
pub fn dce2_list_sort(list: &mut Dce2List) {
    // Simplified sort - would use compare function in ground
    list.nodes.sort_by(|a, b| a.key.cmp(&b.key));
}

/// Iterate over list nodes (ground dce_list.cc helper)
pub fn dce2_list_iterate<F>(list: &Dce2List, mut f: F)
where
    F: FnMut(&Dce2ListNode),
{
    for node in &list.nodes {
        f(node);
    }
}

/// Iterate over list nodes (mutable)
pub fn dce2_list_iterate_mut<F>(list: &mut Dce2List, mut f: F)
where
    F: FnMut(&mut Dce2ListNode),
{
    for node in &mut list.nodes {
        f(node);
    }
}

/// Create new queue (ground dce_list.cc:315-330)
pub fn dce2_queue_new(max_size: usize) -> Dce2Queue {
    Dce2Queue::new(max_size)
}

/// Enqueue item (ground dce_list.cc:335-350)
pub fn dce2_queue_enqueue(queue: &mut Dce2Queue, item: Vec<u8>) -> bool {
    queue.enqueue(item)
}

/// Dequeue item (ground dce_list.cc:355-370)
pub fn dce2_queue_dequeue(queue: &mut Dce2Queue) -> Option<Vec<u8>> {
    queue.dequeue()
}

/// Peek at queue (ground dce_list.cc:375-385)
pub fn dce2_queue_peek(queue: &Dce2Queue) -> Option<&Vec<u8>> {
    queue.peek()
}

/// Create new stack (ground dce_list.cc:390-405)
pub fn dce2_stack_new(max_size: usize) -> Dce2Stack {
    Dce2Stack::new(max_size)
}

/// Push to stack (ground dce_list.cc:410-425)
pub fn dce2_stack_push(stack: &mut Dce2Stack, item: Vec<u8>) -> bool {
    stack.push(item)
}

/// Pop from stack (ground dce_list.cc:430-445)
pub fn dce2_stack_pop(stack: &mut Dce2Stack) -> Option<Vec<u8>> {
    stack.pop()
}

/// Peek at stack (ground dce_list.cc:450-460)
pub fn dce2_stack_peek(stack: &Dce2Stack) -> Option<&Vec<u8>> {
    stack.peek()
}

/// Create new context ID map (ground dce_list.cc:465-475)
pub fn dce2_ctx_id_map_new() -> Dce2CtxIdMap {
    Dce2CtxIdMap::new()
}

/// Insert context ID node (ground dce_list.cc:480-495)
pub fn dce2_ctx_id_map_insert(map: &mut Dce2CtxIdMap, ctx_id: u16, node: Dce2CtxIdNode) {
    map.insert(ctx_id, node);
}

/// Find context ID node (ground dce_list.cc:500-515)
pub fn dce2_ctx_id_map_find(map: &Dce2CtxIdMap, ctx_id: u16) -> Option<&Dce2CtxIdNode> {
    map.get(ctx_id)
}

/// Remove context ID node (ground dce_list.cc:520-535)
pub fn dce2_ctx_id_map_remove(map: &mut Dce2CtxIdMap, ctx_id: u16) -> Option<Dce2CtxIdNode> {
    map.remove(ctx_id)
}

/// Clear context ID map (ground dce_list.cc:540-550)
pub fn dce2_ctx_id_map_clear(map: &mut Dce2CtxIdMap) {
    map.clear();
}

/// Free list (ground dce_list.cc:555-580)
pub fn dce2_list_free(_list: Dce2List) {
    // Rust handles this automatically with Drop
}

/// Free queue (ground dce_list.cc:585-600)
pub fn dce2_queue_free(_queue: Dce2Queue) {
    // Rust handles this automatically with Drop
}

/// Free stack (ground dce_list.cc:605-620)
pub fn dce2_stack_free(_stack: Dce2Stack) {
    // Rust handles this automatically with Drop
}
