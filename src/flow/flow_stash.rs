// flow_stash — ported from flow/flow_stash.h (182 L / 5047 B, md5 0bde2734de39b1c017df836f4046f7a4)
//                                          + flow/flow_stash.cc (215 L / 6279 B, md5 e399584b39b741d23d6d7f69ea997f86)
//
// FACES LANDED (row 962, revised 2026-12-12):
//   StashGenericObject struct (h :43-:46)
//   StashItemType enum (h :48-:55)
//   StashItemVal union (h :57-:62)
//   StashItem struct (h :64-:100) — full impl with 5 ctors, dtor, get_key/get_type/get_val/get_string_capacity
//   FlowStash struct (h :125-:182) — full impl with container, reset, get/store overloads
//
// DEVIATIONS (row 962, revised 2026-12-12):
//   - Accounting: owner_flow is *mut Flow (landed 2026-12-12); reset/store_*
//     run the ground sub_mem/add_mem legs, null-guarded for tests that build
//     FlowStash::new(null) (ground would crash there).
//   - SfIp not landed — store(SfIp) is a placeholder.
//   - DataBus / AuxiliaryIpEvent not landed — store(SfIp) is a placeholder.
//   - String items: ground uses std::string*; Rust uses String (owned).

use std::collections::HashMap;
use std::os::raw::c_void;

/// Stash generic object struct (h :43-:46 `class StashGenericObject`)
/// The C face is a base class with default constructor and destructor; the Rust face is a
/// placeholder struct.
pub struct StashGenericObject;

/// Stash item type enum (h :48-:55 `enum StashItemType`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StashItemType {
    Int32 = 0,
    Uint32 = 1,
    String = 2,
    GenericObject = 3,
}

/// Stash item value union (h :57-:62 `union StashItemVal`)
/// The C face is a union with int32_val, uint32_val, str_val*, generic_obj_val*; the Rust face
/// uses an enum to mirror the tagged-union shape.
#[derive(Debug, Clone)]
pub enum StashItemVal {
    Int32(i32),
    Uint32(u32),
    String(String),
    GenericObject(*mut StashGenericObject),
}

/// Stash item struct (h :64-:100 `class StashItem`)
/// The C face has 5 constructors (int32, uint32, string, string*, generic_obj*), destructor,
/// get_key/get_type/get_val/get_string_capacity methods.
#[derive(Debug, Clone)]
pub struct StashItem {
    key: String,
    val: StashItemVal,
}

impl StashItem {
    /// ground: StashItem(const std::string& the_key, int32_t int32_val) (h :66-:70)
    pub fn new_int32(key: impl Into<String>, val: i32) -> Self {
        Self { key: key.into(), val: StashItemVal::Int32(val) }
    }

    /// ground: StashItem(const std::string& the_key, uint32_t uint32_val) (h :72-:76)
    pub fn new_uint32(key: impl Into<String>, val: u32) -> Self {
        Self { key: key.into(), val: StashItemVal::Uint32(val) }
    }

    /// ground: StashItem(const std::string& the_key, const std::string& str_val) (h :78-:82)
    pub fn new_string(key: impl Into<String>, val: impl Into<String>) -> Self {
        Self { key: key.into(), val: StashItemVal::String(val.into()) }
    }

    /// ground: StashItem(const std::string& the_key, std::string* str_val) (h :84-:88)
    /// DEVIATION: Rust takes String by value (owned); ground takes a pointer it deletes in dtor.
    pub fn new_string_owned(key: impl Into<String>, val: String) -> Self {
        Self { key: key.into(), val: StashItemVal::String(val) }
    }

    /// ground: StashItem(const std::string& the_key, StashGenericObject* obj) (h :90-:94)
    pub fn new_generic(key: impl Into<String>, obj: *mut StashGenericObject) -> Self {
        Self { key: key.into(), val: StashItemVal::GenericObject(obj) }
    }

    /// ground: const std::string& get_key() const (h :102-:103)
    pub fn get_key(&self) -> &str {
        &self.key
    }

    /// ground: StashItemType get_type() const (h :105-:106)
    pub fn get_type(&self) -> StashItemType {
        match &self.val {
            StashItemVal::Int32(_) => StashItemType::Int32,
            StashItemVal::Uint32(_) => StashItemType::Uint32,
            StashItemVal::String(_) => StashItemType::String,
            StashItemVal::GenericObject(_) => StashItemType::GenericObject,
        }
    }

    /// ground: void get_val(int32_t& int32_val) const (h :108-:109)
    /// DEVIATION: Rust returns Option<i32> instead of an out-param.
    pub fn get_val_i32(&self) -> Option<i32> {
        match &self.val {
            StashItemVal::Int32(v) => Some(*v),
            _ => None,
        }
    }

    /// ground: void get_val(uint32_t& uint32_val) const (h :111-:112)
    /// DEVIATION: Rust returns Option<u32> instead of an out-param.
    pub fn get_val_u32(&self) -> Option<u32> {
        match &self.val {
            StashItemVal::Uint32(v) => Some(*v),
            _ => None,
        }
    }

    /// ground: void get_val(std::string& str_val) const (h :114-:115)
    /// DEVIATION: Rust returns Option<String> instead of an out-param.
    pub fn get_val_string(&self) -> Option<String> {
        match &self.val {
            StashItemVal::String(v) => Some(v.clone()),
            _ => None,
        }
    }

    /// ground: void get_val(StashGenericObject*& obj_val) const (h :117-:118)
    /// DEVIATION: Rust returns Option<*mut StashGenericObject> instead of an out-param.
    pub fn get_val_generic(&self) -> Option<*mut StashGenericObject> {
        match &self.val {
            StashItemVal::GenericObject(v) => Some(*v),
            _ => None,
        }
    }

    /// ground: size_t get_string_capacity() const (h :122-:123)
    /// Body: return type == STASH_ITEM_TYPE_STRING ? val.str_val->capacity() : 0;
    /// DEVIATION: Rust String has no separate capacity; returns the string length as an
    /// approximation (ground tracks the allocated capacity of the heap-allocated string).
    pub fn get_string_capacity(&self) -> usize {
        match &self.val {
            StashItemVal::String(v) => v.len(),
            _ => 0,
        }
    }

    /// ground: size_t FlowStash::item_mem_usage(const StashItem& item) (cc :155-:164)
    /// Body: total = sizeof(StashItem) + item.get_key().capacity();
    ///       if (type == STRING) total += sizeof(string) + item.get_string_capacity();
    /// DEVIATION: sizeof(string) is not meaningful in Rust; uses 24 as a stand-in for
    /// std::string's typical SSO threshold + heap overhead.
    pub fn item_mem_usage(&self) -> usize {
        let mut total = std::mem::size_of::<StashItem>() + self.key.capacity();
        if self.get_type() == StashItemType::String {
            total += 24 + self.get_string_capacity();
        }
        total
    }
}

/// Flow stash struct (h :125-:182 `class SO_PUBLIC FlowStash`)
/// The C face has constructor/destructor, reset, 4 get overloads, 6 store overloads,
/// get_aux_ip_list.
/// DEVIATION: Rust uses a HashMap<String, StashItem> for the container instead of a
/// vector<unique_ptr<StashItem>>; ground's linear scan is O(n), Rust's is O(1).
pub struct FlowStash {
    /// ground: std::vector<std::unique_ptr<StashItem>> container; (h :172)
    /// DEVIATION: HashMap keyed by item key for O(1) lookup.
    container: HashMap<String, StashItem>,
    /// ground: Flow* const owner_flow; (h :173)
    owner_flow: *mut crate::flow::flow::Flow,
}

impl FlowStash {
    /// ground: explicit FlowStash(Flow* f) : owner_flow(f) { } (h :130)
    pub fn new(owner_flow: *mut crate::flow::flow::Flow) -> Self {
        Self {
            container: HashMap::new(),
            owner_flow,
        }
    }

    /// Post-construction owner attach. DEVIATION: ground sets owner_flow via the
    /// ctor (`FlowStash stash{this}` at flow.h:496); Rust cannot form a
    /// self-pointer inside Flow's struct literal, so Flow::new() calls this
    /// after the Flow exists. The seat is a raw pointer, so no borrow conflict.
    pub fn set_owner(&mut self, owner_flow: *mut crate::flow::flow::Flow) {
        self.owner_flow = owner_flow;
    }

    /// ground: void reset(); (h :135, cc :47-:58)
    /// Body: for each item, owner_flow->sub_mem(item_mem_usage(*up)); container.clear();
    /// DEVIATION: sub_mem leg is null-guarded (tests build FlowStash::new(null);
    /// ground would crash there).
    pub fn reset(&mut self) {
        // ground cc :50-:52: for (const auto& up : container)
        //                      if (up) owner_flow->sub_mem(item_mem_usage(*up));
        unsafe {
            if !self.owner_flow.is_null() {
                for item in self.container.values() {
                    (*self.owner_flow).sub_mem(item.item_mem_usage());
                }
            }
        }
        // ground cc :54: container.clear();
        self.container.clear();
    }

    /// ground: bool get(const std::string& key, int32_t& val) const (h :137)
    /// DEVIATION: Rust returns Option<i32> instead of an out-param.
    pub fn get_i32(&self, key: &str) -> Option<i32> {
        self.container.get(key).and_then(|item| item.get_val_i32())
    }

    /// ground: bool get(const std::string& key, uint32_t& val) const (h :138)
    /// DEVIATION: Rust returns Option<u32> instead of an out-param.
    pub fn get_u32(&self, key: &str) -> Option<u32> {
        self.container.get(key).and_then(|item| item.get_val_u32())
    }

    /// ground: bool get(const std::string& key, std::string& val) const (h :139)
    /// DEVIATION: Rust returns Option<String> instead of an out-param.
    pub fn get_string(&self, key: &str) -> Option<String> {
        self.container.get(key).and_then(|item| item.get_val_string())
    }

    /// ground: bool get(const std::string& key, StashGenericObject*& val) const (h :140)
    /// DEVIATION: Rust returns Option<*mut StashGenericObject> instead of an out-param.
    pub fn get_generic(&self, key: &str) -> Option<*mut StashGenericObject> {
        self.container.get(key).and_then(|item| item.get_val_generic())
    }

    /// Shared accounting for the store_* overloads (ground `internal_store`,
    /// cc :124-:149). On a duplicate key the old item's footprint is sub_mem'd,
    /// the new item's is add_mem'd. Null-owner guard: tests build
    /// FlowStash::new(null); ground would crash dereferencing a null owner.
    fn insert_accounted(&mut self, key_str: String, item: StashItem) {
        let usage = item.item_mem_usage();
        // HashMap::insert returns the replaced value (ground lower_item).
        let old_item = self.container.insert(key_str, item);
        unsafe {
            if !self.owner_flow.is_null() {
                // ground cc :140: owner_flow->sub_mem(item_mem_usage(*lower_item));
                if let Some(ref old) = old_item {
                    (*self.owner_flow).sub_mem(old.item_mem_usage());
                }
                // ground cc :148: owner_flow->add_mem(item_mem_usage(*new_item));
                (*self.owner_flow).add_mem(usage);
            }
        }
    }

    /// ground: void store(const std::string& key, int32_t val); (h :142)
    /// DEVIATION: routes through insert_accounted for the add_mem/sub_mem legs.
    pub fn store_i32(&mut self, key: impl Into<String>, val: i32) {
        let key_str = key.into();
        let item = StashItem::new_int32(&key_str, val);
        self.insert_accounted(key_str, item);
    }

    /// ground: void store(const std::string& key, uint32_t val); (h :143)
    pub fn store_u32(&mut self, key: impl Into<String>, val: u32) {
        let key_str = key.into();
        let item = StashItem::new_uint32(&key_str, val);
        self.insert_accounted(key_str, item);
    }

    /// ground: void store(const std::string& key, const std::string& val); (h :144)
    pub fn store_string(&mut self, key: impl Into<String>, val: impl Into<String>) {
        let key_str = key.into();
        let item = StashItem::new_string(&key_str, val);
        self.insert_accounted(key_str, item);
    }

    /// ground: void store(const std::string& key, std::string* val); (h :145)
    /// DEVIATION: Rust takes String by value (owned); ground takes a pointer it deletes in dtor.
    pub fn store_string_owned(&mut self, key: impl Into<String>, val: String) {
        let key_str = key.into();
        let item = StashItem::new_string_owned(&key_str, val);
        self.insert_accounted(key_str, item);
    }

    /// ground: void store(const std::string& key, StashGenericObject* val); (h :146)
    pub fn store_generic(&mut self, key: impl Into<String>, val: *mut StashGenericObject) {
        let key_str = key.into();
        let item = StashItem::new_generic(&key_str, val);
        self.insert_accounted(key_str, item);
    }

    /// ground: bool store(const snort::SfIp&, const SnortConfig*); (h :148)
    /// DEVIATION: SfIp and SnortConfig not landed; placeholder returns false.
    pub fn store_sfip(&mut self, _ip: *mut c_void, _sc: *mut c_void) -> bool {
        false
    }

    /// ground: const std::list<snort::SfIp>* get_aux_ip_list() const; (h :150)
    /// DEVIATION: std::list<SfIp> not landed; placeholder returns null.
    pub fn get_aux_ip_list(&self) -> *mut c_void {
        std::ptr::null_mut()
    }

    /// Check if the stash is empty (ground has no explicit empty() but the
    /// container vector's empty() is implied by the reset/clear pattern).
    pub fn is_empty(&self) -> bool {
        self.container.is_empty()
    }
}