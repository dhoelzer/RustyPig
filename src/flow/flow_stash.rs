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

/// Stash key for the auxiliary-IP fifo (cc :151 `#define STASH_AUX_IP "aux_ip"`).
const STASH_AUX_IP: &str = "aux_ip";

/// Stash generic object struct (h :43-:46 `class StashGenericObject`)
/// The C face is a base class with default constructor and destructor; the Rust face is a
/// placeholder struct.
pub struct StashGenericObject;

/// ground: class AuxIPStashItem : public StashGenericObject (cc :153-:176)
/// A FIFO of at most `sc->max_aux_ip` addresses. `update` appends an address
/// unless it is already present; the oldest entry is popped when the FIFO is
/// full. DEVIATION: ground stores this as a heap object behind a
/// `StashGenericObject*` in the container; Rust models it as a `Box` value
/// wrapped in a raw pointer so the container's raw-pointer contract holds and
/// the item can be downcast by `as_mut()` on the way back out.
pub struct AuxIPStashItem {
    /// ground: list<snort::SfIp> aux_ip_fifo; (cc :174)
    /// DEVIATION: std::deque/list -> Vec<SfIp>; index 0 is the newest.
    aux_ip_fifo: Vec<crate::sfip::sf_ip::SfIp>,
}

impl AuxIPStashItem {
    /// ground: bool update(const SfIp& ip, const SnortConfig* sc) (cc :156-:169)
    pub fn update(&mut self, ip: &crate::sfip::sf_ip::SfIp, max_aux_ip: i16) -> bool {
        // ground cc :157-:160: if the address is already present, nothing to do.
        for existing in self.aux_ip_fifo.iter() {
            // ground uses SfIp::operator== == fast_equals_raw (sf_ip.h :458-:460).
            if existing.fast_equals_raw(ip) {
                return false;
            }
        }
        // ground cc :162-:163: while (fifo.size() >= max_aux_ip) pop the oldest.
        while (self.aux_ip_fifo.len() as i64) >= max_aux_ip as i64 {
            self.aux_ip_fifo.pop();
        }
        // ground cc :165: fifo.emplace_front(ip) — newest at the front.
        self.aux_ip_fifo.insert(0, ip.clone());
        true
    }

    /// ground: const list<snort::SfIp>& get_aux_ip_list() const (cc :171-:172)
    pub fn get_aux_ip_list(&self) -> &Vec<crate::sfip::sf_ip::SfIp> {
        &self.aux_ip_fifo
    }
}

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

    /// ground: bool store(const snort::SfIp&, const SnortConfig*); (h :148, cc :178-:206)
    /// Appends the address to the aux-IP FIFO (bounded by sc->max_aux_ip), then
    /// publishes the AUXILIARY_IP event. Returns false when max_aux_ip < 0 or the
    /// address is already present. DEVIATION: DataBus::publish is a placeholder,
    /// so the AUXILIARY_IP publish leg is a no-op.
    pub fn store_sfip(&mut self, ip: &crate::sfip::sf_ip::SfIp, sc: *const crate::main::snort_configp::SnortConfig) -> bool {
        // ground cc :180-:181: if (!sc) sc = SnortConfig::get_conf();
        // Rust: read max_aux_ip once. `sc` null or absent -> fall back to the
        // thread-local conf seat.
        let max_aux_ip: i16 = unsafe {
            if !sc.is_null() {
                (*sc).max_aux_ip
            } else {
                crate::main::snort_configp::SnortConfig::get_conf()
                    .map(|c| c.borrow().max_aux_ip)
                    .unwrap_or(0)
            }
        };
        // ground cc :183-:184: if (sc->max_aux_ip < 0) return false;
        if max_aux_ip < 0 {
            return false;
        }
        if max_aux_ip > 0 {
            // ground cc :188-:195: get or create the AuxIPStashItem under STASH_AUX_IP.
            // DEVIATION: the container holds a raw StashGenericObject* that is
            // actually a Box<AuxIPStashItem>; leak it here (never freed — matches
            // the deferred-free posture of the rest of the stash port).
            let existing = self.get_generic(STASH_AUX_IP);
            if existing.is_none() {
                let item = Box::into_raw(Box::new(AuxIPStashItem { aux_ip_fifo: Vec::new() }));
                self.store_generic(STASH_AUX_IP, item as *mut StashGenericObject);
            }
            // ground cc :197-:199: if (!item->update(ip, sc)) return false;
            let ptr = self
                .get_generic(STASH_AUX_IP)
                .expect("aux_ip stash item was just stored")
                .cast::<AuxIPStashItem>();
            let updated = unsafe { (*ptr).update(ip, max_aux_ip) };
            if !updated {
                return false;
            }
        }
        // ground cc :203-:204: publish AUXILIARY_IP event (DataBus is a no-op).
        // DEVIATION: AuxiliaryIpEvent + DataBus publish not landed; skipped.
        let _ = (crate::file_api::file_lib::INTRINSIC_PUB_ID,
                 crate::pub_sub::intrinsic_event_ids::IntrinsicEventIds::AUXILIARY_IP);
        true
    }

    /// ground: const std::list<snort::SfIp>* get_aux_ip_list() const; (h :150, cc :208-:214)
    /// DEVIATION: std::list<SfIp> not landed; returns a raw pointer to a leaked
    /// Vec<SfIp> snapshot (ground returns a pointer into the stash item). Null
    /// when no aux-IP item is present.
    pub fn get_aux_ip_list(&self) -> *mut Vec<crate::sfip::sf_ip::SfIp> {
        let ptr = match self.get_generic(STASH_AUX_IP) {
            Some(p) => p,
            None => return std::ptr::null_mut(),
        };
        let item = unsafe { &*(ptr.cast::<AuxIPStashItem>()) };
        Box::into_raw(Box::new(item.get_aux_ip_list().clone()))
    }

    /// Check if the stash is empty (ground has no explicit empty() but the
    /// container vector's empty() is implied by the reset/clear pattern).
    pub fn is_empty(&self) -> bool {
        self.container.is_empty()
    }
}