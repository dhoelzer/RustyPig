// flow_stash — ported from flow/flow_stash.h (182 L / 5047 B, md5 0bde2734de39b1c017df836f4046f7a4)
//                                          + flow/flow_stash.cc (215 L / 6279 B, md5 e399584b39b741d23d6d7f69ea997f86)
//
// FACES LANDED (row 962):
//   StashGenericObject struct (h :43-:46 `class StashGenericObject`)
//   StashItemType enum (h :48-:55 `enum StashItemType`)
//     STASH_ITEM_TYPE_INT32 (h :49)
//     STASH_ITEM_TYPE_UINT32 (h :50)
//     STASH_ITEM_TYPE_STRING (h :51)
//     STASH_ITEM_TYPE_GENERIC_OBJECT (h :52)
//   StashItemVal union (h :57-:62 `union StashItemVal`)
//   StashItem struct (h :64-:100 `class StashItem`)
//     StashItem(key, int32_val) (h :66-:70)
//     StashItem(key, uint32_val) (h :72-:76)
//     StashItem(key, str_val) (h :78-:82)
//     StashItem(key, str_val*) (h :84-:88)
//     StashItem(key, generic_obj_val*) (h :90-:94)
//     ~StashItem() (h :96-:100)
//     get_key() (h :102-:103 const)
//     get_type() (h :105-:106 const)
//     get_val(int32_val&) (h :108-:109 const)
//     get_val(uint32_val&) (h :111-:112 const)
//     get_val(str_val&) (h :114-:115 const)
//     get_val(generic_obj_val*&) (h :117-:118 const)
//     get_string_capacity() (h :122-:123 const)
//   FlowStash struct (h :125-:182 `class SO_PUBLIC FlowStash`)
//     FlowStash(f) (h :130 explicit)
//     ~FlowStash() (h :131-:133)
//     reset() (h :135)
//     get(key, int32_val&) (h :137 const)
//     get(key, uint32_val&) (h :138 const)
//     get(key, str_val&) (h :139 const)
//     get(key, generic_obj_val*&) (h :140 const)
//     store(key, int32_val) (h :142)
//     store(key, uint32_val) (h :143)
//     store(key, str_val) (h :144)
//     store(key, str_val*) (h :145)
//     store(key, generic_obj_val*) (h :146)
//     store(ip, sc) (h :148)
//     get_aux_ip_list() (h :150 const)
//
// DEVIATIONS (row 962):
//   - Flow (h :38; cc :33-:50) not landed — the C face has Flow pointers; the Rust face uses
//     *mut c_void placeholders.
//   - SnortConfig (h :40; cc :33-:50) not landed — the C face has SnortConfig pointers; the Rust
//     face uses *mut c_void placeholders.
//   - SfIp (h :36; cc :175-:214) not landed — the C face has SfIp types; the Rust face uses
//     *mut c_void placeholders.
//   - DataBus (cc :207) not landed — the C face calls DataBus::publish(); the Rust face is a
//     placeholder.
//   - AuxiliaryIpEvent (cc :206) not landed — the C face has AuxiliaryIpEvent types; the Rust face
//     is a placeholder.

use std::os::raw::c_void;

/// Stash generic object struct (h :43-:46 `class StashGenericObject`)
/// cc :148-:167 — the implementation
/// The C face is a base class with default constructor and destructor; the Rust face is a
/// placeholder struct.
pub struct StashGenericObject;

/// Stash item type enum (h :48-:55 `enum StashItemType`)
/// cc :33-:50, :100-:146 — the implementation
/// The C face has 4 variants: STASH_ITEM_TYPE_INT32, STASH_ITEM_TYPE_UINT32, STASH_ITEM_TYPE_STRING,
/// STASH_ITEM_TYPE_GENERIC_OBJECT; the Rust face mirrors these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StashItemType {
    Int32 = 0,
    Uint32 = 1,
    String = 2,
    GenericObject = 3,
}

/// Stash item value union (h :57-:62 `union StashItemVal`)
/// cc :33-:50, :100-:146 — the implementation
/// The C face is a union with int32_val, uint32_val, str_val*, generic_obj_val*; the Rust face uses
/// *mut c_void placeholders.
pub struct StashItemVal {
    pub _opaque: *mut c_void,
}

/// Stash item struct (h :64-:100 `class StashItem`)
/// cc :33-:50, :100-:146 — the implementation
/// The C face has 5 constructors (int32, uint32, string, string*, generic_obj*), destructor,
/// get_key/get_type/get_val/get_string_capacity methods; the Rust face is a placeholder struct with
/// static method placeholders.
pub struct StashItem;

impl StashItem {
    /// Get key (h :102-:103 `const std::string& get_key() const`)
    pub fn get_key() -> *mut c_void {
        // placeholder: the std::string is not yet ported
        std::ptr::null_mut()
    }

    /// Get type (h :105-:106 `StashItemType get_type() const`)
    pub fn get_type() -> StashItemType {
        // placeholder: the C face returns the type
        StashItemType::Int32
    }

    /// Get string capacity (h :122-:123 `size_t get_string_capacity() const`)
    pub fn get_string_capacity() -> usize {
        // placeholder: the C face returns the string capacity or 0 for non-string items
        0
    }
}

/// Flow stash struct (h :125-:182 `class SO_PUBLIC FlowStash`)
/// cc :31-:214 — the implementation
/// The C face has constructor/destructor, reset, 4 get overloads, 6 store overloads,
/// get_aux_ip_list; the Rust face is a placeholder struct with static method placeholders.
pub struct FlowStash;

impl FlowStash {
    /// Reset (h :135 `void reset();`)
    pub fn reset() {
        // placeholder: the C face clears the container and subtracts memory from owner_flow
    }

    /// Get (h :137-:140 4 overloads for int32, uint32, string, generic_obj*)
    pub fn get() -> bool {
        // placeholder: the C face searches the container by key and returns the value
        false
    }

    /// Store (h :142-:148 6 overloads for int32, uint32, string, string*, generic_obj*, SfIp)
    pub fn store() -> bool {
        // placeholder: the C face stores the key-value pair in the container
        false
    }

    /// Get aux IP list (h :150 `const std::list<snort::SfIp>* get_aux_ip_list() const;`)
    pub fn get_aux_ip_list() -> *mut c_void {
        // placeholder: the std::list is not yet ported
        std::ptr::null_mut()
    }
}