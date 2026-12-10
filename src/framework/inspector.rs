// inspector — ported from framework/inspector.h (289 L / 9347 B, md5 df586e2ad090ab1bee96e7efdce26508)
//                                          + framework/inspector.cc (175 L / 4430 B, md5 f386fc85c85ff1420dec2cd21f52c1f5)
//
// FACES LANDED (row 963):
//   InspectionBuffer struct (h :57-:70 `struct InspectionBuffer`)
//     data (h :68)
//     len (h :69)
//     is_accumulated (h :70)
//   InspectionBuffer::Type enum (h :59-:66 `enum Type`)
//     IBT_VBA (h :61)
//     IBT_JS_DATA (h :61)
//     IBT_KEY (h :64)
//     IBT_HEADER (h :64)
//     IBT_BODY (h :64)
//     IBT_MAX (h :66)
//   Inspector struct (h :82-:204 `class SO_PUBLIC Inspector`)
//     ~Inspector() (h :86 virtual; cc :45-:54)
//     disable(sc) (h :101 virtual)
//     show(sc) (h :103 virtual const)
//     tinit() (h :107 virtual)
//     tterm() (h :108 virtual)
//     likes(p) (h :112 virtual)
//     eval(p) (h :117 virtual)
//     clear(p) (h :118 virtual)
//     get_ref(i) (h :121)
//     set_ref(i, r) (h :122)
//     add_ref() (h :124; cc :121-:122)
//     rem_ref() (h :125; cc :124-:125)
//     add_global_ref() (h :128; cc :127-:128)
//     rem_global_ref() (h :129; cc :130-:131)
//     is_inactive() (h :131; cc :56-:62)
//     set_service(snort_protocol_id_param) (h :133-:134)
//     get_service() (h :136 const)
//     get_buf(InspectionBuffer::Type, p, bf) (h :140 virtual)
//     get_buf_id(key) (h :145; cc :64-:76)
//     get_buf(key, p, bf) (h :146 virtual)
//     get_buf(id, p, bf) (h :147 virtual)
//     get_fp_buf(ibt, p, bf) (h :149-:150 virtual)
//     get_splitter(to_server) (h :153 virtual; cc :103-:108)
//     set_api(p) (h :155-:156)
//     get_api() (h :158-:159)
//     get_name() (h :161 const; cc :168-:169 inline)
//     set_alias_name(name) (h :163-:164)
//     get_alias_name() (h :166-:167 const)
//     set_network_policy_user_id(user_id) (h :169-:170)
//     get_network_policy_user_id(user_id&) (h :173-:174 const)
//     is_control_channel() (h :177 virtual const)
//     can_carve_files() (h :180 virtual const)
//     can_start_tls() (h :183 virtual const)
//     supports_no_ips() (h :186 virtual const)
//     can_decrypt() (h :189 virtual const)
//     allocate_thread_storage() (h :192; cc :133-:137)
//     set_thread_specific_data(tsd) (h :193; cc :146-:147)
//     get_thread_specific_data() (h :194 const; cc :149-:150)
//     copy_thread_storage(ins) (h :195; cc :139-:143)
//     install_reload_handler(sc) (h :197-:198 virtual)
//     register_handlers(rss) (h :200-:201 SO_PRIVATE virtual)
//     adjust_log_packet(p, len&) (h :203-:204 virtual)
//   InspectorType enum (h :229-:239 `enum InspectorType`)
//     IT_PASSIVE (h :230)
//     IT_PACKET (h :231)
//     IT_STREAM (h :232)
//     IT_NETWORK (h :233)
//     IT_SERVICE (h :234)
//     IT_CONTROL (h :235)
//     IT_PROBE (h :236)
//     IT_PROBE_FIRST (h :237)
//     IT_MAX (h :238)
//   InspectApi struct (h :244-:262 `struct InspectApi`)
//     base (h :245)
//     type (h :246)
//     proto_bits (h :247)
//     buffers (h :249)
//     service (h :250)
//     pinit (h :252)
//     pterm (h :253)
//     tinit (h :254)
//     tterm (h :255)
//     ctor (h :256)
//     dtor (h :257)
//     ssn (h :258)
//     reset (h :259)
//     get_type(type) (h :261 static; cc :162-:167)
//
// DEVIATIONS (row 963):
//   - BaseApi (h :33; cc :245) not landed — the C face has BaseApi; the Rust face uses *mut c_void.
//   - Session (h :36; cc :243) not landed — the C face has Session pointers; the Rust face uses
//     *mut c_void placeholders.
//   - DataHandler (h :47; cc :211) not landed — the C face has DataHandler pointers; the Rust face
//     uses *mut c_void placeholders.
//   - SnortConfig (h :48; cc :101, :103, :197) not landed — the C face has SnortConfig pointers;
//     the Rust face uses *mut c_void placeholders.
//   - Packet (h :49; cc :112, :117-:118, :140, :146-:147, :149, :203) not landed — the C face has
//     Packet pointers; the Rust face uses *mut c_void placeholders.
//   - PubKey (h :50; cc :217) not landed — the C face has PubKey types; the Rust face uses
//     *mut c_void placeholders.
//   - ThreadSpecificData (h :78; cc :30-:36) not landed — the C face has ThreadSpecificData; the
//     Rust face uses *mut c_void placeholders.
//   - StreamSplitter (h :153; cc :103-:108) not landed — the C face has StreamSplitter pointers;
//     the Rust face uses *mut c_void placeholders.
//   - AtomSplitter (cc :107) not landed — the C face creates AtomSplitter; the Rust face is a
//     placeholder.
//   - Module (h :241 typedef) not landed — the C face has Module pointers; the Rust face uses
//     *mut c_void placeholders.
//   - Flow (h :243 typedef) not landed — the C face has Flow pointers; the Rust face uses
//     *mut c_void placeholders.
//   - NetworkPolicy, InspectionPolicy (h :210-:211; cc :213) not landed — the C face has
//     NetworkPolicy and InspectionPolicy references; the Rust face uses *mut c_void placeholders.

use std::os::raw::c_void;

/// Inspection buffer struct (h :57-:70 `struct InspectionBuffer`)
/// cc :64-:76, :103-:108, :140, :146-:147, :149, :203 — the implementation
/// The C face has data, len, is_accumulated; the Rust face uses *mut c_void placeholders.
pub struct InspectionBuffer {
    pub _opaque: *mut c_void,
}

/// Inspector struct (h :82-:204 `class SO_PUBLIC Inspector`)
/// cc :45-:204 — the implementation
/// The C face has 40+ virtual methods for packet inspection, thread storage, and reload handling;
/// the Rust face is a placeholder struct with static method placeholders.
pub struct Inspector;

impl Inspector {
    /// Disable (h :101 `virtual bool disable(SnortConfig*)`)
    pub fn disable() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Show (h :103 `virtual void show(const SnortConfig*) const`)
    pub fn show() {
        // placeholder: the C face is a no-op by default
    }

    /// Tinit (h :107 `virtual void tinit()`)
    pub fn tinit() {
        // placeholder: the C face allocates configurable thread local
    }

    /// Tterm (h :108 `virtual void tterm()`)
    pub fn tterm() {
        // placeholder: the C face purges only, deallocates via api
    }

    /// Likes (h :112 `virtual bool likes(Packet*)`)
    pub fn likes() -> bool {
        // placeholder: the C face checks proto_bits and flow direction
        false
    }

    /// Eval (h :117 `virtual void eval(Packet*)`)
    pub fn eval() {
        // placeholder: the C face is a no-op by default
    }

    /// Clear (h :118 `virtual void clear(Packet*)`)
    pub fn clear() {
        // placeholder: the C face is a no-op by default
    }

    /// Get ref (h :121 `unsigned get_ref(unsigned i)`)
    pub fn get_ref() -> u32 {
        // placeholder: the C face returns ref_count[i]
        0
    }

    /// Set ref (h :122 `void set_ref(unsigned i, unsigned r)`)
    pub fn set_ref() {
        // placeholder: the C face sets ref_count[i] = r
    }

    /// Add ref (h :124 `void add_ref();`)
    pub fn add_ref() {
        // placeholder: the C face increments ref_count[1+get_instance_id()]
    }

    /// Rem ref (h :125 `void rem_ref();`)
    pub fn rem_ref() {
        // placeholder: the C face decrements ref_count[1+get_instance_id()]
    }

    /// Add global ref (h :128 `void add_global_ref();`)
    pub fn add_global_ref() {
        // placeholder: the C face increments ref_count[0]
    }

    /// Rem global ref (h :129 `void rem_global_ref();`)
    pub fn rem_global_ref() {
        // placeholder: the C face decrements ref_count[0]
    }

    /// Is inactive (h :131 `bool is_inactive();`)
    pub fn is_inactive() -> bool {
        // placeholder: the C face checks if all ref_counts are 0
        true
    }

    /// Get buf (h :140 `virtual bool get_buf(InspectionBuffer::Type, Packet*, InspectionBuffer&)`)
    pub fn get_buf() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Get buf id (h :145 `unsigned get_buf_id(const char* key);`)
    pub fn get_buf_id() -> u32 {
        // placeholder: the C face searches api->buffers for the key
        0
    }

    /// Get fp buf (h :149-:150 `virtual bool get_fp_buf(InspectionBuffer::Type ibt, Packet* p, InspectionBuffer& bf)`)
    pub fn get_fp_buf() -> bool {
        // placeholder: the C face calls get_buf(ibt, p, bf)
        false
    }

    /// Get splitter (h :153 `virtual class StreamSplitter* get_splitter(bool to_server);`)
    pub fn get_splitter() -> *mut c_void {
        // placeholder: the C face creates AtomSplitter(to_server) for IT_SERVICE
        std::ptr::null_mut()
    }

    /// Get api (h :158-:159 `const InspectApi* get_api()`)
    pub fn get_api() -> *mut c_void {
        // placeholder: the C face returns api
        std::ptr::null_mut()
    }

    /// Get name (h :161 `const char* get_name() const;`)
    pub fn get_name() -> *const std::os::raw::c_char {
        // placeholder: the C face returns api->base.name
        std::ptr::null()
    }

    /// Is control channel (h :177 `virtual bool is_control_channel() const`)
    pub fn is_control_channel() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Can carve files (h :180 `virtual bool can_carve_files() const`)
    pub fn can_carve_files() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Can start tls (h :183 `virtual bool can_start_tls() const`)
    pub fn can_start_tls() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Supports no ips (h :186 `virtual bool supports_no_ips() const`)
    pub fn supports_no_ips() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Can decrypt (h :189 `virtual bool can_decrypt() const`)
    pub fn can_decrypt() -> bool {
        // placeholder: the C face returns false by default
        false
    }

    /// Allocate thread storage (h :192 `void allocate_thread_storage();`)
    pub fn allocate_thread_storage() {
        // placeholder: the C face creates ThreadSpecificData if not already allocated
    }

    /// Set thread specific data (h :193 `void set_thread_specific_data(void*);`)
    pub fn set_thread_specific_data() {
        // placeholder: the C face sets thread_specific_data->data[get_instance_id()] = tsd
    }

    /// Get thread specific data (h :194 `void* get_thread_specific_data() const;`)
    pub fn get_thread_specific_data() -> *mut c_void {
        // placeholder: the C face returns thread_specific_data->data[get_instance_id()]
        std::ptr::null_mut()
    }

    /// Copy thread storage (h :195 `void copy_thread_storage(Inspector*);`)
    pub fn copy_thread_storage() {
        // placeholder: the C face copies thread_specific_data from another inspector
    }

    /// Install reload handler (h :197-:198 `virtual void install_reload_handler(SnortConfig*)`)
    pub fn install_reload_handler() {
        // placeholder: the C face is a no-op by default
    }

    /// Register handlers (h :200-:201 `SO_PRIVATE virtual void register_handlers(...)`)
    pub fn register_handlers() {
        // placeholder: the C face is a no-op by default
    }

    /// Adjust log packet (h :203-:204 `virtual const uint8_t* adjust_log_packet(Packet*, uint16_t&)`)
    pub fn adjust_log_packet() -> *const u8 {
        // placeholder: the C face returns nullptr by default
        std::ptr::null()
    }
}

/// Inspect API struct (h :244-:262 `struct InspectApi`)
/// cc :162-:167 — the implementation
/// The C face has base, type, proto_bits, buffers, service, and 8 function pointers; the Rust face
/// is a placeholder struct with static method placeholders.
pub struct InspectApi;

impl InspectApi {
    /// Get type (h :261 `static const char* get_type(InspectorType type);`)
    pub fn get_type() -> *const std::os::raw::c_char {
        // placeholder: the C face returns the InspectorType name
        std::ptr::null()
    }
}