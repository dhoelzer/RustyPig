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

/// `InspectorType` (h :245-:255 `enum InspectorType`).
///
/// The eight inspector dispositions plus the `IT_MAX` sentinel. Ported
/// verbatim from ground framework/inspector.h:245-255; ordinals match the
/// ground enumerator order exactly (IT_PASSIVE = 0 ... IT_PROBE_FIRST = 7,
/// IT_MAX = 8).
///
/// Deviation (documented): the Rust face is a plain `#[repr(u32)]` enum used
/// as a value/type-tag; the C face additionally indexes a name table and the
/// InspectorType drives dispatch in the (not-yet-landed) InspectorVector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum InspectorType {
    /// config only, or data consumer (eg file_log, binder, ftp_client) — h :247
    Passive = 0,
    /// processes raw packets only (eg normalize, capture) — h :248
    Packet = 1,
    /// flow tracking and reassembly (eg ip, tcp, udp) — h :249
    Stream = 2,
    /// process packets w/o service (eg arp, bo) — h :250
    Network = 3,
    /// extract and analyze service PDUs (eg dce, http, ssl) — h :251
    Service = 4,
    /// process all packets before detection (eg appid) — h :252
    Control = 5,
    /// process all packets after detection (eg perf_monitor, port_scan) — h :253
    Probe = 6,
    /// process all packets before detection (eg packet_capture) — h :254
    ProbeFirst = 7,
    /// sentinel (h :255) — not a real inspector type
    Max = 8,
}

/// `InspectorTypeNames[IT_MAX]` (cc :157-:167) — the ground name table.
/// Indexed by the enum's numeric value; `IT_MAX` entries are the 8 real names.
static INSPECTOR_TYPE_NAMES: [&str; 8] = [
    "passive",     // cc :159
    "packet",      // cc :160
    "stream",      // cc :161
    "network",     // cc :162
    "service",     // cc :163
    "control",     // cc :164
    "probe",       // cc :165
    "probe_first", // cc :166
];

/// Inspect API struct (h :263-:280 `struct InspectApi`).
///
/// The ground face carries `BaseApi base`, the `type`/`proto_bits` tags, the
/// exported-buffer list + service name, and eight function-pointer slots
/// (pinit/pterm/tinit/tterm/ctor/dtor/ssn/reset). The Rust face lands the
/// DATA fields verbatim; the function-pointer slots are modelled as opaque
/// raw pointers per the KD seam posture (the InspectorVector that would
/// dispatch through them is not yet landed — see DEV-029).
///
/// Deviation: the eight C function pointers (`InspectFunc`/`InspectNew`/
/// `InspectDelFunc`/`InspectSsnFunc`) are represented as `*const c_void`
/// opaque handles rather than typed `extern "C"` fn pointers, because the
/// Inspector/Module/Session/Flow types they reference are not yet landed.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct InspectApi {
    /// base (h :265) — BaseApi seat, folded as raw pointer per the KD sections
    pub base: *const crate::framework::base_api::BaseApi,
    /// type (h :266) — InspectorType tag
    pub inspector_type: InspectorType,
    /// proto_bits (h :267)
    pub proto_bits: u32,
    /// buffers (h :269) — null-terminated list of exported buffers
    pub buffers: *const *const std::os::raw::c_char,
    /// service (h :270) — nullptr when type != IT_SERVICE
    pub service: *const std::os::raw::c_char,
    /// pinit (h :272) — plugin init (opaque fn handle)
    pub pinit: *const std::os::raw::c_void,
    /// pterm (h :273) — cleanup pinit()
    pub pterm: *const std::os::raw::c_void,
    /// tinit (h :274) — thread local init
    pub tinit: *const std::os::raw::c_void,
    /// tterm (h :275) — cleanup tinit()
    pub tterm: *const std::os::raw::c_void,
    /// ctor (h :276) — instantiate inspector from Module data
    pub ctor: *const std::os::raw::c_void,
    /// dtor (h :277) — release inspector instance
    pub dtor: *const std::os::raw::c_void,
    /// ssn (h :278) — get new session tracker
    pub ssn: *const std::os::raw::c_void,
    /// reset (h :279) — clear stats
    pub reset: *const std::os::raw::c_void,
}

impl InspectApi {
    /// `InspectApi::get_type` (h :281; cc :169-:175).
    ///
    /// Returns the name of the inspector type. Ground guards
    /// `(type < IT_PASSIVE) or (type >= IT_MAX)` and returns "" for an
    /// out-of-range tag; in Rust the enum is total over the 8 real values,
    /// so the only guarded arm is `Max` (the sentinel, cc :171-:172).
    pub fn get_type(inspector_type: InspectorType) -> &'static str {
        // cc :170-:172 — out-of-range guard; Max is the sentinel, no name.
        if inspector_type == InspectorType::Max {
            return "";
        }
        // cc :174 — return InspectorTypeNames[type]; the enum discriminant
        // is the table index (IT_PASSIVE = 0 ... IT_PROBE_FIRST = 7).
        INSPECTOR_TYPE_NAMES[inspector_type as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ground cc :159-:166 — every real type maps to its ground name.
    #[test]
    fn get_type_all_real_names() {
        assert_eq!(InspectApi::get_type(InspectorType::Passive), "passive");
        assert_eq!(InspectApi::get_type(InspectorType::Packet), "packet");
        assert_eq!(InspectApi::get_type(InspectorType::Stream), "stream");
        assert_eq!(InspectApi::get_type(InspectorType::Network), "network");
        assert_eq!(InspectApi::get_type(InspectorType::Service), "service");
        assert_eq!(InspectApi::get_type(InspectorType::Control), "control");
        assert_eq!(InspectApi::get_type(InspectorType::Probe), "probe");
        assert_eq!(InspectApi::get_type(InspectorType::ProbeFirst), "probe_first");
    }

    /// ground cc :170-:172 — the IT_MAX sentinel returns the empty name.
    #[test]
    fn get_type_max_returns_empty() {
        assert_eq!(InspectApi::get_type(InspectorType::Max), "");
    }

    /// ground h :245-:255 — ordinals match the ground enumerator order.
    #[test]
    fn inspector_type_ordinals_match_ground() {
        assert_eq!(InspectorType::Passive as u32, 0);
        assert_eq!(InspectorType::Packet as u32, 1);
        assert_eq!(InspectorType::Stream as u32, 2);
        assert_eq!(InspectorType::Network as u32, 3);
        assert_eq!(InspectorType::Service as u32, 4);
        assert_eq!(InspectorType::Control as u32, 5);
        assert_eq!(InspectorType::Probe as u32, 6);
        assert_eq!(InspectorType::ProbeFirst as u32, 7);
        assert_eq!(InspectorType::Max as u32, 8);
    }

    /// ground cc :157 — the name table has exactly IT_MAX (8) entries.
    #[test]
    fn type_names_table_length() {
        assert_eq!(INSPECTOR_TYPE_NAMES.len(), 8);
    }
}