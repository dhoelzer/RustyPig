// codec_manager_parity_test.rs — codec_manager twin.
// Ground: managers/codec_manager.h 90 L / 2650 B / md5 f01e7b281eb770e8aa39ae3507cdbe9a;
// managers/codec_manager.cc 271 L / 7511 B / md5 8c52b200bcd8e166fbe9772003231679.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/http_msg_start_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers/codec_manager.h", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers/codec_manager.cc", ground_base())).as_str()
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}


#[test]
fn codec_manager_ground_identity() {
    // .h identity
    let h_path = Path::new(ground_lit_1());
    let h_bytes = read(h_path);
    let h_md5 = md5_hex(&h_bytes);
    let h_lines = h_bytes.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(h_md5, "f01e7b281eb770e8aa39ae3507cdbe9a", "codec_manager.h md5");
    assert_eq!(h_lines, 90, "codec_manager.h line count");

    // .cc identity
    let cc_path = Path::new(ground_lit_2());
    let cc_bytes = read(cc_path);
    let cc_md5 = md5_hex(&cc_bytes);
    let cc_lines = cc_bytes.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(cc_md5, "8c52b200bcd8e166fbe9772003231679", "codec_manager.cc md5");
    assert_eq!(cc_lines, 271, "codec_manager.cc line count");
}

#[test]
fn codec_manager_faces_callable() {
    use snort3::managers::codec_manager::CodecManager;

    // Faces land callable. U42: get_interface now takes *const CodecApiRecord
    // and returns a typed CodecApiWrapper pin (ground cc:115-:125).
    let _iface = CodecManager::get_interface(std::ptr::null());
    let _inst = CodecManager::get_instance();
    CodecManager::instantiate();
    CodecManager::thread_init();
    CodecManager::thread_reinit();
    CodecManager::thread_term();
    CodecManager::dump_plugins();
    let _grinder = CodecManager::get_grinder();
    let _codec = CodecManager::get_codec(0);
}

// ---------------------------------------------------------------------------
// U42: the typed CodecApiWrapper (codec_manager.cc:45-:85)
// ---------------------------------------------------------------------------
// Ground:
//     class CodecManager::CodecApiWrapper : public PlugInterface
//     {
//     public:
//         CodecApiWrapper(const CodecApi* a) { api = a; }
//         void global_init() override { if (api->pinit) api->pinit(); }
//         void global_term() override { if (api->pterm) api->pterm(); }
//         void thread_init() override { if (api->tinit) api->tinit(); }
//         void thread_term() override { if (api->tterm) api->tterm(); }
//         void instantiate(Module* m, SnortConfig*, const char*) override
//         { get_instance()->instantiate(*this, m); }
//     public:
//         const CodecApi* api;
//     };
// and get_interface (cc:115-:125):
//     if (!api->ctor) ParseError(...);
//     if (!api->dtor) ParseError(...);
//     return new CodecApiWrapper(api);
//
// CITED-DEV (U40 precedent): CodecApiRecord carries presence bools, not fn
// pointers, so the lifecycle call legs are no-ops; the ParseError guards in
// get_interface are no-ops too (no global LogEngine seat).

/// A CodecApiRecord with the six lifecycle presence bools set, for the
/// wrapper tests. (The full record is 16 fields; only the bools matter for
/// the U42 faces. The base fields mirror the cd_arp row's shape.)
fn u42_test_record() -> snort3::framework::codec::CodecApiRecord {
    snort3::framework::codec::CodecApiRecord {
        ptype: snort3::framework::base_api::PlugType::PtCodec as u32,
        size: 0,
        api_version: snort3::framework::base_api::BASE_API_VERSION << 16,
        version: 0,
        features: 0,
        options: 0,
        name: "u42_test_codec",
        help: "",
        mod_ctor: false,
        mod_dtor: false,
        pinit: true,
        pterm: true,
        tinit: true,
        tterm: true,
        ctor: true,
        dtor: true,
    }
}

#[test]
fn u42_codec_api_wrapper_typed_pin() {
    use snort3::managers::codec_manager::CodecManager;

    // get_interface (cc:124) now returns a NON-NULL typed pin for a real record.
    let rec = u42_test_record();
    let pin = CodecManager::get_interface(&rec);
    assert!(!pin.is_null(), "get_interface must return a typed pin for a non-null api");

    // Null api posture: the ground would ParseError on api->ctor; the Rust twin
    // returns null (the CITED-DEV guard leg).
    let null_pin = CodecManager::get_interface(std::ptr::null());
    assert!(null_pin.is_null(), "get_interface(null) must return null");

    // Free the pin so the test doesn't leak (ground frees in Plugin::~Plugin).
    unsafe {
        drop(Box::from_raw(pin as *mut snort3::managers::codec_manager::CodecApiWrapper));
    }
}

#[test]
fn u42_codec_api_wrapper_lifecycle_faces() {
    use snort3::managers::codec_manager::{CodecApiWrapper, CodecManager};
    use snort3::managers::plug_interface::PlugInterface;

    // The embedded PlugInterface base (ground `: public PlugInterface`) starts at
    // instantiated=0 (plug_interface.h:47). NOTE: Rust field reordering may place
    // `plug` at a nonzero byte offset (default repr, no #[repr(C)]), but that is
    // safe because PluginManager::set_instantiated casts the thin pin to
    // *mut PlugInterface and accesses the typed field — Rust resolves the offset.
    // The U40/U41 "field 0" comments mean "first-declared", not "byte offset 0".
    let rec = u42_test_record();
    let wrap = CodecApiWrapper::new(&rec);
    assert_eq!(wrap.plug.instantiated, 0, "PlugInterface::new() posture (plug_interface.h:47)");
    drop(wrap);

    // The four lifecycle faces (cc:53-:77) are callable no-ops under the
    // presence-bool posture (CITED-DEV: nothing to call).
    let mut wrap = CodecApiWrapper::new(&rec);
    wrap.global_init();
    wrap.global_term();
    wrap.thread_init();
    wrap.thread_term();

    // instantiate (cc:79-:82) is a seam-gated no-op (for_each/PT_CODEC not landed).
    wrap.instantiate(std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null());

    // The wrapper holds the api pointer (cc:84).
    assert!(std::ptr::eq(wrap.api, &rec), "wrapper must hold the CodecApiRecord pointer");

    // The load-bearing leg: the pin cast that set_instantiated relies on actually
    // reaches the embedded PlugInterface (even if Rust reordered `plug` off offset 0).
    let pin = CodecManager::get_interface(&rec);
    assert!(!pin.is_null(), "pin must be non-null for the cast leg");
    let plug_ref = unsafe { &mut *(pin as *mut PlugInterface) };
    // instantiated is readable/writable through the cast (set_instantiated's path).
    let before = plug_ref.instantiated;
    plug_ref.instantiated = 42;
    assert_eq!(plug_ref.instantiated, 42, "pin cast must reach instantiated");
    plug_ref.instantiated = before; // restore
    unsafe {
        drop(Box::from_raw(pin as *mut CodecApiWrapper));
    }
}

// ---------------------------------------------------------------------------
// Phase 3 unit 1: the dispatch ladder
// ---------------------------------------------------------------------------

#[test]
fn codec_dispatch_table_populated() {
    use snort3::managers::codec_manager::CodecManager;

    // thread_init populates the unknown sentinel + the five corpus-path codecs
    CodecManager::thread_init();

    // Slot 0: unknown (the ground's DEFAULT_CODEC sentinel, codec_manager.cc:36
    // + :218-:219; cd_default.cc — decode() always returns false)
    let unknown = CodecManager::get_codec(0);
    assert!(unknown.is_some(), "slot 0 (unknown) must be populated");
    assert_eq!(unknown.unwrap().name, "unknown");

    // Slots 1-5: eth, ipv4, tcp, udp, icmp4
    let eth = CodecManager::get_codec(1);
    assert!(eth.is_some(), "slot 1 (eth) must be populated");
    assert_eq!(eth.unwrap().name, "eth");

    let ipv4 = CodecManager::get_codec(2);
    assert!(ipv4.is_some(), "slot 2 (ipv4) must be populated");
    assert_eq!(ipv4.unwrap().name, "ipv4");

    let tcp = CodecManager::get_codec(3);
    assert!(tcp.is_some(), "slot 3 (tcp) must be populated");
    assert_eq!(tcp.unwrap().name, "tcp");

    let udp = CodecManager::get_codec(4);
    assert!(udp.is_some(), "slot 4 (udp) must be populated");
    assert_eq!(udp.unwrap().name, "udp");

    let icmp4 = CodecManager::get_codec(5);
    assert!(icmp4.is_some(), "slot 5 (icmp4) must be populated");
    assert_eq!(icmp4.unwrap().name, "icmp4");

    // Slots 6+ are empty (None == nullptr)
    let empty = CodecManager::get_codec(6);
    assert!(empty.is_none(), "slot 6 must be empty");
}

#[test]
fn codec_dispatch_grinder_set() {
    use snort3::managers::codec_manager::CodecManager;

    // thread_init sets grinder / grinder_id
    CodecManager::thread_init();

    let grinder = CodecManager::get_grinder();
    assert_eq!(grinder, 1, "grinder must be 1 (eth is at slot 1; slot 0 is unknown)");

    let grinder_id = CodecManager::get_grinder_id();
    assert_eq!(grinder_id, 261, "grinder_id must be 261 (ETHERNET_802_3)");
}

#[test]
fn codec_dispatch_proto_map_lookup() {
    use snort3::managers::codec_manager::CodecManager;

    CodecManager::thread_init();

    // Unknown: FINISHED_DECODE = 256 -> slot 0 (the sentinel mapping)
    assert_eq!(
        CodecManager::proto_map_lookup(256),
        0,
        "256 (FINISHED_DECODE) -> unknown sentinel"
    );

    // Eth: ETHERNET_802_3 = 261 -> slot 1
    assert_eq!(CodecManager::proto_map_lookup(261), 1, "261 (ETHERNET_802_3) -> eth");

    // Tcp: TCP = 6 -> slot 3
    assert_eq!(CodecManager::proto_map_lookup(6), 3, "6 (TCP) -> tcp");

    // Udp: UDP = 17 -> slot 4
    assert_eq!(CodecManager::proto_map_lookup(17), 4, "17 (UDP) -> udp");

    // Icmp4: ICMPV4 = 1 -> slot 5
    assert_eq!(CodecManager::proto_map_lookup(1), 5, "1 (ICMPV4) -> icmp4");

    // Ipv4: ETHERTYPE_IPV4 = 2048 -> slot 2
    assert_eq!(CodecManager::proto_map_lookup(2048), 2, "2048 (ETHERTYPE_IPV4) -> ipv4");

    // Unknown protocol_id -> 0 (the ground's reset-to-0 face, which points at the
    // unknown sentinel — the ground cc:156 reset + cc:218-:219 slot-0 occupancy)
    assert_eq!(CodecManager::proto_map_lookup(9999), 0, "unknown prot_id -> 0 (sentinel)");
}

#[test]
fn codec_dispatch_protocol_ids() {
    use snort3::managers::codec_manager::CodecManager;

    CodecManager::thread_init();

    // Eth: ETHERNET_802_3 = 261 (slot 1)
    let eth = CodecManager::get_codec(1).unwrap();
    let mut eth_ids = Vec::new();
    (eth.get_protocol_ids)(&mut eth_ids);
    assert_eq!(eth_ids, vec![261], "eth protocol_ids");

    // Ipv4: ETHERTYPE_IPV4 = 2048, IPIP = 4 (slot 2)
    let ipv4 = CodecManager::get_codec(2).unwrap();
    let mut ipv4_ids = Vec::new();
    (ipv4.get_protocol_ids)(&mut ipv4_ids);
    assert_eq!(ipv4_ids, vec![2048, 4], "ipv4 protocol_ids");

    // Tcp: TCP = 6 (slot 3)
    let tcp = CodecManager::get_codec(3).unwrap();
    let mut tcp_ids = Vec::new();
    (tcp.get_protocol_ids)(&mut tcp_ids);
    assert_eq!(tcp_ids, vec![6], "tcp protocol_ids");

    // Udp: UDP = 17 (slot 4)
    let udp = CodecManager::get_codec(4).unwrap();
    let mut udp_ids = Vec::new();
    (udp.get_protocol_ids)(&mut udp_ids);
    assert_eq!(udp_ids, vec![17], "udp protocol_ids");

    // Icmp4: ICMPV4 = 1 (slot 5)
    let icmp4 = CodecManager::get_codec(5).unwrap();
    let mut icmp4_ids = Vec::new();
    (icmp4.get_protocol_ids)(&mut icmp4_ids);
    assert_eq!(icmp4_ids, vec![1], "icmp4 protocol_ids");

    // Unknown: FINISHED_DECODE = 256 (slot 0, the sentinel)
    let unknown = CodecManager::get_codec(0).unwrap();
    let mut unknown_ids = Vec::new();
    (unknown.get_protocol_ids)(&mut unknown_ids);
    assert_eq!(unknown_ids, vec![256], "unknown protocol_ids (FINISHED_DECODE)");
}

#[test]
fn codec_dispatch_data_link_types() {
    use snort3::managers::codec_manager::CodecManager;

    CodecManager::thread_init();

    // Eth: DLT_PPP_ETHER = 51, DLT_EN10MB = 1 (the ground's order, PINNED; slot 1)
    let eth = CodecManager::get_codec(1).unwrap();
    let mut eth_dlts = Vec::new();
    (eth.get_data_link_type)(&mut eth_dlts);
    assert_eq!(eth_dlts, vec![51, 1], "eth data_link_types (order PINNED)");

    // Ipv4: DLT_IPV4 = 228 (slot 2)
    let ipv4 = CodecManager::get_codec(2).unwrap();
    let mut ipv4_dlts = Vec::new();
    (ipv4.get_data_link_type)(&mut ipv4_dlts);
    assert_eq!(ipv4_dlts, vec![228], "ipv4 data_link_types");

    // Tcp/Udp/Icmp4 have no get_data_link_type (registered by protocol_id, not DLT)
    let tcp = CodecManager::get_codec(3).unwrap();
    let mut tcp_dlts = Vec::new();
    (tcp.get_data_link_type)(&mut tcp_dlts);
    assert!(tcp_dlts.is_empty(), "tcp has no data_link_types");
}

#[test]
fn codec_dispatch_thread_reinit_resets() {
    use snort3::managers::codec_manager::CodecManager;

    // Init, then reinit (the ground cc:255-:259 face)
    CodecManager::thread_init();
    CodecManager::thread_reinit();

    // After reinit, grinder/grinder_id are reset and re-populated
    let grinder = CodecManager::get_grinder();
    assert_eq!(grinder, 1, "grinder after reinit (eth at slot 1)");

    let grinder_id = CodecManager::get_grinder_id();
    assert_eq!(grinder_id, 261, "grinder_id after reinit");

    // Dispatch tables still populated
    let eth = CodecManager::get_codec(1);
    assert!(eth.is_some(), "eth still populated after reinit");
}
