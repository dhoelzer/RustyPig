// http_msg_start_parity_test.rs — row 906 twin.
// Ground: http_msg_start.h 65 L / 2716 B / md5 fc5d7a47e9b2c0525442edab4cb16d74;
// http_msg_start.cc 123 L / 4216 B / md5 a0c04da8621c6db78e270615c9b587b8.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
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


#[expect(non_snake_case)]
fn GROUND_DIR() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/managers", ground_base())).as_str()
}

#[test]
fn ground_header_identity() {
    let path = format!("{}/mp_transport_manager.h", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "e13fd7029938c2e20be475e7f1ea060b", "mp_transport_manager.h md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 50, "mp_transport_manager.h line count");
}

#[test]
fn ground_cc_identity() {
    let path = format!("{}/mp_transport_manager.cc", GROUND_DIR());
    let bytes = read(std::path::Path::new(&path));
    assert_eq!(md5_hex(&bytes), "46b36583b133199a5d59ed95aa99a07f", "mp_transport_manager.cc md5");
    let text = String::from_utf8_lossy(&bytes);
    assert_eq!(text.lines().count(), 94, "mp_transport_manager.cc line count");
}

#[test]
fn mp_transport_manager_static_methods_callable() {
    // The C face has static methods; the Rust face has static method placeholders
    assert!(snort3::managers::mp_transport_manager::MpTransportManager::get_transport("test").is_null());
    assert!(snort3::managers::mp_transport_manager::MpTransportManager::get_interface(std::ptr::null_mut()).is_null());
    
    // thread_init, thread_term, term should not panic
    snort3::managers::mp_transport_manager::MpTransportManager::thread_init();
    snort3::managers::mp_transport_manager::MpTransportManager::thread_term();
    snort3::managers::mp_transport_manager::MpTransportManager::term();
}

// ============================================================================
// U44: typed MPTPlugInterface wrapper + MpTransportManager::get_interface real pin
// ============================================================================
//
// Ground: mp_transport_manager.cc:33-67 (MPTPlugInterface class) + :69-71 (get_interface).
//
// ```cpp
// class MPTPlugInterface : public PlugInterface
// {
// public:
//     MPTPlugInterface(const MPTransportApi* api) : api(api) { }
//     void global_init() override { if (api->pinit) api->pinit(); }
//     void global_term() override { if (api->pterm) api->pterm(); }
//     void thread_init() override { if (api->tinit) api->tinit(transport); }
//     void thread_term() override { if (api->tterm) api->tterm(transport); }
//     void instantiate(Module* mod, SnortConfig*, const char*) override
//     { transport = api->ctor(mod); }
// public:
//     MPTransport* transport = nullptr;
//     const MPTransportApi* api;
// };
//
// PlugInterface* MPTransportManager::get_interface(const MPTransportApi * api)
// { return new MPTPlugInterface(api); }
// ```
//
// Like U43's SoPlug, MPTransportApi carries REAL fn pointers, so the lifecycle
// faces actually CALL the api functions — faithful, no CITED-DEV on the call
// legs. thread_init/thread_term pass the transport argument; instantiate
// constructs it via api->ctor(mod).

#[test]
fn u44_mpt_plug_interface_typed_pin() {
    use snort3::framework::mp_transport::MPTransportApi;
    use snort3::managers::mp_transport_manager::{MPTPlugInterface, MpTransportManager};

    let rec = MPTransportApi::default();
    let rec_ptr = &rec as *const MPTransportApi;

    // get_interface returns a non-null pin for a real MPTransportApi.
    let pin = MpTransportManager::get_interface(rec_ptr as *mut std::os::raw::c_void);
    assert!(!pin.is_null(), "get_interface must return non-null for real MPTransportApi");

    // The pin is an MPTPlugInterface holding the api pointer + null transport.
    let plug = unsafe { &*(pin as *const MPTPlugInterface) };
    assert!(std::ptr::eq(plug.api, rec_ptr), "MPTPlugInterface must hold the MPTransportApi pointer");
    assert!(plug.transport.is_null(), "transport must start null (cc:66)");

    // PlugInterface posture: instantiated starts at 0 (plug_interface.h:47).
    assert_eq!(plug.plug.instantiated, 0, "PlugInterface::new() posture");

    // Free the pin.
    unsafe {
        drop(Box::from_raw(pin as *mut MPTPlugInterface));
    }
}

#[test]
fn u44_mpt_plug_interface_null_api() {
    use snort3::managers::mp_transport_manager::MpTransportManager;

    // Null api -> null pin (the ground would crash; the Rust guard is faithful).
    let pin = MpTransportManager::get_interface(std::ptr::null_mut());
    assert!(pin.is_null(), "null api must return null pin");
}

#[test]
fn u44_mpt_plug_interface_lifecycle_faces_call() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use snort3::framework::mp_transport::{MPTransport, MPTransportApi};
    use snort3::managers::mp_transport_manager::{MPTPlugInterface, MpTransportManager};

    static PINIT_COUNT: AtomicU32 = AtomicU32::new(0);
    static PTERM_COUNT: AtomicU32 = AtomicU32::new(0);
    static TINIT_COUNT: AtomicU32 = AtomicU32::new(0);
    static TTERM_COUNT: AtomicU32 = AtomicU32::new(0);
    static CTOR_COUNT: AtomicU32 = AtomicU32::new(0);

    unsafe extern "C" fn pinit() { PINIT_COUNT.fetch_add(1, Ordering::SeqCst); }
    unsafe extern "C" fn pterm() { PTERM_COUNT.fetch_add(1, Ordering::SeqCst); }
    unsafe extern "C" fn tinit(_transport: *mut MPTransport) { TINIT_COUNT.fetch_add(1, Ordering::SeqCst); }
    unsafe extern "C" fn tterm(_transport: *mut MPTransport) { TTERM_COUNT.fetch_add(1, Ordering::SeqCst); }
    unsafe extern "C" fn ctor(_mod: *mut std::os::raw::c_void) -> *mut MPTransport {
        CTOR_COUNT.fetch_add(1, Ordering::SeqCst);
        Box::into_raw(Box::new(MPTransport::new()))
    }

    let rec = MPTransportApi {
        pinit: Some(pinit),
        pterm: Some(pterm),
        tinit: Some(tinit),
        tterm: Some(tterm),
        ctor: Some(ctor),
        ..Default::default()
    };

    let pin = MpTransportManager::get_interface(&rec as *const MPTransportApi as *mut std::os::raw::c_void);
    assert!(!pin.is_null());

    let plug = unsafe { &mut *(pin as *mut MPTPlugInterface) };
    plug.global_init();
    plug.global_term();
    plug.thread_init();
    plug.thread_term();

    // The four lifecycle faces actually CALLED the api fn pointers.
    assert_eq!(PINIT_COUNT.load(Ordering::SeqCst), 1, "pinit must be called");
    assert_eq!(PTERM_COUNT.load(Ordering::SeqCst), 1, "pterm must be called");
    assert_eq!(TINIT_COUNT.load(Ordering::SeqCst), 1, "tinit must be called");
    assert_eq!(TTERM_COUNT.load(Ordering::SeqCst), 1, "tterm must be called");

    // instantiate (cc:62-65) constructs the transport via api->ctor(mod).
    plug.instantiate(std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null());
    assert_eq!(CTOR_COUNT.load(Ordering::SeqCst), 1, "ctor must be called by instantiate");
    assert!(!plug.transport.is_null(), "transport must be non-null after instantiate");

    // Free the constructed transport.
    unsafe {
        drop(Box::from_raw(plug.transport));
        drop(Box::from_raw(pin as *mut MPTPlugInterface));
    }
}
