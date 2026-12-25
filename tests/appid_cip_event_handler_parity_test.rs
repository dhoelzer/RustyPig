//! CIP event handler parity twin — C41 unit.
//! Ground: network_inspectors/appid/appid_cip_event_handler.h 44 L / 1662 B /
//! md5 c0d851ca9c952f7f6e4ee494aa217689
//! Ground: network_inspectors/appid/appid_cip_event_handler.cc 118 L / 3998 B /
//! md5 e8157783430f52f881810528a5878a35
//!
//! Covers: the AppIdSession setter faces landed in C41 STEP 2
//! (set_service_id / set_client_id / set_server_info round-trips through
//! AppIdSession) and the CipEventHandler struct + client_handler /
//! service_handler companion faces (STEP 3).
//!
//! House convention: the std-only MD5 block below is spliced verbatim
//! from tests/appid_session_api_parity_test.rs (the house-md5 law: no md5
//! crate, the twins carry their own helper).

use std::fs;

use snort3::flow::flow_key::DAQ_PKTHDR_UNKNOWN;
use snort3::framework::codec::ip_protocol::PROTO_NOT_SET;
use snort3::framework::data_bus::{DataHandler, DefaultDataEvent};
use snort3::network_inspectors::appid::application_ids::ApplicationIds;
use snort3::network_inspectors::appid::appid_config::OdpContext;
use snort3::network_inspectors::appid::appid_cip_event_handler::{
    cip_client_handler, cip_service_handler, CipEventHandler, CIP_HANDLER_MODULE_NAME,
};
use snort3::network_inspectors::appid::appid_inspector::AppIdInspector;
use snort3::network_inspectors::appid::appid_session::AppIdSession;
use snort3::network_inspectors::appid::appid_session_api::APP_ID_CIP;
use snort3::protocols::ip_api::IpApiType;
use snort3::protocols::packet::{Packet, PKT_FROM_CLIENT};
use snort3::sfip::sf_ip::SfIp;
use snort3::sfip::sf_returns::AF_INET;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit(name: &str) -> String {
    format!(
        "{}/src/network_inspectors/appid/{name}",
        ground_base()
    )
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

fn read_ground(path: &str) -> Vec<u8> {
    let bytes = fs::read(path);
    assert!(bytes.is_ok(), "Failed to read ground file: {path}");
    match bytes {
        Ok(b) => b,
        Err(_) => Vec::new(),
    }
}

fn test_session() -> AppIdSession {
    let odp = OdpContext::default();
    AppIdSession::new(PROTO_NOT_SET, &SfIp::new(), 0, &odp, 0)
}

fn ipv4(octets: [u8; 4]) -> SfIp {
    let mut ip = SfIp::new();
    ip.set_raw(&octets, AF_INET);
    ip
}

// ---------------------------------------------------------------------
// Ground identity pins (bytes + lines + md5 on both faces).
// ---------------------------------------------------------------------

#[test]
fn test_ground_header_identity() {
    let content = read_ground(&ground_lit("appid_cip_event_handler.h"));
    assert_eq!(content.len(), 1662, "Ground header byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 44, "Ground header line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "c0d851ca9c952f7f6e4ee494aa217689",
        "Ground header md5 mismatch"
    );
}

#[test]
fn test_ground_cc_identity() {
    let content = read_ground(&ground_lit("appid_cip_event_handler.cc"));
    assert_eq!(content.len(), 3998, "Ground cc byte count mismatch");
    let content_str = String::from_utf8_lossy(&content);
    assert_eq!(content_str.lines().count(), 118, "Ground cc line count mismatch");
    assert_eq!(
        md5_hex(&content),
        "e8157783430f52f881810528a5878a35",
        "Ground cc md5 mismatch"
    );
}

// ---------------------------------------------------------------------
// STEP 2 faces: AppIdSession setter round-trips.
// ---------------------------------------------------------------------

#[test]
fn session_set_client_id_roundtrip() {
    // Ground h:611-614 `void set_client_id(AppId id) { api.client.set_id(id); }`
    let mut s = test_session();
    s.set_client_id(APP_ID_CIP);
    assert_eq!(s.api.client.get_id(), APP_ID_CIP, "client descriptor id");
    // APP_ID_CIP seat: appid_session_api.rs — ApplicationIds::CIP (application_ids.h:1022 = 5002).
    assert_eq!(APP_ID_CIP, ApplicationIds::CIP as i32, "APP_ID_CIP value");
    assert_eq!(APP_ID_CIP, 5002, "APP_ID_CIP == 5002");
}

#[test]
fn session_set_service_id_roundtrip() {
    // Ground h:558-561 `void set_service_id(AppId id, OdpContext &context)` —
    // port folds the context leg (E0502; all 28 ground call sites pass the
    // session's own odp_ctxt).
    let mut s = test_session();
    s.set_service_id(APP_ID_CIP);
    assert_eq!(s.api.service.get_id(), APP_ID_CIP, "service descriptor id");
}

#[test]
fn session_set_server_info_roundtrip() {
    // Ground h:739-743 — set_server_info delegates set_service_ip /
    // set_service_port / set_service_group on api.service.
    let mut s = test_session();
    let ip = ipv4([10, 0, 0, 1]);
    s.set_server_info(ip, 1234, 7);
    assert_eq!(*s.api.service.get_service_ip(), ip, "service ip");
    assert_eq!(s.api.service.service_port, 1234, "service port");
    assert_eq!(s.api.service.get_service_group(), 7, "service group");
    assert!(s.api.service.is_service_ip_set(), "service ip is_set");
}

#[test]
fn session_descriptor_defaults() {
    // Ground appid_app_descriptor.h:410 `int16_t service_group = DAQ_PKTHDR_UNKNOWN;`
    // (the NSDMI the port AppIdDescriptor::new mirrors).
    let s = test_session();
    assert_eq!(
        s.api.service.get_service_group(),
        DAQ_PKTHDR_UNKNOWN,
        "service_group NSDMI is DAQ_PKTHDR_UNKNOWN"
    );
    assert_eq!(s.api.service.service_port, 0, "service_port NSDMI");
    assert!(!s.api.service.is_service_ip_set(), "service_ip starts unset");
}

// ---------------------------------------------------------------------
// STEP 3 faces: CipEventHandler struct + companion handler bodies.
// ---------------------------------------------------------------------

#[test]
fn cip_handler_struct_exists_and_module_seat() {
    // Ground h:30-44 class CipEventHandler : public snort::DataHandler;
    // ctor h:33-35 passes DataHandler(MOD_NAME); MOD_NAME = "appid"
    // (appid_module.h:47).
    let h = CipEventHandler::new(&AppIdInspector::new());
    assert_eq!(
        h.module_name(),
        CIP_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        "module-name seat rides the ctor argument"
    );
    assert_eq!(CIP_HANDLER_MODULE_NAME, b"appid\0", "MOD_NAME bytes");
}

#[test]
fn cip_handler_handle_null_flow_guard() {
    // Ground cc:64-65 `if (!flow) return;` — the only handle() leg that is
    // reachable (walls 2-7 documented in the port file).
    let mut h = CipEventHandler::new(&AppIdInspector::new());
    let mut ev = DefaultDataEvent {};
    h.handle(&mut ev, std::ptr::null_mut());
    // A non-null flow reaches the deferred session-lookup leg (wall 3:
    // AppidApi is a bare stub) — the body is a documented no-op.
    h.handle(&mut ev, 1 as *mut std::ffi::c_void);
}

#[test]
fn cip_client_handler_sets_cip() {
    // Ground cc:31-37 — set_client_id(APP_ID_CIP); set_client_detected();
    // set_client_inferred_service_id(APP_ID_CIP);
    let mut s = test_session();
    cip_client_handler(&mut s);
    assert_eq!(s.api.client.get_id(), APP_ID_CIP, "client id");
    assert!(s.is_client_detected(), "client detected flag");
    assert_eq!(
        s.get_client_inferred_service_id(),
        APP_ID_CIP,
        "client inferred service id"
    );
}

#[test]
fn cip_service_handler_from_client_direction() {
    // Ground cc:44-48 from-client leg: dst ip, dp, egress group; then cc:58-59.
    let mut s = test_session();
    let mut p = Packet::new(vec![], 0);
    p.packet_flags |= PKT_FROM_CLIENT;
    p.ptrs.ip_api.type_ = IpApiType::Ipv4;
    let dst = ipv4([10, 0, 0, 1]);
    p.ptrs.ip_api.dst = dst;
    p.ptrs.sp = 80;
    p.ptrs.dp = 1234;
    cip_service_handler(&p, &mut s);
    assert_eq!(*s.api.service.get_service_ip(), dst, "from-client: dst ip");
    assert_eq!(s.api.service.service_port, 1234, "from-client: dp");
    // pkth is null -> is_inter_group_flow() false -> DAQ_PKTHDR_UNKNOWN
    // (packet.rs get_egress_group body, ground packet.h:407-413).
    assert_eq!(
        s.api.service.get_service_group(),
        DAQ_PKTHDR_UNKNOWN,
        "from-client: egress group (no pkth)"
    );
    assert_eq!(s.api.service.get_id(), APP_ID_CIP, "cc:58 service id");
    assert!(s.is_service_detected(), "cc:59 service detected flag");
}

#[test]
fn cip_service_handler_from_server_direction() {
    // Ground cc:50-55 from-server leg: src ip, sp, ingress group.
    let mut s = test_session();
    let mut p = Packet::new(vec![], 0);
    p.ptrs.ip_api.type_ = IpApiType::Ipv4;
    let src = ipv4([192, 168, 1, 1]);
    p.ptrs.ip_api.src = src;
    p.ptrs.sp = 80;
    p.ptrs.dp = 1234;
    cip_service_handler(&p, &mut s);
    assert_eq!(*s.api.service.get_service_ip(), src, "from-server: src ip");
    assert_eq!(s.api.service.service_port, 80, "from-server: sp");
    assert_eq!(
        s.api.service.get_service_group(),
        DAQ_PKTHDR_UNKNOWN,
        "from-server: ingress group (no pkth)"
    );
    assert_eq!(s.api.service.get_id(), APP_ID_CIP, "cc:58 service id");
    assert!(s.is_service_detected(), "cc:59 service detected flag");
}

#[test]
fn cip_service_handler_unset_address_leg() {
    // Wall 8 (port file doc): the port accessors return Option; the unset
    // (IAT_NONE) leg SKIPS cc:57 instead of the ground's raw-pointer deref
    // UB, but cc:58-59 still run.
    let mut s = test_session();
    let mut p = Packet::new(vec![], 0);
    p.packet_flags |= PKT_FROM_CLIENT;
    // ip_api.type_ stays IpApiType::None
    p.ptrs.dp = 1234;
    cip_service_handler(&p, &mut s);
    assert_eq!(s.api.service.service_port, 0, "cc:57 skipped");
    assert!(!s.api.service.is_service_ip_set(), "cc:57 skipped");
    assert_eq!(s.api.service.get_id(), APP_ID_CIP, "cc:58 still runs");
    assert!(s.is_service_detected(), "cc:59 still runs");
}