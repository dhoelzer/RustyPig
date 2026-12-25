// appid_debug parity test — port of ground appid_debug.h data structures.
// C42 extension: appid_trace_enabled seat + appid_log level routing +
// APPID_LOG gate + ground md5/line pins for appid_debug.h/.cc.
use snort3::network_inspectors::appid::appid_debug::{
    AppIdDebugSessionConstraints, appid_log, appid_trace_enabled_get, appid_trace_enabled_set,
};
use snort3::sfip::sf_ip::SfIp;
use snort3::framework::codec::ip_protocol::PROTO_NOT_SET;
use snort3::log::messages::{LogEngine, Phase};
use snort3::protocols::packet::Packet;
use snort3::trace::trace::{
    TRACE_CRITICAL_LEVEL, TRACE_DEBUG_LEVEL, TRACE_ERROR_LEVEL, TRACE_INFO_LEVEL, TRACE_WARNING_LEVEL,
};
use snort3::utils::cfmt::Arg;

#[test]
fn debug_constraints_default() {
    let c = AppIdDebugSessionConstraints::default();
    assert!(!c.sip_flag);
    assert!(!c.dip_flag);
    assert_eq!(c.sport, 0);
    assert_eq!(c.dport, 0);
    assert_eq!(c.protocol, PROTO_NOT_SET);
    assert!(c.tenants.is_empty());
}

#[test]
fn debug_proto_match() {
    let mut c = AppIdDebugSessionConstraints::default();
    // PROTO_NOT_SET matches any proto
    assert!(c.proto_match(6)); // TCP
    assert!(c.proto_match(17)); // UDP

    c.protocol = 6;
    assert!(c.proto_match(6));
    assert!(!c.proto_match(17));
}

#[test]
fn debug_port_match() {
    let mut c = AppIdDebugSessionConstraints::default();
    c.sport = 80;
    c.dport = 8080;
    assert!(c.port_match(80, 8080));
    assert!(c.port_match(8080, 80));
    assert!(!c.port_match(80, 443));
}

#[test]
fn debug_ip_match() {
    let c = AppIdDebugSessionConstraints::default();
    let mut flag = false;
    // No flags set -> always matches, flag NOT set
    assert!(c.ip_match(&SfIp::new(), &mut flag));
    assert!(!flag); // flag should NOT be set when no constraints
}

// ---------------------------------------------------------------------------
// C42 — ground identity pins (house MD5 block, spliced from the sibling twin
// tests/appid_debug_log_event_parity_test.rs; read faces use .ok()/
// .unwrap_or_default() so this TU carries no panic-style faces.
// ---------------------------------------------------------------------------
use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_appid_debug_h() -> String {
    format!("{}/src/network_inspectors/appid/appid_debug.h", ground_base())
}
fn ground_lit_appid_debug_cc() -> String {
    format!("{}/src/network_inspectors/appid/appid_debug.cc", ground_base())
}

fn read(p: &str) -> Vec<u8> {
    fs::read(Path::new(p)).unwrap_or_default()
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
fn appid_debug_ground_identity() {
    // Ground head pins measured at the C42 campaign head:
    //   appid_debug.h  md5 25fd695f728016cac7aaef719db5f65e  128 newlines
    //   appid_debug.cc md5 c6628db86d0fecacb3b59ed943f7114b  239 newlines
    let h_bytes = read(&ground_lit_appid_debug_h());
    let h_md5 = md5_hex(&h_bytes);
    let h_lines = h_bytes.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(h_md5, "25fd695f728016cac7aaef719db5f65e", "appid_debug.h md5");
    assert_eq!(h_lines, 128, "appid_debug.h line count");

    let cc_bytes = read(&ground_lit_appid_debug_cc());
    let cc_md5 = md5_hex(&cc_bytes);
    let cc_lines = cc_bytes.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(cc_md5, "c6628db86d0fecacb3b59ed943f7114b", "appid_debug.cc md5");
    assert_eq!(cc_lines, 239, "appid_debug.cc line count");
}

// ---------------------------------------------------------------------------
// (a) appid_trace_enabled seat — ground appid_module.h:45
// ---------------------------------------------------------------------------

#[test]
fn appid_trace_enabled_seat_roundtrip() {
    // thread_local Cell seat: fresh thread (libtest runs each #[test] in its
    // own thread) starts at the ground's false default.
    assert!(!appid_trace_enabled_get(), "seat defaults false");
    appid_trace_enabled_set(true);
    assert!(appid_trace_enabled_get(), "set(true) round-trips");
    appid_trace_enabled_set(false);
    assert!(!appid_trace_enabled_get(), "set(false) round-trips");
}

// ---------------------------------------------------------------------------
// (b) appid_log level routing — ground appid_debug.cc:50-94 switch
// ---------------------------------------------------------------------------

#[test]
fn appid_log_critical_routes_fatal_error() {
    // cc:52-54 FatalError. Fresh engine: FatalError sets already_fatal.
    let mut e = LogEngine::default();
    appid_log(&mut e, None, TRACE_CRITICAL_LEVEL, "crit %i", &[Arg::I(42)]);
    let stderr: Vec<&str> = e
        .out
        .iter()
        .filter(|ev| ev.phase == Phase::Stderr)
        .map(|ev| ev.text.as_str())
        .collect();
    assert_eq!(stderr.len(), 2, "FatalError emits FATAL + Quitting lines");
    assert_eq!(stderr[0], "FATAL: crit 42");
    assert_eq!(stderr[1], "Fatal Error, Quitting..\n");
    assert!(e.already_fatal);
}

#[test]
fn appid_log_error_routes_error_message() {
    // cc:56-57 ErrorMessage; cc:59-60 trace leg DEFERRED (no output either way).
    let mut e = LogEngine::default();
    let pkt = Packet::new(vec![], 0);
    appid_log(&mut e, Some(&pkt), TRACE_ERROR_LEVEL, "err %s", &[Arg::S(Some("face".into()))]);
    assert_eq!(e.out.len(), 1);
    assert_eq!(e.out[0].phase, Phase::Stderr);
    assert_eq!(e.out[0].text, "err face");
}

#[test]
fn appid_log_warning_routes_warning_message() {
    // cc:63-64 WarningMessage; cc:66-67 trace leg DEFERRED.
    let mut e = LogEngine::default();
    appid_log(&mut e, None, TRACE_WARNING_LEVEL, "warn %i", &[Arg::I(7)]);
    assert_eq!(e.out.len(), 1);
    assert_eq!(e.out[0].phase, Phase::Stderr);
    assert_eq!(e.out[0].text, "warn 7");
}

#[test]
fn appid_log_info_routes_log_message_stdout() {
    // cc:70-71 LogMessage; cc:73-74 trace leg DEFERRED.
    let mut e = LogEngine::default();
    appid_log(&mut e, None, TRACE_INFO_LEVEL, "info %s", &[Arg::S(Some("ok".into()))]);
    assert_eq!(e.out.len(), 1);
    assert_eq!(e.out[0].phase, Phase::Stdout);
    assert_eq!(e.out[0].text, "info ok");
}

#[test]
fn appid_log_debug_legs_deferred_no_output() {
    // cc:77-90: both AppIdDebug legs + the trace leg are DOCUMENT-DEFERRED
    // (no is_active/is_enabled/get_debug_session on the port stub; no
    // appid_trace seat). The port arm is empty -> nothing emitted.
    let mut e = LogEngine::default();
    let pkt = Packet::new(vec![], 0);
    appid_log(&mut e, Some(&pkt), TRACE_DEBUG_LEVEL, "dbg", &[]);
    appid_log(&mut e, None, TRACE_DEBUG_LEVEL, "dbg", &[]);
    assert!(e.out.is_empty(), "DEBUG legs deferred: no LogEngine output");
}

#[test]
fn appid_log_default_level_no_output() {
    // cc:92-93 default: break — nothing.
    let mut e = LogEngine::default();
    appid_log(&mut e, None, 1, "x", &[]);
    appid_log(&mut e, None, 5, "y", &[]);
    appid_log(&mut e, None, 9, "z", &[]);
    assert!(e.out.is_empty(), "default arm emits nothing");
}

// ---------------------------------------------------------------------------
// (c) APPID_LOG macro gate — ground appid_debug.h:50-55
// ---------------------------------------------------------------------------

#[test]
fn appid_log_macro_gate() {
    appid_trace_enabled_set(false);

    // h:51 level-range clause: INFO (6) is in [CRITICAL(2), INFO(6)] -> logs.
    let mut e = LogEngine::default();
    snort3::APPID_LOG!(&mut e, None, TRACE_INFO_LEVEL, "gate on", &[]);
    assert_eq!(e.out.len(), 1, "in-range level passes the gate");
    assert_eq!(e.out[0].phase, Phase::Stdout);
    assert_eq!(e.out[0].text, "gate on");

    // Out-of-range level (1) + gate off -> suppressed (h:51-52 all false).
    let mut e2 = LogEngine::default();
    snort3::APPID_LOG!(&mut e2, None, 1u8, "suppressed", &[]);
    assert!(e2.out.is_empty(), "out-of-range + gate off suppresses");

    // Out-of-range level (7 = DEBUG) + gate ON -> appid_log IS called; the
    // DEBUG arm is fully deferred so the transcript stays empty — the call
    // itself is only observable once the appidDebug/trace faces land.
    appid_trace_enabled_set(true);
    let mut e3 = LogEngine::default();
    snort3::APPID_LOG!(&mut e3, None, TRACE_DEBUG_LEVEL, "dbg-gated", &[]);
    assert!(e3.out.is_empty(), "gate-on DEBUG call reaches the deferred arm");

    // In-range level + gate on still logs (range clause independent).
    let mut e4 = LogEngine::default();
    snort3::APPID_LOG!(&mut e4, None, TRACE_WARNING_LEVEL, "warn-gated", &[]);
    assert_eq!(e4.out.len(), 1);
    assert_eq!(e4.out[0].phase, Phase::Stderr);
    assert_eq!(e4.out[0].text, "warn-gated");

    appid_trace_enabled_set(false);
}
