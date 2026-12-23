//! Phase 2 unit 26 — `src/mp_transport/mp_unix_transport/mp_unix_transport_module.rs`
//! (11 L stub → 14.7 KB).
//!
//! Provenance identity tests:
//! - ground `mp_unix_transport_module.h` (82 L, md5 `ab0d39edbe57f14c395e212cd752aafe`)
//! - ground `mp_unix_transport_module.cc` (181 L, md5 `9bffcbc0ecb112ae8ffa8dbd7aacf7a0`)
//!
//! Behavior legs (ground-faithful):
//! - ctor: config == nullptr (cc :61), transport_handle null (h :55)
//! - begin: builds config + copies max_procs (cc :64-:71)
//! - set: the 7-arm dispatcher (cc :73-:111), incl. the max_connect_retries
//!   conn_retries=true quirk (cc :81); unrecognized → false (cc :104-:108)
//! - get_pegs: 8 Sum rows, END-terminated table dropped (cc :113-:116)
//! - get_usage GLOBAL (h :50-:51)

use std::io::Read;
use std::path::Path;

use snort3::framework::counts::CountType;
use snort3::framework::value::Value;
use snort3::mp_transport::mp_unix_transport::mp_unix_transport_module::{
    DEFAULT_UNIX_DOMAIN_SOCKET_PATH, MP_UNIX_TRANSPORT_PEGS, MODULE_HELP, MODULE_NAME,
    MpUnixDomainTransportConfig, MpUnixTransportModule, UNIX_TRANSPORT_PARAMS,
};

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
fn read(p: &Path) -> Vec<u8> {
    let mut f = std::fs::File::open(p).unwrap_or_else(|e| panic!("{}: {}", p.display(), e));
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).unwrap();
    buf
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
fn GROUND_MODULE_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/mp_transport/mp_unix_transport/mp_unix_transport_module.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_MODULE_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/mp_transport/mp_unix_transport/mp_unix_transport_module.cc", ground_base())).as_str()
}
const GROUND_MODULE_H_MD5: &str = "ab0d39edbe57f14c395e212cd752aafe";
const GROUND_MODULE_CC_MD5: &str = "9bffcbc0ecb112ae8ffa8dbd7aacf7a0";

#[test]
fn ground_module_h_is_read_only() {
    let bytes = read(Path::new(GROUND_MODULE_H()));
    assert_eq!(
        md5_hex(&bytes),
        GROUND_MODULE_H_MD5,
        "ground mp_unix_transport_module.h changed — re-scout"
    );
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 82);
}

#[test]
fn ground_module_cc_is_read_only() {
    let bytes = read(Path::new(GROUND_MODULE_CC()));
    assert_eq!(
        md5_hex(&bytes),
        GROUND_MODULE_CC_MD5,
        "ground mp_unix_transport_module.cc changed — re-scout"
    );
    assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 181);
}

#[test]
fn ctor_defaults_match_ground() {
    // cc :59-:62 config = nullptr; h :55 transport_handle = nullptr.
    let m = MpUnixTransportModule::new();
    assert!(m.config.is_none(), "cc :61 config = nullptr");
    assert!(m.transport_handle.is_null(), "h :55 transport_handle = nullptr");
    assert_eq!(m.unix_transport_stats.sent_events, 0);
    assert_eq!(m.unix_transport_stats.connection_retries, 0);
}

#[test]
fn begin_builds_config_and_copies_max_procs() {
    // cc :64-:71 config = new ...; config->max_processes = sc->max_procs.
    let mut m = MpUnixTransportModule::new();
    assert!(m.begin(4), "cc :70 begin returns true");
    let cfg = m.config.as_ref().unwrap();
    assert_eq!(cfg.max_processes, 4, "cc :69 max_processes = max_procs");
    // NSDMI defaults (mp_unix_transport.h :87-:93)
    assert!(cfg.conn_retries, "h :87 conn_retries = true");
    assert!(!cfg.enable_logging, "h :88 enable_logging = false");
    assert_eq!(cfg.retry_interval_seconds, 5, "h :89");
    assert_eq!(cfg.max_retries, 5, "h :90");
    assert_eq!(cfg.connect_timeout_seconds, 30, "h :91");
    assert_eq!(cfg.consume_message_timeout_milliseconds, 100, "h :92");
    assert_eq!(cfg.consume_message_batch_size, 5, "h :93");
}

#[test]
fn set_seven_arms_dispatch() {
    // cc :73-:111 the 7-arm dispatcher.
    let mut m = MpUnixTransportModule::new();
    assert!(m.begin(2));

    // cc :75-:78 unix_domain_socket_path
    let mut v = Value::from_str("/tmp/my_socket");
    v.set_param(&UNIX_TRANSPORT_PARAMS[0]);
    assert!(m.set(&mut v));
    assert_eq!(
        m.config.as_ref().unwrap().unix_domain_socket_path,
        "/tmp/my_socket"
    );

    // cc :79-:83 max_connect_retries (+ conn_retries=true quirk, cc :81)
    let mut v = Value::from_u64(9);
    v.set_param(&UNIX_TRANSPORT_PARAMS[1]);
    assert!(m.set(&mut v));
    let cfg = m.config.as_ref().unwrap();
    assert_eq!(cfg.max_retries, 9, "cc :82 max_retries = 9");
    assert!(cfg.conn_retries, "cc :81 conn_retries = true");

    // cc :84-:87 retry_interval_seconds
    let mut v = Value::from_u64(60);
    v.set_param(&UNIX_TRANSPORT_PARAMS[2]);
    assert!(m.set(&mut v));
    assert_eq!(m.config.as_ref().unwrap().retry_interval_seconds, 60);

    // cc :88-:91 connect_timeout_seconds
    let mut v = Value::from_u64(45);
    v.set_param(&UNIX_TRANSPORT_PARAMS[3]);
    assert!(m.set(&mut v));
    assert_eq!(m.config.as_ref().unwrap().connect_timeout_seconds, 45);

    // cc :92-:95 consume_message_timeout_milliseconds
    let mut v = Value::from_u64(250);
    v.set_param(&UNIX_TRANSPORT_PARAMS[4]);
    assert!(m.set(&mut v));
    assert_eq!(
        m.config.as_ref().unwrap().consume_message_timeout_milliseconds,
        250
    );

    // cc :96-:99 consume_message_batch_size
    let mut v = Value::from_u64(10);
    v.set_param(&UNIX_TRANSPORT_PARAMS[5]);
    assert!(m.set(&mut v));
    assert_eq!(m.config.as_ref().unwrap().consume_message_batch_size, 10);

    // cc :100-:103 enable_logging
    let mut v = Value::from_bool(true);
    v.set_param(&UNIX_TRANSPORT_PARAMS[6]);
    assert!(m.set(&mut v));
    assert!(m.config.as_ref().unwrap().enable_logging);
}

#[test]
fn set_unrecognized_returns_false() {
    // cc :104-:108 WarningMessage + return false.
    let mut m = MpUnixTransportModule::new();
    assert!(m.begin(1));
    let mut v = Value::from_u64(1);
    // No param attached → v.is() never matches → the else arm.
    assert!(!m.set(&mut v), "cc :107 unrecognized → false");
}

#[test]
fn set_without_begin_returns_false() {
    // config null guard (ground would UB; the Rust seat guards).
    let mut m = MpUnixTransportModule::new();
    let mut v = Value::from_u64(1);
    v.set_param(&UNIX_TRANSPORT_PARAMS[0]);
    assert!(!m.set(&mut v), "null config guard");
}

#[test]
fn pegs_table_is_eight_sum_rows() {
    // cc :46-:57 the 8 Sum rows + END terminator.
    // The module face drops the END terminator (get_pegs slices it off).
    assert_eq!(MP_UNIX_TRANSPORT_PEGS.len(), 9, "8 rows + END terminator");
    for row in &MP_UNIX_TRANSPORT_PEGS[..8] {
        assert_eq!(row.peg_type, CountType::Sum, "cc :48-:55 all SUM");
    }
    assert_eq!(
        MP_UNIX_TRANSPORT_PEGS[8].peg_type,
        CountType::End,
        "cc :56 END terminator"
    );
    assert_eq!(MP_UNIX_TRANSPORT_PEGS[0].name, "sent_events");
    assert_eq!(MP_UNIX_TRANSPORT_PEGS[7].name, "connection_retries");
}

#[test]
fn params_table_is_seven_rows_plus_terminator() {
    // cc :34-:44 the 7 rows + { nullptr, PT_MAX } terminator.
    assert_eq!(UNIX_TRANSPORT_PARAMS.len(), 8, "7 rows + terminator");
    assert_eq!(
        UNIX_TRANSPORT_PARAMS[0].name,
        Some("unix_domain_socket_path")
    );
    assert_eq!(
        UNIX_TRANSPORT_PARAMS[0].deflt,
        Some(DEFAULT_UNIX_DOMAIN_SOCKET_PATH),
        "cc :36 default path"
    );
    assert!(UNIX_TRANSPORT_PARAMS[7].name.is_none(), "cc :43 terminator");
}

#[test]
fn module_identity_constants() {
    // h :23-:24 MODULE_NAME / MODULE_HELP.
    assert_eq!(MODULE_NAME, "unix_transport");
    assert_eq!(MODULE_HELP, "manage the unix transport layer");
}

#[test]
fn config_default_matches_ground_nsdmi() {
    // mp_unix_transport.h :83-:94 NSDMI defaults.
    let c = MpUnixDomainTransportConfig::default();
    assert!(c.unix_domain_socket_path.is_empty(), "h :85 empty");
    assert_eq!(c.max_processes, 0, "h :86");
    assert!(c.conn_retries, "h :87");
    assert!(!c.enable_logging, "h :88");
    assert_eq!(c.retry_interval_seconds, 5, "h :89");
    assert_eq!(c.max_retries, 5, "h :90");
    assert_eq!(c.connect_timeout_seconds, 30, "h :91");
    assert_eq!(c.consume_message_timeout_milliseconds, 100, "h :92");
    assert_eq!(c.consume_message_batch_size, 5, "h :93");
}