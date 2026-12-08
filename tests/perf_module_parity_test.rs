//! tests/perf_module_parity_test.rs — row 114 twin for the
//! perf_monitor/perf_module.{cc,h} configuration data seat (the
//! campaign's foundation header). The ground pair is TWO files:
//! /opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_module.h
//! (142 L / 4090 B / md5 c2381d2167da02db8d824f95cc59f637) and
//! /opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_module.cc
//! (488 L / 13869 B / md5 79597b63b86c52f76653a82547ff0ba1). The twin
//! pins BOTH ground md5s, the landing md5, the PERF_NAME/PERF_HELP +
//! PERF_* flag + file-size consts VERBATIM, the PerfFormat/PerfOutput C
//! ordinal order, the PerfConstraints field order + both ctor faces, and
//! the module_params[] + s_params[] param tables VERBATIM (names/defaults
//! + the PT_MAX terminator).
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

use std::fs;
use std::path::Path;

const GROUND_H: &str = "/opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_module.h";
const GROUND_CC: &str = "/opt/data/snort3-src/src/network_inspectors/perf_monitor/perf_module.cc";

/// Test 1: ground identity — BOTH ground md5s + sizes.
#[test]
fn ground_identity() {
    let h = read(Path::new(GROUND_H));
    // 142 L / 4090 B / md5 c2381d2167da02db8d824f95cc59f637
    assert_eq!(h.len(), 4090);
    assert_eq!(md5_hex(&h), "c2381d2167da02db8d824f95cc59f637");
    let cc = read(Path::new(GROUND_CC));
    // 488 L / 13869 B / md5 79597b63b86c52f76653a82547ff0ba1
    assert_eq!(cc.len(), 13869);
    assert_eq!(md5_hex(&cc), "79597b63b86c52f76653a82547ff0ba1");
}

/// Test 2: landing identity — the Rust module md5.
#[test]
fn landing_identity() {
    let bytes = read(Path::new("/opt/data/snort3-rust/src/network_inspectors/perf_monitor/perf_module.rs"));
    // 198 L / 10689 B / md5 5dc1f24fdb1bd16317646737f9eb4de8
    assert_eq!(bytes.len(), 10689);
    assert_eq!(md5_hex(&bytes), "5dc1f24fdb1bd16317646737f9eb4de8");
}

/// Test 3: the name/help + PERF_* flags + file-size consts VERBATIM.
#[test]
fn name_flags_consts_verbatim() {
    use snort3::network_inspectors::perf_monitor::perf_module::*;
    assert_eq!(PERF_NAME, "perf_monitor"); // h :31
    assert_eq!(PERF_HELP, "performance monitoring and flow statistics collection"); // h :32
    assert_eq!(PERF_BASE, 0x00000001); // h :35
    assert_eq!(PERF_CPU, 0x00000002); // h :36
    assert_eq!(PERF_FLOW, 0x00000004); // h :37
    assert_eq!(PERF_FLOWIP, 0x00000008); // h :38
    assert_eq!(PERF_SUMMARY, 0x00000010); // h :39
    assert_eq!(ROLLOVER_THRESH, 512); // h :41
    assert_eq!(MAX_PERF_FILE_SIZE, u64::MAX); // h :42 UINT64_MAX
    assert_eq!(MIN_PERF_FILE_SIZE, 4096); // h :43
}

/// Test 4: PerfFormat + PerfOutput C ordinal order is load-bearing (the
/// cc :326 `(PerfFormat)v.get_uint8()` cast).
#[test]
fn enum_ordinals_verbatim() {
    use snort3::network_inspectors::perf_monitor::perf_module::{PerfFormat, PerfOutput};
    assert_eq!(PerfFormat::Csv as u32, 0); // h :47 CSV
    assert_eq!(PerfFormat::Text as u32, 1); // h :48 TEXT
    assert_eq!(PerfFormat::Json as u32, 2); // h :49 JSON
    assert_eq!(PerfFormat::Mock as u32, 3); // h :50 MOCK
    assert_eq!(PerfOutput::ToFile as u32, 0); // h :55 TO_FILE
    assert_eq!(PerfOutput::ToConsole as u32, 1); // h :56 TO_CONSOLE
}

/// Test 5: PerfConstraints field order + BOTH ctor faces (h :77-:87).
#[test]
fn perf_constraints_verbatim() {
    use snort3::network_inspectors::perf_monitor::perf_module::PerfConstraints;
    let d = PerfConstraints::default(); // h :84 `= default`
    assert!(!d.flow_ip_enabled);
    assert_eq!(d.sample_interval, 0);
    assert_eq!(d.pkt_cnt, 0);
    assert!(!d.flow_ip_all);
    let c = PerfConstraints::new_with(true, 60, 10000, false); // h :85-:86 four-arg ctor
    assert!(c.flow_ip_enabled);
    assert_eq!(c.sample_interval, 60);
    assert_eq!(c.pkt_cnt, 10000);
    assert!(!c.flow_ip_all);
}

/// Test 6: module_params[] VERBATIM (cc :48-:56) — the TWO named rows
/// (name/pegs, PT_STRING) + the PT_MAX terminator.
#[test]
fn module_params_verbatim() {
    use snort3::framework::parameter::Type as PtType;
    use snort3::network_inspectors::perf_monitor::perf_module::MODULE_PARAMS;
    assert_eq!(MODULE_PARAMS.len(), 3);
    assert_eq!(MODULE_PARAMS[0].name, Some("name"));
    assert_eq!(MODULE_PARAMS[0].ptype, PtType::PtString);
    assert_eq!(MODULE_PARAMS[1].name, Some("pegs"));
    assert_eq!(MODULE_PARAMS[1].ptype, PtType::PtString);
    assert_eq!(MODULE_PARAMS[2].name, None); // cc :56 terminator
    assert_eq!(MODULE_PARAMS[2].ptype, PtType::PtMax);
}

/// Test 7: s_params[] VERBATIM (cc :59-:103) — the FOURTEEN named rows
/// in the load-bearing C order with their PT_ types + defaults, then the
/// PT_MAX terminator. The range/help seats ride the unported range layer
/// (the landed Parameter face omits them), so only name/ptype/deflt pin.
#[test]
fn s_params_verbatim() {
    use snort3::framework::parameter::Type as PtType;
    use snort3::network_inspectors::perf_monitor::perf_module::S_PARAMS;
    let expect: &[(&str, PtType, Option<&str>)] = &[
        ("base", PtType::PtBool, Some("true")),     // cc :61-:62
        ("cpu", PtType::PtBool, Some("false")),     // cc :64-:65
        ("flow", PtType::PtBool, Some("false")),    // cc :67-:68
        ("flow_ip", PtType::PtBool, Some("false")), // cc :70-:71
        ("flow_ip_all", PtType::PtBool, Some("false")), // cc :73-:74
        ("packets", PtType::PtInt, Some("10000")),  // cc :76-:77 range "0:max32"
        ("seconds", PtType::PtInt, Some("60")),     // cc :79-:80 range "0:max32"
        ("flow_ip_memcap", PtType::PtInt, Some("52428800")), // cc :82-:83 range "236:maxSZ"
        ("max_file_size", PtType::PtInt, Some("1073741824")), // cc :85-:86 range "4096:max53"
        ("flow_ports", PtType::PtInt, Some("1023")), // cc :88-:89 range "0:65535"
        ("output", PtType::PtEnum, Some("file")),   // cc :91-:92 range "file | console"
        ("modules", PtType::PtList, None),          // cc :94-:95 range = module_params (LEFT-OPEN)
        ("format", PtType::PtEnum, Some("csv")),    // cc :97-:98 range "csv | text | json"
        ("summary", PtType::PtBool, Some("false")), // cc :100-:101
    ];
    assert_eq!(S_PARAMS.len(), 15); // 14 named + 1 terminator
    for (i, (name, ty, deflt)) in expect.iter().enumerate() {
        let row = &S_PARAMS[i];
        assert_eq!(row.name, Some(*name), "row {} name", i);
        assert_eq!(row.ptype, *ty, "row {} ptype", i);
        assert_eq!(row.deflt, *deflt, "row {} deflt", i);
    }
    assert_eq!(S_PARAMS[14].name, None); // cc :103 terminator
    assert_eq!(S_PARAMS[14].ptype, PtType::PtMax);
}