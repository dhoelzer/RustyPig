//! cmd_line_parity_test.rs — row 21 twin.
//! Ground: parser/cmd_line.cc 174 L / 4367 B / md5
//! 921c7804db05a4f14cbae2cce5a4a11c; parser/cmd_line.h 31 L / md5
//! f5948e7a0140f6ec6938d31beb2f0d98.
//!
//! Two faces:
//!  1. ground identity — the READ-ONLY ground .cc/.h md5 + line + byte
//!     counts (the ground-source immutability law).
//!  2. end-to-end behavior — the landed driver `parse_cmd_line` driven over
//!     a real argv, asserting the `-q -c` quiet+config path, the `-r`
//!     read-mode + trough-source path, the `-i` daq-input path, the
//!     `--inline --inline-test` check_flags fatal leg, and the empty-argv
//!     help path.

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/parser/cmd_line.cc", ground_base())).as_str()
}
fn ground_lit_2() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/parser/cmd_line.h", ground_base())).as_str()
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

#[cfg(test)]
mod tests {
    use super::*;
    use snort3::main::snort_module::{NullWorld, RUN_FLAG__READ};
    use snort3::parser::cmd_line::parse_cmd_line;

    #[test]
    fn ground_cc_identity() {
        let p = Path::new(ground_lit_1());
        assert!(p.exists(), "ground cmd_line.cc missing");
        let bytes = read(p);
        assert_eq!(md5_hex(&bytes), "921c7804db05a4f14cbae2cce5a4a11c");
        assert_eq!(bytes.len(), 4367, "ground cmd_line.cc byte count");
        // ground header ends with trailing newline -> newline_count, no +1
        let nl = bytes.iter().filter(|&&b| b == b'\n').count();
        assert_eq!(nl, 174, "ground cmd_line.cc line count");
    }

    #[test]
    fn ground_h_identity() {
        let p = Path::new(ground_lit_2());
        assert!(p.exists(), "ground cmd_line.h missing");
        let bytes = read(p);
        assert_eq!(md5_hex(&bytes), "f5948e7a0140f6ec6938d31beb2f0d98");
        let nl = bytes.iter().filter(|&&b| b == b'\n').count();
        assert_eq!(nl, 31, "ground cmd_line.h line count");
    }

    // ---- end-to-end behavior over the landed driver ----

    #[test]
    fn q_c_quiet_and_config() {
        // snort -q -c /etc/snort/snort.lua
        let argv = ["snort", "-q", "-c", "/etc/snort/snort.lua"];
        let mut w = NullWorld::default();
        let r = parse_cmd_line(&argv, &mut w).expect("q -c must not be fatal");
        assert_eq!(r.count, 4, "four argv tokens consumed after argv[0]");
        assert!(!r.fatal);
        // -q -> LOGGING_FLAG_QUIET via LogEngine::set_log_quiet
        assert!(r.mirror.log.log_quiet(), "-q must set log quiet");
        // -c -> conf_files.config_conf stores the lua conf path
        assert_eq!(r.mirror.conf_files.lua_conf, "/etc/snort/snort.lua");
    }

    #[test]
    fn r_read_mode_and_trough_source() {
        // snort -r pcaps/a.pcap
        let argv = ["snort", "-r", "pcaps/a.pcap"];
        let mut w = NullWorld::default();
        let r = parse_cmd_line(&argv, &mut w).expect("-r must not be fatal");
        assert_eq!(r.count, 2);
        assert_ne!(r.mirror.run_flags & RUN_FLAG__READ, 0, "-r sets RUN_FLAG__READ");
        assert_eq!(r.mirror.trough.object_list_len(), 1, "-r adds one trough source");
    }

    #[test]
    fn i_daq_input() {
        // snort -i eth0
        let argv = ["snort", "-i", "eth0"];
        let mut w = NullWorld::default();
        let r = parse_cmd_line(&argv, &mut w).expect("-i must not be fatal");
        let dc = r.mirror.daq_config.as_ref().expect("daq_config seeded");
        assert_eq!(dc.inputs, vec!["eth0".to_string()]);
    }

    #[test]
    fn inline_and_inline_test_is_fatal() {
        // snort --inline --inline-test -> check_flags ParseError -> FatalError
        let argv = ["snort", "--inline", "--inline-test"];
        let mut w = NullWorld::default();
        let r = parse_cmd_line(&argv, &mut w);
        assert!(r.is_none(), "inline + inline-test together must hit the fatal leg");
    }

    #[test]
    fn empty_argv_is_help_not_fatal() {
        // snort (no args) -> help_usage path, count 0, not fatal
        let argv = ["snort"];
        let mut w = NullWorld::default();
        let r = parse_cmd_line(&argv, &mut w).expect("empty argv must not be fatal");
        assert_eq!(r.count, 0, "no argv tokens consumed");
    }

    #[test]
    fn unknown_option_is_fatal() {
        // snort --no-such-option -> "unknown option" ParseError -> fatal
        let argv = ["snort", "--no-such-option"];
        let mut w = NullWorld::default();
        let r = parse_cmd_line(&argv, &mut w);
        assert!(r.is_none(), "unknown option must hit the fatal leg");
    }
}
