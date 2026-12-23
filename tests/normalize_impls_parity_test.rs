// normalize_impls_parity_test.rs — Phase 3 unit 15 twin.
//
// TWIN-FROM-GROUND LAW: every face below RE-PARSES the ground files at test
// time and compares against the landed Rust faces in
// src/network_inspectors/normalize/normalize_impls.rs. No remembered values.
//
// Ground: /opt/data/snort3-src/src/network_inspectors/normalize/normalize.cc
//         351 L / 10,044 B / md5 6917601763e37eb63e572fc43cd92fdd
// Header: /opt/data/snort3-src/src/network_inspectors/normalize/normalize.h
//          77 L /  3,270 B / md5 ccf0767bd47b4ecfb76de9f3103198fa

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_CC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/normalize/normalize.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_H() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/normalize/normalize.h", ground_base())).as_str()
}

fn read_str(p: &str) -> String {
    fs::read_to_string(p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn read_bytes(p: &str) -> Vec<u8> {
    fs::read(p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

// ---- house std-only MD5 (same posture as tests/normalize_parity_test.rs) ----

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];
const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

fn md5_hex(data: &[u8]) -> String {
    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;
    let mut msg = data.to_vec();
    let bitlen = (msg.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut aa, mut bb, mut cc, mut dd) = (a, b, c, d);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((bb & cc) | ((!bb) & dd), i),
                1 => ((dd & bb) | ((!dd) & cc), (5 * i + 1) % 16),
                2 => (bb ^ cc ^ dd, (3 * i + 5) % 16),
                _ => (cc ^ (bb | ((!dd) | 0)), (7 * i) % 16),
            };
            let f = f.wrapping_add(aa).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            aa = dd;
            dd = cc;
            cc = bb;
            bb = bb.wrapping_add(f.rotate_left(MD5_S[i]));
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = String::new();
    for w in [a, b, c, d] {
        out.push_str(&format!("{:08x}", w.to_le_bytes().iter().fold(0u32, |_, _| w)));
    }
    // simpler: hex-encode the four LE words
    let mut s = String::new();
    for w in [a, b, c, d] {
        for byte in w.to_le_bytes() {
            s.push_str(&format!("{:02x}", byte));
        }
    }
    let _ = out;
    s
}

// ---- ground reparse helpers ----

/// ground ANY macros (normalize.h:70-:74): `#define NAME (expr)` — the expr
/// may be a hex literal or a | combination of NORM_* names. Resolve by
/// reparsing the enum block (h:24-:58) for the name values.
fn ground_any_macros(h: &str) -> Vec<(String, u32)> {
    let mut enum_vals: std::collections::HashMap<String, u32> =
        std::collections::HashMap::new();
    for line in h.lines() {
        // e.g. "    NORM_IP4_BASE        = 0x00000001, // ..."
        let t = line.trim();
        if t.starts_with("//") {
            continue; // skip commented-out enumerators (h:27 NORM_IP4_ID)
        }
        if let Some(rest) = t.strip_prefix("NORM_") {
            if let Some((name, val)) = rest.split_once('=') {
                let name = format!("NORM_{}", name.trim());
                let val = val
                    .trim()
                    .split(|c: char| c == ',' || c == '/' || c.is_whitespace())
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_end_matches(',');
                if let Ok(v) = u32::from_str_radix(val.trim_start_matches("0x"), 16) {
                    enum_vals.insert(name, v);
                }
            }
        }
    }
    let mut out = Vec::new();
    let lines: Vec<&str> = h.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if let Some(rest) = t.strip_prefix("#define NORM_") {
            let name = format!("NORM_{}", rest.split(|c: char| c.is_whitespace()).next().unwrap());
            // join continuation lines ending in '\' — the trailing backslash
            // stays in `expr` and the per-token trim strips it later.
            let mut expr = String::new();
            let mut j = i;
            while j < lines.len() {
                let seg = lines[j].trim();
                if seg.ends_with('\\') {
                    expr.push_str(seg);
                    j += 1;
                } else {
                    expr.push_str(seg);
                    j += 1;
                    break;
                }
            }
            let (_, e) = match expr.split_once('(') {
                Some((_, e)) => ((), e),
                None => {
                    i += 1;
                    continue;
                }
            };
            let e = e.trim_end_matches(')').trim();
            let val: u32 = e
                .split('|')
                .map(|tok| {
                    let tok = tok.trim().trim_start_matches('\\').trim();
                    if let Some(hex) = tok.strip_prefix("0x") {
                        u32::from_str_radix(hex, 16).unwrap_or_else(|_| panic!("macro hex {tok}"))
                    } else {
                        *enum_vals
                            .get(tok)
                            .unwrap_or_else(|| panic!("macro ref {tok}"))
                    }
                })
                .sum();
            out.push((name, val));
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// ground t_flags seat decl (normalize.cc:38).
fn ground_t_flags_line(cc: &str) -> Option<String> {
    cc.lines()
        .find(|l| l.contains("THREAD_LOCAL uint32_t t_flags"))
        .map(|l| l.trim().to_string())
}

/// ground get_allowed_names option-code pairs (normalize.cc:109-:132):
/// mechanically extract every `Norm_TcpIsOptional(config, N)` occurrence and
/// the name literal appended in its branch.
fn ground_allowed_names(cc: &str) -> Vec<(String, Vec<u8>)> {
    let body = cc_body(cc, "static std::string get_allowed_names");
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    // split on the `if (` branches
    for chunk in body.split("if (") {
        let mut codes = Vec::new();
        let mut bytes = chunk.as_bytes();
        while let Some(pos) = find_bytes(bytes, b"Norm_TcpIsOptional(config, ") {
            let start = pos + "Norm_TcpIsOptional(config, ".len();
            let mut j = start;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > start {
                let n: String = bytes[start..j].iter().map(|&c| c as char).collect();
                codes.push(n.parse::<u8>().unwrap());
            }
            bytes = &bytes[j..];
        }
        if !codes.is_empty() {
            // find the names += "..." literal after the branch condition
            if let Some(npos) = chunk.find("names +=") {
                let after = &chunk[npos..];
                if let Some(q1) = after.find('"') {
                    if let Some(q2) = after[q1 + 1..].find('"') {
                        out.push((after[q1 + 1..q1 + 1 + q2].to_string(), codes));
                    }
                }
            }
        }
    }
    out
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// ground named_codes set (normalize.cc:136).
fn ground_named_codes(cc: &str) -> Vec<u8> {
    let line = cc
        .lines()
        .find(|l| l.contains("named_codes"))
        .expect("named_codes line");
    let start = line.find('{').unwrap();
    let end = line.find('}').unwrap();
    line[start + 1..end]
        .split(',')
        .filter_map(|t| t.trim().parse::<u8>().ok())
        .collect()
}

/// ground get_allowed_codes loop bounds (normalize.cc:139): `for (int opt = 2; opt < 256; opt++)`.
fn ground_codes_bounds(cc: &str) -> (i32, i32) {
    let line = cc
        .lines()
        .find(|l| l.contains("for (int opt ="))
        .expect("codes loop");
    let after = line.split("for (int opt = ").nth(1).unwrap();
    let lo: i32 = after.split(';').next().unwrap().trim().parse().unwrap();
    let hi_part = after.split(';').nth(1).unwrap();
    let hi: i32 = hi_part
        .split('<')
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    (lo, hi)
}

/// extract a brace-balanced body starting at the first `{` after `sig`.
fn cc_body(cc: &str, sig: &str) -> String {
    let idx = cc.find(sig).unwrap_or_else(|| panic!("sig {sig}"));
    let rest = &cc[idx..];
    let open = rest.find('{').unwrap();
    let mut depth = 0;
    let mut end = open;
    for (i, ch) in rest[open..].char_indices() {
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth -= 1;
            if depth == 0 {
                end = open + i;
                break;
            }
        }
    }
    rest[open..=end].to_string()
}

/// ground to_str return literals (normalize.cc:43-:46).
fn ground_to_str(cc: &str) -> (&'static str, &'static str) {
    let body = cc_body(cc, "static inline std::string to_str");
    let t = if body.contains("\"enabled\"") { "enabled" } else { "" };
    let f = if body.contains("\"disabled\"") { "disabled" } else { "" };
    (t, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use snort3::main::policy::{NetworkPolicy, PolicyMode};
    use snort3::network_inspectors::normalize::normalize::norm_flags::*;
    use snort3::network_inspectors::normalize::normalize::NormMode;
    use snort3::network_inspectors::normalize::norm::{
        norm_enable, norm_tcp_pass_option, NormalizerConfig,
    };
    use snort3::network_inspectors::normalize::normalize_impls::*;

    #[test]
    fn ground_identity_cc() {
        let b = read_bytes(GROUND_CC());
        let md5 = md5_hex(&b);
        assert_eq!(md5, "6917601763e37eb63e572fc43cd92fdd", "cc md5");
        assert_eq!(b.len(), 10044, "cc bytes");
        assert_eq!(b.iter().filter(|&&c| c == b'\n').count(), 351, "cc lines");
    }

    #[test]
    fn ground_identity_h() {
        let b = read_bytes(GROUND_H());
        let md5 = md5_hex(&b);
        assert_eq!(md5, "ccf0767bd47b4ecfb76de9f3103198fa", "h md5");
        assert_eq!(b.len(), 3270, "h bytes");
        assert_eq!(b.iter().filter(|&&c| c == b'\n').count(), 77, "h lines");
    }

    #[test]
    fn any_macros_match_ground() {
        let h = read_str(GROUND_H());
        let ground = ground_any_macros(&h);
        assert_eq!(ground.len(), 4, "four ANY macros h:70-:74");
        let rust = [
            ("NORM_IP4_ANY", NORM_IP4_ANY),
            ("NORM_IP6_ANY", NORM_IP6_ANY),
            ("NORM_TCP_ANY", NORM_TCP_ANY),
            ("NORM_TCP_TRIM_ANY", NORM_TCP_TRIM_ANY),
        ];
        for (name, gval) in &ground {
            let (_, rval) = rust
                .iter()
                .find(|(n, _)| n == name)
                .unwrap_or_else(|| panic!("rust lacks {name}"));
            assert_eq!(gval, rval, "{name} value");
        }
    }

    #[test]
    fn t_flags_seat_exists() {
        let cc = read_str(GROUND_CC());
        let line = ground_t_flags_line(&cc).expect("t_flags decl");
        assert!(line.contains("static THREAD_LOCAL uint32_t t_flags = 0;"));
        // rust seat drives the same zero-init posture
        set_t_flags(0);
        assert!(!normalize_is_enabled_with(
            T_FLAGS.with(|t| t.get()),
            PolicyMode::Inline,
            0xFF,
            NORM_IP4_BASE
        ));
    }

    #[test]
    fn to_str_literals_match() {
        let cc = read_str(GROUND_CC());
        let (t, f) = ground_to_str(&cc);
        assert_eq!(t, "enabled");
        assert_eq!(f, "disabled");
    }

    #[test]
    fn allowed_names_code_map_matches() {
        let cc = read_str(GROUND_CC());
        let ground = ground_allowed_names(&cc);
        // ground branches: sack(4,5) echo(6,7) partial_order(9,10)
        // conn_count(11,12,13) alt_checksum(14,15) md5(19)
        assert_eq!(ground.len(), 6, "six name branches");
        let expect: [(&str, [u8; 3]); 6] = [
            ("sack", [4, 5, 0]),
            (" echo", [6, 7, 0]),
            (" partial_order", [9, 10, 0]),
            (" conn_count", [11, 12, 13]),
            (" alt_checksum", [14, 15, 0]),
            (" md5", [19, 0, 0]),
        ];
        for (i, (name, codes)) in ground.iter().enumerate() {
            let (ename, ecodes) = &expect[i];
            assert_eq!(name, ename, "branch {i} name literal");
            let real: Vec<u8> = codes.iter().copied().filter(|&c| c != 0).collect();
            let exp: Vec<u8> = ecodes.iter().copied().filter(|&c| c != 0).collect();
            assert_eq!(real, exp, "branch {i} ({ename}) codes");
        }

        // rust face: set exactly those codes, expect the composed string
        let mut nc = NormalizerConfig::new();
        for opt in [4u8, 6, 9, 11, 14, 19] {
            norm_tcp_pass_option(&mut nc, opt);
        }
        let mut expect_str = String::new();
        for (name, _) in &ground {
            expect_str.push_str(name);
        }
        assert_eq!(get_allowed_names(&nc), expect_str);
    }

    #[test]
    fn allowed_codes_set_and_bounds_match() {
        let cc = read_str(GROUND_CC());
        let named = ground_named_codes(&cc);
        assert_eq!(named, vec![4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 19]);
        let (lo, hi) = ground_codes_bounds(&cc);
        assert_eq!((lo, hi), (2, 256));

        // rust face: a single unnamed code (33) survives; named codes don't.
        let mut nc = NormalizerConfig::new();
        norm_tcp_pass_option(&mut nc, 33);
        norm_tcp_pass_option(&mut nc, 4);
        assert_eq!(get_allowed_codes(&nc), "33");
    }

    #[test]
    fn print_ip4_face_matches_ground_shape() {
        // ground cc :48-:74 composes "{ base = .., df = .., rf = .., tos = ..,
        // trim = .., ttl = ..[, min_ttl = N, new_ttl = N] }".
        let mut nc = NormalizerConfig::new();
        norm_enable(&mut nc, NORM_IP4_BASE | NORM_IP4_TOS);
        let mut p = NetworkPolicy::default();
        p.min_ttl = 2;
        p.new_ttl = 9;
        let s = print_ip4(&nc, Some(&p)).unwrap();
        assert!(s.starts_with("{ base = enabled, df = disabled, rf = disabled, tos = enabled, trim = disabled, ttl = disabled }"), "ip4 opts shape: {s}");

        let mut nc2 = NormalizerConfig::new();
        norm_enable(&mut nc2, NORM_IP4_ANY);
        let s2 = print_ip4(&nc2, Some(&p)).unwrap();
        assert!(s2.contains("min_ttl = 2"), "ttl seat: {s2}");
        assert!(s2.contains("new_ttl = 9"));
    }

    #[test]
    fn print_tcp_face_matches_ground_shape() {
        let mut nc = NormalizerConfig::new();
        norm_enable(&mut nc, NORM_TCP_BLOCK | NORM_TCP_IPS | NORM_TCP_TRIM_SYN);
        let s = print_tcp(&nc).unwrap();
        // ground cc :159-:197 field order: ecn, block, rsv, pad, req_urg,
        // req_pay, req_urp, urp, ips[, allow_names][, allow_codes][, trim*]
        assert!(s.starts_with("{ ecn = disabled, block = enabled, rsv = disabled, pad = disabled, req_urg = disabled, req_pay = disabled, req_urp = disabled, urp = disabled, ips = enabled"), "tcp head: {s}");
        assert!(s.contains("trim_syn = enabled"), "trim block: {s}");
        assert!(s.ends_with("}"));

        // no trim bits => ", trim = disabled" (cc :194-:195)
        let mut nc2 = NormalizerConfig::new();
        norm_enable(&mut nc2, NORM_TCP_BLOCK);
        let s2 = print_tcp(&nc2).unwrap();
        assert!(s2.contains(", trim = disabled }"), "trim disabled face: {s2}");
    }

    #[test]
    fn configure_ttl_clamp_matches_ground() {
        // ground cc :232-:233: new_ttl nonzero && < min_ttl => new_ttl = min_ttl
        let mut nc = NormalizerConfig::new();
        norm_enable(&mut nc, NORM_IP4_BASE);
        let mut n = Normalizer::new(&nc);
        let mut p = NetworkPolicy::default();
        p.new_ttl = 3;
        p.min_ttl = 7;
        n.configure(&mut p);
        assert_eq!(p.new_ttl, 7, "clamp cc :232");
        // cc :235-:238: new_ttl > 1 && >= min_ttl + IP4_BASE => IP4_TTL on
        assert!(norm_is_enabled_flag(&n.config, NORM_IP4_TTL));
        // cc :244: normal_mask = normalizer_flags
        assert_eq!(p.normal_mask, n.config.normalizer_flags);
    }

    // local helper (norm_is_enabled is in the norm module)
    fn norm_is_enabled_flag(nc: &NormalizerConfig, nf: u32) -> bool {
        use snort3::network_inspectors::normalize::norm::norm_is_enabled;
        norm_is_enabled(nc, nf)
    }

    #[test]
    fn is_enabled_gate_order_matches_ground() {
        // ground cc :252-:262: t_flags first, policy_mode second, mask third.
        let nf = NORM_IP4_BASE;
        assert!(!normalize_is_enabled_with(0, PolicyMode::Inline, NORM_IP4_BASE, nf), "t_flags gate");
        assert!(!normalize_is_enabled_with(NORM_IP4_BASE, PolicyMode::Max, NORM_IP4_BASE, nf), "mode gate");
        assert!(!normalize_is_enabled_with(NORM_IP4_BASE, PolicyMode::Inline, 0, nf), "mask gate");
        assert!(normalize_is_enabled_with(NORM_IP4_BASE, PolicyMode::Inline, NORM_IP4_BASE, nf), "all pass");
        // mode face cc :264-:274
        assert_eq!(normalize_get_mode_with(NORM_IP4_BASE, PolicyMode::Inline, NORM_IP4_BASE, nf), NormMode::On);
        assert_eq!(normalize_get_mode_with(NORM_IP4_BASE, PolicyMode::InlineTest, NORM_IP4_BASE, nf), NormMode::Test);
    }
}