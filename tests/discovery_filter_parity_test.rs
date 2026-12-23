//! Parity twin for snort3 `helpers/discovery_filter.{h,cc}` (U88-item-1:
//! the data/list layer of `DiscoveryFilter`; U88-item-2: the ctor
//! config-file parsing leg and the Packet-walk faces).
//!
//! Scope: the ground TEST_CASEs (cc :402-:629) are ALL Packet-driven
//! (`snort::Packet`, DAQ pkthdr, flow, ip_api walks). U88-item-2 landed
//! the Packet-walk faces and the ctor parsing, so this twin now:
//!
//!   (1) pins ground identity (md5 + byte counts + line counts, re-measured
//!       mechanically at runtime);
//!   (2) re-parses the ground text mechanically and asserts the landed Rust
//!       faces carry every enum discriminant, flag constant, the
//!       `proto_port_key` shift/or expression (replayed, not hand-computed),
//!       both named_ip concatenation orders (replayed verbatim), and the
//!       array bounds DF_MAX / NUM_DIRECTIONS;
//!   (3) replays `proto_port_key` against ground-expression-derived vectors;
//!   (4) round-trips `add_ip`/`get_list` and `add_ip_port`/`get_port_list`
//!       through the landed Vartable, asserting the var names the ground
//!       concatenation would produce;
//!   (5) pins `exclude_empty` semantics (cc :353-:363) including a manually
//!       seeded empty-head var;
//!   (6) re-parses the U88-item-2 ground faces mechanically: the five-way
//!       Analyze-key cascade (cc :110-:129), the portexclusion direction
//!       cascade (cc :158-:176), the config_intf parse gates (cc :90-:107),
//!       the flag-cache overload body (cc :224-:240), the
//!       `is_port_excluded` gates (cc :288-:333) and the any-intf merge
//!       loop (cc :179-:192);
//!   (7) drives the ctor config parsing through temp files and replays the
//!       five ground TEST_CASEs (cc :402-:629) against the landed faces —
//!       including the `getprotobyname` seam pin (the landed proto-name
//!       provider now rides the REAL libc face — `libc::getprotobyname` —
//!       so the config-driven portexclusion leg resolves "tcp" -> 6 and
//!       creates the SERVER port list; the behavioral port-exclusion replay
//!       rides the post-resolution `add_ip_port` seat);
//!   (8) drives the Packet-walk faces (is_app/is_host/is_user_monitored,
//!       the flag-cache overload, `is_port_excluded`) through constructed
//!       Packets (raw pkth/flow pointers per the house `as_ref` guard
//!       pattern, production deviation (g));
//!   (9) pins the production landing identity (FINALIZED LAST — house
//!       chicken-and-egg law).
//!
//! The `UNIT_TEST` friend `is_port_excluded_test` (cc :395-:400, h :79-:81)
//! stays out of scope: Rust has no friend mechanism, and the twin drives
//! the landed `is_port_excluded` pub face directly (production deviation
//! (c) posture).
//!
//! Ground resolution: `CARGO_MANIFEST_DIR + "/../snort3-src"` per the house
//! law 4 pattern (challenge_response_auth_parity_test.rs:117-123); from the
//! worktree it resolves through the `/opt/data/wt/snort3-src` symlink, from
//! the main checkout directly.

use snort3::detection::ips_context::DAQ_PktHdr_t;
use snort3::flow::flow::Flow;
use snort3::helpers::discovery_filter::{
    DiscoveryFilter, Direction, FilterType, FlowCheckDirection, IntfType, DF_ANY_INTF,
    DF_APP_CHECKED, DF_APP_MONITORED, DF_HOST_CHECKED, DF_HOST_MONITORED, DF_MAX, DF_USER_CHECKED,
    DF_USER_MONITORED, NUM_DIRECTIONS,
};
use snort3::ips_options::ips_ip_proto::getprotobyname;
use snort3::packet_io::sfdaq::DAQ_PKTHDR_UNKNOWN;
use snort3::protocols::ipv4::Ipv4;
use snort3::protocols::packet::{Packet, PKT_FROM_CLIENT, PKT_FROM_SERVER};
use snort3::protocols::protocol_ids::protocol_ids::PROTO_TCP;
use snort3::sfip::sf_ip::SfIp;
use snort3::sfip::sf_returns::{AF_INET, SfIpRet};
use snort3::sfip::sf_ipvar::SfIpVar;
use snort3::sfip::sf_vartable::Vartable;
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// house std-only MD5 (sigsafe_parity_test.rs:75-131 template — the crate
// exposes only Md5Ctx, so every twin carries its own block)
// ---------------------------------------------------------------------------
fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let kk: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * (2u64.pow(32) as f64)) as u32)
        .collect();
    let mut msg = input.to_vec();
    let bitlen = (input.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    let mut a0 = 0x67452301u32;
    let mut b0 = 0xefcdab89u32;
    let mut c0 = 0x98badcfeu32;
    let mut d0 = 0x10325476u32;
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | ((!b) & d), i),
                1 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f2 = f.wrapping_add(a).wrapping_add(kk[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// ground resolution (house law 4 + the challenge_response_auth precedent)
// ---------------------------------------------------------------------------
fn ground_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../snort3-src/src/helpers")
}

fn ground_read(name: &str) -> Vec<u8> {
    let p = ground_dir().join(name);
    fs::read(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

fn ground_text(name: &str) -> String {
    String::from_utf8(ground_read(name)).expect("ground is UTF-8")
}

fn lines(text: &str) -> Vec<&str> {
    text.lines().collect()
}

// ===========================================================================
// (1) ground identity — the pair under test, md5/size/line-count pinned
// ===========================================================================

#[test]
fn ground_header_identity() {
    let bytes = ground_read("discovery_filter.h");
    // 84 L / 3412 B / md5 6d0c2540febf8e420a8ea879a9f7903d
    assert_eq!(bytes.len(), 3412, ".h byte count drifted — re-measure and re-pin");
    assert_eq!(
        md5_hex(&bytes),
        "6d0c2540febf8e420a8ea879a9f7903d",
        ".h md5 drifted — re-measure and re-pin"
    );
    let text = String::from_utf8(bytes).expect("UTF-8");
    assert_eq!(text.lines().count(), 84, ".h line count drifted");
}

#[test]
fn ground_cc_identity() {
    let bytes = ground_read("discovery_filter.cc");
    // 631 L / 20713 B / md5 a0ca049d58bc3c03524bd5f745f130f5
    assert_eq!(bytes.len(), 20713, ".cc byte count drifted — re-measure and re-pin");
    assert_eq!(
        md5_hex(&bytes),
        "a0ca049d58bc3c03524bd5f745f130f5",
        ".cc md5 drifted — re-measure and re-pin"
    );
    let text = String::from_utf8(bytes).expect("UTF-8");
    assert_eq!(text.lines().count(), 631, ".cc line count drifted");
}

// ===========================================================================
// (2) ground fidelity — mechanical re-parse of the ground text (the
//     TWIN-FROM-GROUND law: expected faces are re-parsed, never hand-written)
// ===========================================================================

/// Parse `enum NAME { A, B, ... };` into (name, [(entry, value), ...]) where
/// value honours explicit `= N` and successive implicit increments (the C
/// rule). Only the first declaration on a line is considered.
fn parse_enum(text: &str, name: &str) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix(&format!("enum {name} ")) else {
            continue;
        };
        let Some(inner) = rest.split('{').nth(1) else { continue };
        let Some(body) = inner.split('}').next() else { continue };
        let mut next = 0i64;
        for entry in body.split(',') {
            let entry = entry.trim();
            if entry.is_empty() {
                continue;
            }
            let (entry_name, value) = match entry.split_once('=') {
                Some((n, v)) => (n.trim(), v.trim().parse::<i64>().expect("int literal")),
                None => (entry, next),
            };
            out.push((entry_name.to_string(), value));
            next = value + 1;
        }
        break;
    }
    out
}

#[test]
fn ground_enum_filter_type() {
    let h = ground_text("discovery_filter.h");
    // h :30 — `enum FilterType { DF_APP, DF_HOST, DF_USER, DF_MAX };`
    let parsed = parse_enum(&h, "FilterType");
    let expected = [
        ("DF_APP".to_string(), FilterType::App as i64),
        ("DF_HOST".to_string(), FilterType::Host as i64),
        ("DF_USER".to_string(), FilterType::User as i64),
        ("DF_MAX".to_string(), FilterType::Max as i64),
    ];
    assert_eq!(parsed.len(), expected.len(), "h :30 entry count");
    for (got, want) in parsed.iter().zip(expected.iter()) {
        assert_eq!(got.0, want.0, "h :30 entry name");
        assert_eq!(got.1, want.1, "h :30 discriminant for {}", want.0);
    }
}

#[test]
fn ground_enum_flow_check_direction() {
    let h = ground_text("discovery_filter.h");
    // h :31 — `enum FlowCheckDirection { DF_NONE, DF_CLIENT, DF_SERVER };`
    let parsed = parse_enum(&h, "FlowCheckDirection");
    let expected = [
        ("DF_NONE".to_string(), FlowCheckDirection::None as i64),
        ("DF_CLIENT".to_string(), FlowCheckDirection::Client as i64),
        ("DF_SERVER".to_string(), FlowCheckDirection::Server as i64),
    ];
    assert_eq!(parsed.len(), expected.len(), "h :31 entry count");
    for (got, want) in parsed.iter().zip(expected.iter()) {
        assert_eq!(got.0, want.0, "h :31 entry name");
        assert_eq!(got.1, want.1, "h :31 discriminant for {}", want.0);
    }
}

#[test]
fn ground_enum_direction_private() {
    let h = ground_text("discovery_filter.h");
    let ls = lines(&h);
    // h :49 `private:` ... h :51 `enum Direction { CLIENT, SERVER, NUM_DIRECTIONS };`
    let priv_line = ls.iter().position(|l| l.trim() == "private:").expect("h :49 private:");
    let dir_idx = ls
        .iter()
        .position(|l| l.trim().starts_with("enum Direction "))
        .expect("h :51 enum Direction");
    assert!(dir_idx > priv_line, "ground Direction is declared under private:");
    let parsed = parse_enum(&h, "Direction");
    let expected = [
        ("CLIENT".to_string(), Direction::Client as i64),
        ("SERVER".to_string(), Direction::Server as i64),
        ("NUM_DIRECTIONS".to_string(), Direction::NumDirections as i64),
    ];
    assert_eq!(parsed.len(), expected.len(), "h :51 entry count");
    for (got, want) in parsed.iter().zip(expected.iter()) {
        assert_eq!(got.0, want.0, "h :51 entry name");
        assert_eq!(got.1, want.1, "h :51 discriminant for {}", want.0);
    }
}

#[test]
fn ground_df_any_intf() {
    let h = ground_text("discovery_filter.h");
    // h :33-:34 — `typedef int32_t IntfType;` / `#define DF_ANY_INTF INT32_MAX`
    assert!(h.contains("typedef int32_t IntfType;"), "h :33 typedef");
    assert!(h.contains("#define DF_ANY_INTF INT32_MAX"), "h :34 define");
    assert_eq!(DF_ANY_INTF, i32::MAX as IntfType, "DF_ANY_INTF == INT32_MAX");
    // and the landed constant IS i32::MAX (same face, re-asserted)
    assert_eq!(i32::MAX, 2147483647);
}

#[test]
fn ground_flag_constants() {
    let cc = ground_text("discovery_filter.cc");
    // cc :43-:48 — the six #defines, re-parsed line by line
    let want: [(&str, u8); 6] = [
        ("DF_APP_CHECKED", DF_APP_CHECKED),
        ("DF_APP_MONITORED", DF_APP_MONITORED),
        ("DF_HOST_CHECKED", DF_HOST_CHECKED),
        ("DF_HOST_MONITORED", DF_HOST_MONITORED),
        ("DF_USER_CHECKED", DF_USER_CHECKED),
        ("DF_USER_MONITORED", DF_USER_MONITORED),
    ];
    for (name, landed) in want {
        let found = cc
            .lines()
            .find(|l| l.trim().starts_with(&format!("#define {name} ")))
            .unwrap_or_else(|| panic!("cc missing #define {name}"));
        let value = u8::from_str_radix(
            found.split_whitespace().last().expect("value").trim_start_matches("0x"),
            16,
        )
        .unwrap_or_else(|e| panic!("parse {name} value: {e}"));
        assert_eq!(landed, value, "{name} value drifted from ground");
    }
}

#[test]
fn ground_proto_port_key_expression() {
    let h = ground_text("discovery_filter.h");
    // h :65-:68 — the body `return (proto << 16) | port;`
    let body = h
        .lines()
        .find(|l| l.trim().contains("<< 16") && l.trim().contains("port"))
        .expect("h :67 proto_port_key body");
    let body = body.trim();
    assert!(body.starts_with("return"), "h :67 shape");
    assert!(body.contains("(proto << 16) | port"), "h :67 exact expression");
    // Replay the ground expression in Rust over a vector of pairs and pin
    // the landed face against the replay (never hand-computed).
    let vectors: [(u16, u16); 8] = [
        (6, 80),
        (17, 53),
        (6, 443),
        (17, 5353),
        (1, 0),
        (0, 0),
        (255, 65535),
        (132, 1234),
    ];
    for (proto, port) in vectors {
        let replayed = ((proto as u32) << 16) | (port as u32); // the ground expression
        assert_eq!(
            DiscoveryFilter::proto_port_key(proto, port),
            replayed,
            "proto_port_key({proto},{port}) != ground replay"
        );
    }
    // spot-pins against the replay of (6,80) and (17,53) (the brief's examples)
    assert_eq!(DiscoveryFilter::proto_port_key(6, 80), ((6u32) << 16) | 80u32);
    assert_eq!(DiscoveryFilter::proto_port_key(17, 53), ((17u32) << 16) | 53u32);
}

#[test]
fn ground_named_ip_concatenation_add_ip() {
    let cc = ground_text("discovery_filter.cc");
    let ls = lines(&cc);
    // cc :342-:346 — the four-piece build, in order:
    //   named_ip = to_string((int)type);  named_ip += "_";
    //   named_ip += to_string(intf);      named_ip += " ";
    //   named_ip += ip;
    let idx = ls
        .iter()
        .position(|l| l.contains("string named_ip = to_string((int)type);"))
        .expect("cc :342 named_ip build");
    assert!(ls[idx + 1].contains("named_ip += \"_\";"), "cc :343");
    assert!(ls[idx + 2].contains("named_ip += to_string(intf);"), "cc :344");
    assert!(ls[idx + 3].contains("named_ip += \" \";"), "cc :345");
    assert!(ls[idx + 4].contains("named_ip += ip;"), "cc :346");
    // Replay the ground concatenation for (FilterType::App, DF_ANY_INTF) and
    // pin the landed add_ip's stored var name against it. The var NAME the
    // table stores is the token before the first space (sfvar_alloc, landed
    // sf_ipvar.rs:634-:651): "0_2147483647 1.1.1.0/24" -> "0_2147483647".
    let replayed_name = format!("{}_{}", FilterType::App as i32, DF_ANY_INTF);
    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    df.add_ip(FilterType::App, DF_ANY_INTF, "1.1.1.0/24");
    let var = df.get_list(FilterType::App, DF_ANY_INTF, false).expect("list");
    assert_eq!(var.name.as_deref(), Some(replayed_name.as_str()));
}

#[test]
fn ground_named_ip_concatenation_add_ip_port() {
    let cc = ground_text("discovery_filter.cc");
    let ls = lines(&cc);
    // cc :375-:381 — the five-piece build, in order:
    //   named_ip = to_string(dir);        named_ip += "_";
    //   named_ip += to_string(proto);     named_ip += "_";
    //   named_ip += to_string(port);      named_ip += " ";
    //   named_ip += ip;
    let idx = ls
        .iter()
        .position(|l| l.contains("string named_ip = to_string(dir);"))
        .expect("cc :375 named_ip build");
    assert!(ls[idx + 1].contains("named_ip += \"_\";"), "cc :376");
    assert!(ls[idx + 2].contains("named_ip += to_string(proto);"), "cc :377");
    assert!(ls[idx + 3].contains("named_ip += \"_\";"), "cc :378");
    assert!(ls[idx + 4].contains("named_ip += to_string(port);"), "cc :379");
    assert!(ls[idx + 5].contains("named_ip += \" \";"), "cc :380");
    assert!(ls[idx + 6].contains("named_ip += ip;"), "cc :381");
    // Replay for (Direction::Server, 6, 80): name token "1_6_80".
    let replayed_name = format!("{}_{}_{}", Direction::Server as i32, 6u16, 80u16);
    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    df.add_ip_port(Direction::Server, 6, 80, "10.0.0.2");
    let key = DiscoveryFilter::proto_port_key(6, 80);
    let var = df.get_port_list(Direction::Server, key).expect("port list");
    assert_eq!(var.name.as_deref(), Some(replayed_name.as_str()));
}

#[test]
fn ground_array_bounds_and_members() {
    let h = ground_text("discovery_filter.h");
    // h :72 — `std::unordered_map<IntfType, sfip_var_t*> intf_ip_list[DF_MAX];`
    assert!(
        h.contains("intf_ip_list[DF_MAX]"),
        "h :72 intf_ip_list[DF_MAX] member"
    );
    // h :77 — `std::unordered_map<uint32_t, sfip_var_t*> port_ip_list[NUM_DIRECTIONS];`
    assert!(
        h.contains("port_ip_list[NUM_DIRECTIONS]"),
        "h :77 port_ip_list[NUM_DIRECTIONS] member"
    );
    // h :73 — `vartable_t* vartable = nullptr;`
    assert!(h.contains("vartable_t* vartable = nullptr;"), "h :73 vartable member");
    // The landed array lengths equal the ground bounds (re-parsed above):
    // DF_MAX == the DF_MAX discriminant, NUM_DIRECTIONS == NUM_DIRECTIONS.
    assert_eq!(DF_MAX, FilterType::Max as usize, "DF_MAX bound");
    assert_eq!(NUM_DIRECTIONS, Direction::NumDirections as usize, "NUM_DIRECTIONS bound");
    let df = DiscoveryFilter::default();
    assert_eq!(df.intf_ip_list.len(), DF_MAX, "landed intf_ip_list length");
    assert_eq!(df.port_ip_list.len(), NUM_DIRECTIONS, "landed port_ip_list length");
}

// ===========================================================================
// (3) proto_port_key vectors — the ground expression replayed, per the brief
// ===========================================================================

#[test]
fn proto_port_key_vectors() {
    // Vectors derived from the ground expression `(proto << 16) | port`
    // (h :67) replayed above in ground_proto_port_key_expression; pinned
    // here as explicit expectations of the replay:
    assert_eq!(DiscoveryFilter::proto_port_key(6, 80), 0x0006_0050);
    assert_eq!(DiscoveryFilter::proto_port_key(17, 53), 0x0011_0035);
    assert_eq!(DiscoveryFilter::proto_port_key(255, 65535), 0x00FF_FFFF);
    assert_eq!(DiscoveryFilter::proto_port_key(6, 443), 0x0006_01BB);
    assert_eq!(DiscoveryFilter::proto_port_key(0, 0), 0x0000_0000);
    // The C promotes to int before shifting; the Rust u32 widening yields
    // identical bits (documented in the production proto_port_key doc).
    assert_eq!(
        DiscoveryFilter::proto_port_key(0xFFFF, 0xFFFF),
        0xFFFF_FFFF
    );
}

// ===========================================================================
// (4) round-trips through the landed Vartable
// ===========================================================================

#[test]
fn add_ip_get_list_roundtrip() {
    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    // cc :335-:351 first add: no list yet -> named_ip build + emplace
    df.add_ip(FilterType::Host, 2, "1.1.1.0/24");
    let var = df.get_list(FilterType::Host, 2, false).expect("host list");
    assert_eq!(var.head.len(), 1, "one node parsed");
    // cc :337-:339 second add: list exists -> add_to_var into the same var
    df.add_ip(FilterType::Host, 2, "2.2.2.0/24");
    let var = df.get_list(FilterType::Host, 2, false).expect("host list");
    assert_eq!(var.head.len(), 2, "second add merged into the same var");
    // other types/interfaces stay separate (h :72 map per type)
    assert!(df.get_list(FilterType::App, 2, false).is_none());
    assert!(df.get_list(FilterType::Host, 3, false).is_none());
}

#[test]
fn add_ip_noop_without_vartable() {
    // deviation (b): ground sfvt_add_str(nullptr, ...) returns SFIP_FAILURE
    // (sf_vartable.cc:217-218) — with vartable None the landed add_ip must
    // not create a list either.
    let mut df = DiscoveryFilter::default();
    df.add_ip(FilterType::User, 0, "3.3.3.0/24");
    assert!(df.get_list(FilterType::User, 0, false).is_none());
    df.add_ip_port(Direction::Client, 6, 80, "3.3.3.1");
    assert!(df
        .get_port_list(Direction::Client, DiscoveryFilter::proto_port_key(6, 80))
        .is_none());
}

#[test]
fn add_ip_port_get_port_list_roundtrip() {
    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    let key = DiscoveryFilter::proto_port_key(6, 80);
    // cc :365-:386
    df.add_ip_port(Direction::Server, 6, 80, "10.0.0.2");
    df.add_ip_port(Direction::Server, 6, 80, "10.0.0.3");
    let var = df.get_port_list(Direction::Server, key).expect("server list");
    assert_eq!(var.head.len(), 2, "both adds merged into one var");
    // cc :388-:393 — missing key -> None
    assert!(df
        .get_port_list(Direction::Server, DiscoveryFilter::proto_port_key(17, 53))
        .is_none());
    // directions are separate caches (h :77)
    df.add_ip_port(Direction::Client, 6, 80, "10.0.0.1");
    assert_eq!(
        df.get_port_list(Direction::Client, key).expect("client list").head.len(),
        1
    );
}

// ===========================================================================
// (5) exclude_empty semantics (cc :353-:363)
// ===========================================================================

#[test]
fn get_list_exclude_empty_semantics() {
    // cc :358-:361: "If head is empty and the boolean flag is true, treat
    // every IP as excluded." Faithful equivalent: landed SfIpVar.head is a
    // Vec, so `head.is_empty()` == C `head == nullptr`.
    let mut df = DiscoveryFilter::default();
    // Seed an entry with an EMPTY head list directly (the parse faces always
    // produce nodes; the empty-head state is reachable via the public cache
    // fields — h :72 — which the twin is allowed to touch).
    df.intf_ip_list[FilterType::App as usize]
        .insert(DF_ANY_INTF, SfIpVar::default());
    assert!(
        df.get_list(FilterType::App, DF_ANY_INTF, false).is_some(),
        "exclude_empty=false returns the entry even with empty head"
    );
    assert!(
        df.get_list(FilterType::App, DF_ANY_INTF, true).is_none(),
        "exclude_empty=true hides the empty-head entry"
    );
    // A non-empty entry survives exclude_empty=true (cc :278 search use).
    let mut df2 = DiscoveryFilter::default();
    df2.vartable = Some(Vartable::new());
    df2.add_ip(FilterType::App, 0, "1.1.1.1");
    assert!(df2.get_list(FilterType::App, 0, true).is_some());
    // missing entry -> None regardless of the flag
    assert!(df2.get_list(FilterType::App, 9, true).is_none());
    assert!(df2.get_list(FilterType::App, 9, false).is_none());
}

// ===========================================================================
// (6) U88-item-2 ground faces — mechanical re-parse (TWIN-FROM-GROUND)
// ===========================================================================

/// Parse the ground five-way Analyze-key cascade (cc :110-:129) into
/// ([(config keys of the branch), [add_ip DF_* filter-type args in source
/// order]], ...). Branch headers are the lines containing `config_key ==`
/// (one or two quoted keys per branch); bodies are the `add_ip(DF_*, ...)`
/// lines collected until the next branch header.
fn parse_analyze_cascade(cc: &str) -> Vec<(Vec<String>, Vec<String>)> {
    let ls = lines(cc);
    let mut branches: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    let mut cur: Option<(Vec<String>, Vec<String>)> = None;
    for l in ls {
        let t = l.trim();
        if t.contains("config_key ==") {
            if let Some(done) = cur.take() {
                branches.push(done);
            }
            // collect every quoted key on the header line (the
            // AnalyzeHostUser-or-Analyze branch carries two)
            let mut keys = Vec::new();
            let needle = "config_key == \"";
            let mut rest = t;
            while let Some(pos) = rest.find(needle) {
                let after = &rest[pos + needle.len()..];
                let end = after.find('"').expect("closing quote");
                keys.push(after[..end].to_string());
                rest = &after[end + 1..];
            }
            cur = Some((keys, Vec::new()));
        } else if let Some((_, adds)) = cur.as_mut() {
            if t.starts_with("add_ip(DF_") {
                // `add_ip(DF_APP, intf, config_value);` — first arg
                let arg = t["add_ip(".len()..].split(',').next().unwrap().trim();
                adds.push(arg.to_string());
            }
        }
    }
    if let Some(done) = cur {
        branches.push(done);
    }
    branches
}

/// Parse the ground portexclusion direction cascade (cc :158-:176) into
/// ([(dir_str literal), [Direction:: args in source order]], ...).
fn parse_portexclusion_cascade(cc: &str) -> Vec<(String, Vec<String>)> {
    let ls = lines(cc);
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut cur: Option<(String, Vec<String>)> = None;
    for l in ls {
        let t = l.trim();
        if t.contains("dir_str ==") {
            if let Some(done) = cur.take() {
                out.push(done);
            }
            let needle = "dir_str == \"";
            let pos = t.find(needle).expect("dir_str header");
            let after = &t[pos + needle.len()..];
            let end = after.find('"').expect("closing quote");
            cur = Some((after[..end].to_string(), Vec::new()));
        } else if let Some((_, dirs)) = cur.as_mut() {
            if t.starts_with("add_ip(Direction::") {
                let arg = t["add_ip(Direction::".len()..].split(',').next().unwrap().trim();
                dirs.push(arg.to_string());
            }
        }
    }
    if let Some(done) = cur {
        out.push(done);
    }
    out
}

#[test]
fn ground_analyze_cascade_reparse() {
    let cc = ground_text("discovery_filter.cc");
    let branches = parse_analyze_cascade(&cc);
    // cc :110-:129 — four branches, five literal keys
    assert_eq!(branches.len(), 4, "cascade branch count");
    let all_keys: Vec<&String> = branches.iter().flat_map(|(k, _)| k.iter()).collect();
    assert_eq!(all_keys.len(), 5, "five cascade keys");
    for k in &all_keys {
        assert!(k.starts_with("Analyze"), "cascade key {k}");
    }
    // The landed five-way cascade must place each key's config value into
    // EXACTLY the filter types the ground branch adds (replayed through
    // from_config with a temp file — never hand-computed).
    let df_map = |n: &str| match n {
        "DF_APP" => FilterType::App,
        "DF_HOST" => FilterType::Host,
        "DF_USER" => FilterType::User,
        _ => panic!("unexpected ground add_ip filter type {n}"),
    };
    for (keys, adds) in &branches {
        let key = &keys[0];
        let expected: Vec<FilterType> = adds.iter().map(|a| df_map(a)).collect();
        let p = temp_conf(&format!("cascade_{}", key), &format!("config {key} 1.1.1.1 -1\n"));
        let df = DiscoveryFilter::from_config(p.to_str().unwrap());
        for ft in [FilterType::App, FilterType::Host, FilterType::User] {
            let got = df.get_list(ft, DF_ANY_INTF, false).is_some();
            let want = expected.contains(&ft);
            assert_eq!(got, want, "key {key}: FilterType::{ft:?} list presence");
        }
        remove_conf(&p);
    }
}

#[test]
fn ground_portexclusion_cascade_reparse() {
    let cc = ground_text("discovery_filter.cc");
    let cascade = parse_portexclusion_cascade(&cc);
    // cc :158-:176 — dst->SERVER, src->CLIENT, both->SERVER then CLIENT
    assert_eq!(cascade.len(), 3, "direction cascade branch count");
    let dir_map = |n: &str| match n {
        "CLIENT" => Direction::Client as i32,
        "SERVER" => Direction::Server as i32,
        _ => panic!("unexpected ground Direction {n}"),
    };
    let want: [(&str, &[&str]); 3] = [
        ("dst", &["SERVER"]),
        ("src", &["CLIENT"]),
        ("both", &["SERVER", "CLIENT"]),
    ];
    for (i, (dir, dirs)) in cascade.iter().enumerate() {
        assert_eq!(dir, want[i].0, "cascade branch {i} dir literal");
        let mapped: Vec<i32> = dirs.iter().map(|d| dir_map(d)).collect();
        let want_mapped: Vec<i32> = want[i].1.iter().map(|d| dir_map(d)).collect();
        assert_eq!(mapped, want_mapped, "cascade branch {i} direction order");
    }
}

#[test]
fn ground_intf_gate_reparse() {
    let cc = ground_text("discovery_filter.cc");
    // cc :90-:107 — the config_intf parse gates, line by line
    assert!(
        cc.contains("if ( !config_intf.empty() and config_intf != \"-1\" )"),
        "cc :90 any-intf gate"
    );
    assert!(cc.contains("if (config_intf == \"0\")"), "cc :95 zero special case");
    assert!(cc.contains("intf = 0;"), "cc :96 zero assignment");
    assert!(
        cc.contains("intf = strtoll(config_intf.c_str(), nullptr, 0);"),
        "cc :99 base-0 strtoll seat"
    );
    assert!(
        cc.contains("if ( intf < 1 or intf >= DF_ANY_INTF )"),
        "cc :100 range gate"
    );
    // The PORT seat is base 10 (cc :137) — distinct from the intf seat;
    // the landed from_config pins both (see twin_portexclusion_port_gate_vectors).
    assert!(
        cc.contains("port = strtol(port_str.c_str(), nullptr, 10);"),
        "cc :137 base-10 strtol seat"
    );
    assert!(
        cc.contains("std::all_of(port_str.begin(), port_str.end(), ::isdigit)"),
        "cc :136 all-digit gate"
    );
}

#[test]
fn ground_flag_cache_reparse() {
    let cc = ground_text("discovery_filter.cc");
    // cc :227-:239 — the flag-cache overload body, line by line
    for needle in [
        "if ( flag & checked )",
        "return flag & monitored;",
        "flag |= checked;",
        "flag |= monitored;",
        "flag &= ~monitored;",
    ] {
        assert!(cc.contains(needle), "missing ground flag-cache line: {needle}");
    }
}

#[test]
fn ground_port_exclusion_gate_reparse() {
    let cc = ground_text("discovery_filter.cc");
    // cc :293-:333 — the gate faces, line by line
    assert!(cc.contains("auto proto = p->ptrs.ip_api.proto();"), "cc :293");
    assert!(
        cc.contains("port_ip_list[Direction::CLIENT].empty() and port_ip_list[Direction::SERVER].empty()"),
        "cc :295-:296 both-lists-empty gate"
    );
    assert!(
        cc.contains("proto == IpProtocol::TCP or proto == IpProtocol::UDP"),
        "cc :298 proto gate"
    );
    assert!(cc.contains("p->ptrs.sp == 0 or p->ptrs.dp == 0"), "cc :299 sp/dp gate");
    assert!(cc.contains("if ( p->is_from_client() )"), "cc :302 from-client leg");
    assert!(cc.contains("else if ( p->is_from_server() )"), "cc :319 from-server leg");
    // Leg order: within EACH direction region the CLIENT-list check comes
    // first, then the SERVER-list check (cc :302-:317 and :319-:332).
    let ls = lines(&cc);
    let fc = ls.iter().position(|l| l.contains("if ( p->is_from_client() )")).expect("from-client");
    let fs = ls.iter().position(|l| l.contains("else if ( p->is_from_server() )")).expect("from-server");
    let order = |region: &[&str]| -> Vec<&str> {
        region
            .iter()
            .filter(|l| l.contains("get_port_list(Direction::"))
            .map(|l| if l.contains("CLIENT") { "C" } else { "S" })
            .collect()
    };
    assert_eq!(order(&ls[fc..fs]), vec!["C", "S"], "from-client leg order");
    assert_eq!(
        order(&ls[fs..]),
        vec!["C", "S"],
        "from-server leg order (the mirror)"
    );
}

#[test]
fn ground_merge_loop_reparse() {
    let cc = ground_text("discovery_filter.cc");
    // cc :179-:192 — the any-intf merge loop
    assert!(
        cc.contains("for (int type = DF_APP; type < DF_MAX; ++type)"),
        "cc :180 merge loop header"
    );
    assert!(
        cc.contains("auto any_list = get_list((FilterType)type, DF_ANY_INTF);"),
        "cc :182 any-list lookup"
    );
    assert!(cc.contains("if (intf_entry.second != any_list and"), "cc :187 self-skip");
    assert!(
        cc.contains("sfvar_add(intf_entry.second, any_list) != SFIP_SUCCESS)"),
        "cc :188 merge seat"
    );
}

// ===========================================================================
// (7) U88-item-2 ctor config parsing — temp-file driven, ground TEST_CASE
//     replays (cc :402-:629)
// ===========================================================================

/// Write a temp config file (tempfile-free via std::fs, per the task brief)
/// and return its path; the caller removes it with `remove_conf`.
fn temp_conf(tag: &str, body: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("u88_discovery_filter_{tag}.conf"));
    fs::write(&p, body).unwrap_or_else(|e| panic!("write {}: {e}", p.display()));
    p
}

fn remove_conf(p: &Path) {
    let _ = fs::remove_file(p);
}

fn mk_ip(s: &str) -> SfIp {
    let mut ip = SfIp::new();
    assert_eq!(ip.pton(AF_INET, s), SfIpRet::Success, "pton {s}");
    ip
}

fn mk_ipv4(proto: u8, src: u32, dst: u32) -> Ipv4 {
    Ipv4 {
        version: 4,
        ihl: 5,
        tos: 0,
        tot_len: 0,
        id: 0,
        frag_off: 0,
        ttl: 0,
        protocol: proto,
        check: 0,
        saddr: src,
        daddr: dst,
    }
}

#[test]
fn twin_from_config_early_returns() {
    // cc :52-:53: empty conf_path -> early return, vartable nullptr.
    let df = DiscoveryFilter::from_config("");
    assert!(df.vartable.is_none());
    assert!(df.intf_ip_list.iter().all(|m| m.is_empty()));
    assert!(df.port_ip_list.iter().all(|m| m.is_empty()));
    // cc :55-:57: unopenable stream -> early return, vartable nullptr.
    let df2 = DiscoveryFilter::from_config("/nonexistent/u88_no_such_conf");
    assert!(df2.vartable.is_none());
    assert!(df2.port_ip_list.iter().all(|m| m.is_empty()));
    // cc :244-:245: null-vartable walk leg — "when not configured, 'any'
    // ip/port/interface are monitored by default".
    let mut pkt = Packet::new(vec![0u8; 0], 0);
    pkt.ptrs.ip_api.set_addresses(&mk_ip("1.1.1.1"), &mk_ip("2.2.2.2"));
    assert!(df.is_app_monitored(&pkt, None));
    assert!(df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));
    assert!(df.is_user_monitored(&pkt, None));
}

#[test]
fn twin_replay_ground_is_monitored() {
    // ground TEST_CASE "[is_monitored]" (cc :402-:443), verbatim config.
    let body = "config Error\n\
                config AnalyzeUser ::/0 0\n\
                config AnalyzeApplication 1.1.1.0/24 -1\n";
    let p = temp_conf("is_monitored", body);
    let df = DiscoveryFilter::from_config(p.to_str().unwrap());

    let mut pkt = Packet::new(vec![0u8; 0], 0);
    let ip = mk_ip("1.1.1.1");
    pkt.ptrs.ip_api.set_addresses(&ip, &ip);
    // Ground's default Packet reads "interface 0 by default" (cc :411
    // comment); the landed Packet::new leaves pkth null, which deviation
    // (g) maps to ingress_index 0 — the same observable.

    // Without flag (cc :416-:418)
    assert!(df.is_app_monitored(&pkt, None), "any-interface app rule merged to intf 0");
    assert!(!df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None), "no host rule");
    assert!(!df.is_user_monitored(&pkt, None), "v6 ::/0 user list vs v4 ip");

    // With flag (cc :420-:441): the flag-cache checked/monitored semantics.
    let mut flag: u8 = 0;
    assert!(df.is_app_monitored(&pkt, Some(&mut flag))); // first attempt
    assert_eq!(flag & DF_APP_CHECKED, DF_APP_CHECKED);
    assert_eq!(flag & DF_APP_MONITORED, DF_APP_MONITORED);
    assert!(df.is_app_monitored(&pkt, Some(&mut flag))); // second attempt (idempotent)
    assert_eq!(flag & DF_APP_CHECKED, DF_APP_CHECKED);
    assert_eq!(flag & DF_APP_MONITORED, DF_APP_MONITORED);

    // User: cc :436-:441. The value "::/0" is an IPv6 any-range; the
    // packet ip 1.1.1.1 is IPv4, so the v6 node never matches (family
    // mismatch in sfvar_ip_in). The ground CHECK(false) is mechanism-
    // independent: whether "::/0" parses to a v6 node or an empty head,
    // the result is false (an empty head would additionally hide the
    // entry under exclude_empty and fall through to the any-intf lookup,
    // which has no user rule -> false).
    assert!(!df.is_user_monitored(&pkt, Some(&mut flag))); // first attempt
    assert_eq!(flag & DF_USER_CHECKED, DF_USER_CHECKED);
    assert_eq!(flag & DF_USER_MONITORED, 0);
    // Second attempt: the checked bit is cached (cc :227-:228) -> the
    // result short-circuits from the cached byte, no re-evaluation.
    assert!(!df.is_user_monitored(&pkt, Some(&mut flag))); // second attempt
    assert_eq!(flag & DF_USER_CHECKED, DF_USER_CHECKED);
    assert_eq!(flag & DF_USER_MONITORED, 0);
    // The final flag byte is exactly the ground's bit posture (cc :420-:441):
    // app checked+monitored (0x03), user checked only (0x10).
    assert_eq!(flag, DF_APP_CHECKED | DF_APP_MONITORED | DF_USER_CHECKED);
    remove_conf(&p);
}

#[test]
fn twin_replay_ground_is_monitored_config() {
    // ground TEST_CASE "[is_monitored_config]" (cc :445-:463): an invalid
    // line type and an Analyze* key outside the cascade both fall through
    // silently — every monitored face reads false.
    let body = "Error\nconfig AnalyzeNothing ::/0 3\n";
    let p = temp_conf("is_monitored_config", body);
    let df = DiscoveryFilter::from_config(p.to_str().unwrap());
    let mut pkt = Packet::new(vec![0u8; 0], 0);
    let ip = mk_ip("1.1.1.1");
    pkt.ptrs.ip_api.set_addresses(&ip, &ip);
    assert!(!df.is_app_monitored(&pkt, None));
    assert!(!df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));
    assert!(!df.is_user_monitored(&pkt, None));
    remove_conf(&p);
}

#[test]
fn twin_replay_ground_is_monitored_intf_vs_ip() {
    // ground TEST_CASE "[is_monitored_intf_vs_ip]" (cc :466-:524), verbatim
    // config: six AnalyzeHost lines exercising every config_intf posture
    // (any / 0 / valid / out-of-range / overflow / unparseable).
    let body = "config AnalyzeHost 1.1.1.1 -1\n\
                config AnalyzeHost 1.1.1.2 0\n\
                config AnalyzeHost 1.1.1.3 2\n\
                config AnalyzeHost 1.1.1.4 -3\n\
                config AnalyzeHost 1.1.1.5 2147483648\n\
                config AnalyzeHost 1.1.1.6 kidding\n";
    let p = temp_conf("intf_vs_ip", body);
    let df = DiscoveryFilter::from_config(p.to_str().unwrap());

    let mut pkt = Packet::new(vec![0u8; 0], 0);
    let ip1 = mk_ip("1.1.1.1");
    let ip2 = mk_ip("1.1.1.2");
    let ip3 = mk_ip("1.1.1.3");
    let ip4 = mk_ip("1.1.1.4");
    let ip5 = mk_ip("1.1.1.5");
    let ip6 = mk_ip("1.1.1.6");
    let ip7 = mk_ip("1.1.1.7");
    // The ground headers set only ingress_index (cc :487-:489); the rest is
    // value-initialized. Rust: DAQ_PktHdr_t::default() zeroes, same read.
    let saved_hdr = DAQ_PktHdr_t::default(); // ingress_index 0 (cc :505-:507 posture)
    let z_undefined = DAQ_PktHdr_t { ingress_index: DAQ_PKTHDR_UNKNOWN, ..DAQ_PktHdr_t::default() };
    let z1 = DAQ_PktHdr_t { ingress_index: 1, ..DAQ_PktHdr_t::default() };
    let z2 = DAQ_PktHdr_t { ingress_index: 2, ..DAQ_PktHdr_t::default() };

    pkt.pkth = &z_undefined;
    pkt.ptrs.ip_api.set_addresses(&ip1, &ip7);
    // ip from the undefined interface matches the interface-any list
    assert!(df.is_app_monitored(&pkt, None), "AnalyzeHost enables application discovery");
    assert!(df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));
    assert!(!df.is_user_monitored(&pkt, None));

    // the ip is not in the interface-2 list, but it is in the any list
    // (merged there by cc :179-:192)
    pkt.pkth = &z2;
    assert!(df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));

    // the ip matches the interface-2 list
    pkt.ptrs.ip_api.set_addresses(&ip3, &ip7);
    assert!(df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));

    // no interface-1 list and the ip is not in the interface-any list
    pkt.pkth = &z1;
    assert!(!df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));

    // no interface-1 list, but the ip is in the interface-any list
    pkt.ptrs.ip_api.set_addresses(&ip1, &ip7);
    assert!(df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));

    // the ip matches the interface-0 list (the default-Packet posture)
    pkt.pkth = &saved_hdr;
    pkt.ptrs.ip_api.set_addresses(&ip2, &ip7);
    assert!(df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));

    // no match: the configs for these addresses were invalid (cc :517-:523)
    pkt.ptrs.ip_api.set_addresses(&ip4, &ip7);
    assert!(!df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));
    pkt.ptrs.ip_api.set_addresses(&ip5, &ip7);
    assert!(!df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));
    pkt.ptrs.ip_api.set_addresses(&ip6, &ip7);
    assert!(!df.is_host_monitored(&pkt, None, None, FlowCheckDirection::None));
    remove_conf(&p);
}

#[test]
fn twin_replay_ground_df_problem_config() {
    // ground TEST_CASE "[df_problem_config]" (cc :610-:629): the config set
    // that previously caused a heap-use-after-free must load cleanly. The
    // ground CHECK is implicit (ASAN-clean construction); the twin pins the
    // landed parse + merge observables instead.
    let body = "config AnalyzeHost 10.0.0.0/24 -1\n\
                config AnalyzeHost 10.0.0.0/21 4\n\
                config AnalyzeHost 192.8.8.0/24 -1\n";
    let p = temp_conf("problem_config", body);
    let df = DiscoveryFilter::from_config(p.to_str().unwrap());
    assert!(df.get_list(FilterType::Host, DF_ANY_INTF, false).is_some());
    assert!(df.get_list(FilterType::Host, 4, false).is_some());
    assert!(df.get_list(FilterType::App, DF_ANY_INTF, false).is_some());
    assert!(df.get_list(FilterType::App, 4, false).is_some());
    assert!(df.get_list(FilterType::User, DF_ANY_INTF, false).is_none());
    remove_conf(&p);
}

#[test]
fn twin_portexclusion_config_leg_and_proto_seam() {
    // cc :131-:176 via from_config. The ground resolves
    // getprotobyname("tcp") -> 6 and the landed proto-name provider now
    // rides the REAL libc face (libc::getprotobyname), so the name leg
    // resolves and the config line takes the dst arm (cc :158-:159):
    // add_ip(Direction::SERVER, 6, 80, "10.0.0.2") — the SERVER port list
    // keyed proto_port_key(6, 80) IS created (the landed add_ip_port twin,
    // cc :365-:386). Pin the seam, then pin the config leg through it.
    assert_eq!(
        getprotobyname("tcp"),
        Some(6),
        "proto-name provider now resolves through libc::getprotobyname"
    );
    let p = temp_conf("portexclusion_cfg", "portexclusion dst tcp 80 10.0.0.2\n");
    let df = DiscoveryFilter::from_config(p.to_str().unwrap());
    // The vartable IS allocated (the file opened) and the name leg resolves:
    // the dst arm creates the SERVER port list for (proto 6, port 80) with
    // the one configured ip (cc :158-:159); the CLIENT cache stays empty.
    assert!(df.vartable.is_some());
    assert!(df.port_ip_list[Direction::Client as usize].is_empty());
    let key = DiscoveryFilter::proto_port_key(6, 80);
    let server_list = df
        .get_port_list(Direction::Server, key)
        .expect("dst tcp 80 -> SERVER port list");
    assert_eq!(server_list.head.len(), 1, "the single configured ip");
    assert_eq!(server_list.name.as_deref(), Some("1_6_80"));
    remove_conf(&p);
}

#[test]
fn twin_portexclusion_port_gate_vectors() {
    // cc :136-:144: all_of(isdigit) + strtol base 10; port == 0 -> reject.
    // Each vector must leave the port caches empty (the ground's port gate
    // fires BEFORE the getprotobyname seat, cc :136-:152, so these pins are
    // independent of the proto-name seam).
    let vectors = [
        "portexclusion dst tcp 0 10.0.0.2",     // explicit zero
        "portexclusion dst tcp abc 10.0.0.2",   // non-digit
        "portexclusion dst tcp 80x 10.0.0.2",   // trailing non-digit
        "portexclusion dst tcp 10.0.0.2",       // missing port token
        "portexclusion dst tcp",                // missing port + ip tokens
    ];
    let p = temp_conf("port_gate", "");
    let path = p.to_str().unwrap().to_string();
    for line in vectors {
        fs::write(&p, format!("{line}\n")).unwrap();
        let df = DiscoveryFilter::from_config(&path);
        assert!(
            df.port_ip_list.iter().all(|m| m.is_empty()),
            "line {line:?} must not create a port list"
        );
    }
    remove_conf(&p);
}

#[test]
fn twin_intf_token_vectors() {
    // cc :90-:107 gate replayed per the ground's own vectors (cc :473-:478):
    // "-1"/missing -> DF_ANY_INTF, "0" -> 0, valid -> the interface,
    // out-of-range / overflow / unparseable -> rejected (no list created).
    let p = temp_conf("intf_vectors", "");
    let path = p.to_str().unwrap().to_string();
    let vectors: [(&str, Option<i32>); 7] = [
        ("-1", Some(DF_ANY_INTF)),
        ("", Some(DF_ANY_INTF)), // missing token
        ("0", Some(0)),
        ("2", Some(2)),
        ("-3", None),            // < 1 -> rejected
        ("2147483648", None),    // >= DF_ANY_INTF -> rejected
        ("kidding", None),       // strtoll failure -> 0 -> rejected
    ];
    for (tok, expected) in vectors {
        let body = if tok.is_empty() {
            "config AnalyzeHost 9.9.9.9\n".to_string()
        } else {
            format!("config AnalyzeHost 9.9.9.9 {tok}\n")
        };
        fs::write(&p, body).unwrap();
        let df = DiscoveryFilter::from_config(&path);
        match expected {
            Some(intf) => {
                assert!(
                    df.get_list(FilterType::Host, intf, false).is_some(),
                    "tok {tok:?} -> intf {intf} list"
                );
                assert_eq!(
                    df.get_list(FilterType::Host, DF_ANY_INTF, false).is_some(),
                    intf == DF_ANY_INTF,
                    "tok {tok:?} any-list exclusivity"
                );
            }
            None => {
                assert!(
                    df.intf_ip_list[FilterType::Host as usize].is_empty(),
                    "tok {tok:?} must be rejected"
                );
                assert!(df.intf_ip_list[FilterType::App as usize].is_empty());
            }
        }
    }
    remove_conf(&p);
}

#[test]
fn twin_any_intf_merge_loop() {
    // cc :179-:192: every any-interface rule is merged into each
    // interface-based list of the same type (the ground TEST
    // "[is_monitored_intf_vs_ip]" cc :497-:501 observes it: the intf-2 hit
    // for 1.1.1.1 rides the merge). The any list itself is untouched (the
    // cc :187 self-skip).
    let p = temp_conf(
        "merge_loop",
        "config AnalyzeHost 1.1.1.1 -1\nconfig AnalyzeHost 1.1.1.2 0\n",
    );
    let df = DiscoveryFilter::from_config(p.to_str().unwrap());
    let h0 = df.get_list(FilterType::Host, 0, false).expect("host intf 0");
    assert_eq!(h0.head.len(), 2, "intf-0 list merged with the any list");
    let hany = df.get_list(FilterType::Host, DF_ANY_INTF, false).expect("host any");
    assert_eq!(hany.head.len(), 1, "any list untouched by the merge");
    // App follows the same cascade (AnalyzeHost enables application discovery)
    let a0 = df.get_list(FilterType::App, 0, false).expect("app intf 0");
    assert_eq!(a0.head.len(), 2, "app intf-0 list merged with the any list");
    remove_conf(&p);
}

// ===========================================================================
// (8) Packet-walk faces — constructed Packets (deviation (g) posture)
// ===========================================================================

#[test]
fn twin_monitored_flowdir_override_legs() {
    // cc :257-:272: DF_SERVER -> server_intf override (when !=
    // DAQ_PKTHDR_UNKNOWN) + server_ip as host_ip; DF_CLIENT -> the client
    // mirror; the UNKNOWN posture rides the landed 0-default carry
    // (deviation (f)): a flow intf of 0 flows through the gate unchanged,
    // -1 suppresses the override.
    let p = temp_conf(
        "flowdir",
        "config AnalyzeHost 10.9.9.9 5\nconfig AnalyzeHost 10.8.0.0/16 -1\n",
    );
    let df = DiscoveryFilter::from_config(p.to_str().unwrap());

    // Phase A: server_intf override fires (5 != -1) -> intf 5 -> the
    // interface-5 list matches server_ip.
    let mut flow_a = Flow::new();
    flow_a.server_intf = 5;
    flow_a.server_ip = mk_ip("10.9.9.9");
    let mut pkt_a = Packet::new(vec![0u8; 0], 0);
    pkt_a.flow = &mut flow_a;
    pkt_a.ptrs.ip_api.set_addresses(&mk_ip("1.1.1.1"), &mk_ip("2.2.2.2"));
    assert!(df.is_host_monitored(&pkt_a, None, None, FlowCheckDirection::Server));

    // Phase B: client_intf == DAQ_PKTHDR_UNKNOWN (-1) -> no override, intf
    // stays at the (null) pkth's 0 -> no intf-0 list -> the DF_ANY_INTF
    // fallback matches client_ip via the any list.
    let mut flow_b = Flow::new();
    flow_b.client_intf = DAQ_PKTHDR_UNKNOWN;
    flow_b.client_ip = mk_ip("10.8.5.5");
    let mut pkt_b = Packet::new(vec![0u8; 0], 0);
    pkt_b.flow = &mut flow_b;
    pkt_b.ptrs.ip_api.set_addresses(&mk_ip("1.1.1.1"), &mk_ip("2.2.2.2"));
    assert!(df.is_host_monitored(&pkt_b, None, None, FlowCheckDirection::Client));

    // Phase C: server_intf == DAQ_PKTHDR_UNKNOWN -> no override -> intf 0 ->
    // no intf-0 list -> the any-list fallback does NOT match server_ip.
    let mut flow_c = Flow::new();
    flow_c.server_intf = DAQ_PKTHDR_UNKNOWN;
    flow_c.server_ip = mk_ip("10.9.9.9");
    let mut pkt_c = Packet::new(vec![0u8; 0], 0);
    pkt_c.flow = &mut flow_c;
    pkt_c.ptrs.ip_api.set_addresses(&mk_ip("1.1.1.1"), &mk_ip("2.2.2.2"));
    assert!(!df.is_host_monitored(&pkt_c, None, None, FlowCheckDirection::Server));
    remove_conf(&p);
}

#[test]
fn twin_replay_ground_portexclusion() {
    // ground TEST_CASE "[portexclusion]" (cc :527-:608). The ground config
    // leg resolves getprotobyname("tcp") -> 6 and calls
    // add_ip(Direction::SERVER, 6, 80, "10.0.0.2") (cc :160); the twin rides
    // the post-resolution `add_ip_port` seat with the same arguments — the
    // behavioral replay of the four ground CHECK vectors.
    let a_ip_str = "10.0.0.1";
    let b_ip_str = "10.0.0.2";
    let aip = mk_ip(a_ip_str);
    let bip = mk_ip(b_ip_str);
    let a_port: u16 = 1234;
    let b_port: u16 = 80;

    // The ground IP4Hdr pair (cc :543-:551): ip_proto TCP, ip_src/ip_dst
    // from get_ip4_value(). The landed set_ip4 reads saddr/daddr through
    // to_ne_bytes, so the u32 face round-trips identically.
    let ab_hdr = mk_ipv4(PROTO_TCP as u8, aip.get_ip4_value(), bip.get_ip4_value());
    let ba_hdr = mk_ipv4(PROTO_TCP as u8, bip.get_ip4_value(), aip.get_ip4_value());

    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    df.add_ip_port(Direction::Server, PROTO_TCP, b_port, b_ip_str);

    let mut pkt = Packet::new(vec![0u8; 0], 0);

    // Positive: A = initiator (client), B = responder (server).
    // A -> B:b_port (cc :571-:577)
    unsafe { pkt.ptrs.ip_api.set_ip4(&ab_hdr) };
    pkt.ptrs.sp = a_port;
    pkt.ptrs.dp = b_port;
    pkt.packet_flags = PKT_FROM_CLIENT;
    assert!(df.is_port_excluded(&pkt));

    // A:any <- B:b_port (cc :579-:585): the from-server mirror leg.
    unsafe { pkt.ptrs.ip_api.set_ip4(&ba_hdr) };
    pkt.ptrs.sp = b_port;
    pkt.ptrs.dp = a_port;
    pkt.packet_flags = PKT_FROM_SERVER;
    assert!(df.is_port_excluded(&pkt));

    // Negative: B = initiator (client), A = responder (server).
    // A <- B:b_port (cc :589-:595)
    unsafe { pkt.ptrs.ip_api.set_ip4(&ba_hdr) };
    pkt.ptrs.sp = b_port;
    pkt.ptrs.dp = a_port;
    pkt.packet_flags = PKT_FROM_CLIENT;
    assert!(!df.is_port_excluded(&pkt));

    // A -> B:b_port flagged from-server (cc :597-:603)
    unsafe { pkt.ptrs.ip_api.set_ip4(&ab_hdr) };
    pkt.ptrs.sp = a_port;
    pkt.ptrs.dp = b_port;
    pkt.packet_flags = PKT_FROM_SERVER;
    assert!(!df.is_port_excluded(&pkt));
}

#[test]
fn twin_port_excluded_gates() {
    // cc :295-:300: the both-lists-empty, proto, and sp/dp gates.
    let mut df = DiscoveryFilter::default();
    df.vartable = Some(Vartable::new());
    df.add_ip_port(Direction::Server, PROTO_TCP, 80, "10.0.0.2");
    let aip = mk_ip("10.0.0.1");
    let bip = mk_ip("10.0.0.2");
    let hdr = mk_ipv4(PROTO_TCP as u8, aip.get_ip4_value(), bip.get_ip4_value());

    // sp == 0 gate (cc :299)
    let mut pkt = Packet::new(vec![0u8; 0], 0);
    unsafe { pkt.ptrs.ip_api.set_ip4(&hdr) };
    pkt.ptrs.sp = 0;
    pkt.ptrs.dp = 80;
    pkt.packet_flags = PKT_FROM_CLIENT;
    assert!(!df.is_port_excluded(&pkt));

    // dp == 0 gate (cc :299)
    pkt.ptrs.sp = 1234;
    pkt.ptrs.dp = 0;
    assert!(!df.is_port_excluded(&pkt));

    // non-TCP/UDP proto gate (cc :298): no ip header -> proto() == 0
    let mut pkt2 = Packet::new(vec![0u8; 0], 0);
    pkt2.ptrs.ip_api.set_addresses(&aip, &bip);
    pkt2.ptrs.sp = 1234;
    pkt2.ptrs.dp = 80;
    pkt2.packet_flags = PKT_FROM_CLIENT;
    assert!(!df.is_port_excluded(&pkt2));

    // both-lists-empty gate (cc :295-:296): even a would-match packet
    let empty = DiscoveryFilter::default();
    assert!(!empty.is_port_excluded(&pkt));
}

// ===========================================================================
// (9) landing identity — FINALIZED LAST (house chicken-and-egg law): the
//     production file's size + md5, pinned via CARGO_MANIFEST_DIR (the
//     wave-4/U86 precedent — challenge_response_auth_parity_test.rs:716-737).
// ===========================================================================

#[test]
fn landing_identity() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/helpers/discovery_filter.rs");
    let bytes = fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert_eq!(
        bytes.len(),
        44030,
        "discovery_filter.rs byte count drifted — re-measure and re-pin"
    );
    assert_eq!(
        md5_hex(&bytes),
        "e16cfa53f6391bce60f2a36dc7441e41",
        "discovery_filter.rs md5 drifted — re-measure and re-pin"
    );
}
