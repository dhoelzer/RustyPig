//! Row 102 parity twin: helpers/policy_switcher.{cc,h} ->
//! src/helpers/policy_switcher.rs. Reads the ground at RUNTIME (the
//! row-61 law — never include_str! the ground); house std-only MD5 block
//! spliced from tests/rpc_module_parity_test.rs (the house-md5 law).

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
}
const CC_REL: &str = "helpers/policy_switcher.cc";
const H_REL: &str = "helpers/policy_switcher.h";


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

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}


#[test]
fn ground_pair_identity()
{
    // cc: 64 L / 2156 B / md5 6072b3fca7ae3f26ac8244a2b512971b
    let cc_b = ground(CC_REL);
    let cc_s = std::str::from_utf8(&cc_b).unwrap();
    assert_eq!(cc_b.len(), 2156, "cc byte count");
    assert_eq!(cc_s.matches('\n').count(), 64, "cc newline count");
    assert_eq!(md5_hex(&cc_b), "6072b3fca7ae3f26ac8244a2b512971b", "cc md5");
    // h: 44 L / 1458 B / md5 30a4cc9079ddd327f226f4bb456251ed
    let h_b = ground(H_REL);
    let h_s = std::str::from_utf8(&h_b).unwrap();
    assert_eq!(h_b.len(), 1458, "h byte count");
    assert_eq!(h_s.matches('\n').count(), 44, "h newline count");
    assert_eq!(md5_hex(&h_b), "30a4cc9079ddd327f226f4bb456251ed", "h md5");
}

#[test]
fn class_face_identity()
{
    let cc_b = ground(CC_REL);
    let cc_s = std::str::from_utf8(&cc_b).unwrap();
    let h_b = ground(H_REL);
    let h_s = std::str::from_utf8(&h_b).unwrap();
    // h:31 `class PolicySwitcher`
    assert!(h_s.contains("class PolicySwitcher"), "h:31 class face");
    // h:34-:35 the ctor/dtor face
    assert!(h_s.contains("PolicySwitcher(snort::Flow*);"), "h:34 ctor face");
    assert!(h_s.contains("~PolicySwitcher();"), "h:35 dtor face");
    // h:37-:39 the three snapshot fields (nullptr NSDMI)
    assert!(h_s.contains("NetworkPolicy* con = nullptr;"), "h:37 con");
    assert!(h_s.contains("InspectionPolicy* nap = nullptr;"), "h:38 nap");
    assert!(h_s.contains("IpsPolicy* ips = nullptr;"), "h:39 ips");
    // cc:32 the ctor definition
    assert!(cc_s.contains("PolicySwitcher::PolicySwitcher(Flow* flow)"), "cc:32 ctor def");
    // cc:58 the dtor definition
    assert!(cc_s.contains("PolicySwitcher::~PolicySwitcher()"), "cc:58 dtor def");
}

#[test]
fn snapshot_restore_lifecycle()
{
    use snort3::helpers::policy_switcher::{PolicySwitcher, PolicySwitcherFlow};
    use snort3::main::policy;
    // seed the slots to NON-zero, distinct values
    policy::set_network_policy(Some(7));
    policy::set_inspection_policy(Some((3, 5)));
    policy::set_ips_policy(Some(11));
    // the ctor snapshots the slots (cc:33-:35)
    let mut flow = PolicySwitcherFlow::new();
    flow.reload_id = u32::MAX; // force the NEW-generation arm (cc:37 false)
    let sw = PolicySwitcher::new(&mut flow, Some(false));
    // the ctor rewrote flow.reload_id (cc:53)
    assert_eq!(flow.reload_id, snort3::main::snort_configp::SnortConfig::get_reload_id(), "cc:53 reload_id write-back");
    // the dtor restores the snapshot (cc:60-:62)
    drop(sw);
    assert_eq!(policy::get_network_policy(), Some(7), "cc:60 con restored");
    assert_eq!(policy::get_inspection_policy(), Some((3, 5)), "cc:61 nap restored");
    assert_eq!(policy::get_ips_policy(), Some(11), "cc:62 ips restored");
    // clean up the slots
    policy::set_network_policy(None);
    policy::set_inspection_policy(None);
    policy::set_ips_policy(None);
}

#[test]
fn same_reload_generation_rerun()
{
    use snort3::helpers::policy_switcher::{PolicySwitcher, PolicySwitcherFlow};
    use snort3::main::policy;
    // same-generation arm (cc:37 true): the flow's recorded ids ride back
    // into the slots (cc:39-:41).
    policy::set_network_policy(Some(1));
    policy::set_inspection_policy(Some((2, 3)));
    policy::set_ips_policy(Some(4));
    let mut flow = PolicySwitcherFlow::new();
    flow.reload_id = snort3::main::snort_configp::SnortConfig::get_reload_id(); // cc:37 match
    flow.network_policy_id = 9;
    flow.inspection_policy_id = 8;
    flow.ips_policy_id = 6;
    let sw = PolicySwitcher::new(&mut flow, Some(false));
    // cc:39-:41 re-set the slots from the flow ids
    assert_eq!(policy::get_network_policy(), Some(9), "cc:39 network re-set");
    assert_eq!(policy::get_inspection_policy(), Some((8, 0)), "cc:40 inspection re-set");
    assert_eq!(policy::get_ips_policy(), Some(6), "cc:41 ips re-set");
    drop(sw);
    policy::set_network_policy(None);
    policy::set_inspection_policy(None);
    policy::set_ips_policy(None);
}

#[test]
fn drop_restores_null_snapshot()
{
    use snort3::helpers::policy_switcher::PolicySwitcher;
    use snort3::helpers::policy_switcher::PolicySwitcherFlow;
    use snort3::main::policy;
    // the h:37-:39 nullptr NSDMI: a fresh slot set snapshots to None;
    // the dtor restores None.
    policy::set_network_policy(None);
    policy::set_inspection_policy(None);
    policy::set_ips_policy(None);
    let mut flow = PolicySwitcherFlow::new();
    flow.reload_id = u32::MAX;
    {
        let _sw = PolicySwitcher::new(&mut flow, None);
    }
    assert_eq!(policy::get_network_policy(), None, "cc:60 con None restored");
    assert_eq!(policy::get_inspection_policy(), None, "cc:61 nap None restored");
    assert_eq!(policy::get_ips_policy(), None, "cc:62 ips None restored");
}
