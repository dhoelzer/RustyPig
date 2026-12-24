//! extractors twin — the ExtractorEvent DATA-LAYER unit for the
//! network_inspectors/extractor field machinery.
//! Ground (READ-ONLY, re-measured at test time):
//!   network_inspectors/extractor/extractors.h
//!     230 L / 7393 B / md5 5854ccfb291dd1accbd2488f5debfddd
//!   network_inspectors/extractor/extractors.cc
//!      85 L / 2497 B / md5 f806d9a685cc792bea72e54db9c669c2
//!
//! House convention: the std-only MD5 block below is spliced verbatim
//! from tests/extractor_config_parity_test.rs (the house-md5 law: no md5
//! crate, the twins carry their own helper).
//!
//! Landing identity pin (post-write measurement):
//!   src/network_inspectors/extractor/extractors.rs
//!     522 L / 23327 B / md5 48eccc3f15675835b9d335d4604e40a2

use std::fs;
use std::path::Path;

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

const GROUND_H_REL: &str = "network_inspectors/extractor/extractors.h";
const GROUND_CC_REL: &str = "network_inspectors/extractor/extractors.cc";
const GROUND_H_MD5: &str = "5854ccfb291dd1accbd2488f5debfddd";
const GROUND_CC_MD5: &str = "f806d9a685cc792bea72e54db9c669c2";

const LANDING_REL: &str = "src/network_inspectors/extractor/extractors.rs";
const LANDING_MD5: &str = "3e4c476a6d7ec875e75e9412c4fe8f86";

// ---------------------------------------------------------------------
// Ground identity pins (bytes + lines + md5) — extractors.h,
// extractors.cc (the data-layer source faces).
// ---------------------------------------------------------------------

#[test]
fn ground_identity_pins() {
    let base_str = format!("{}/src", ground_base());
    let base = Path::new(&base_str);

    // extractors.h — 230 L / 7393 B / md5 5854ccfb291dd1accbd2488f5debfddd
    let b = read(&base.join(GROUND_H_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 230);
    assert_eq!(b.len(), 7393);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_H_MD5, "ground extractors.h md5");
    let s = String::from_utf8_lossy(&b);
    // the data-layer faces ride verbatim in the ground
    assert!(s.contains("struct DataField"), "h:39 DataField template");
    assert!(s.contains("const char* name;"), "h:44 name face");
    assert!(s.contains("Ret (*get)(Context...);"), "h:45 get fn face");
    assert!(s.contains("using BufGetFn"), "h:57 BufGetFn");
    assert!(s.contains("using SipGetFn"), "h:59 SipGetFn");
    assert!(s.contains("using NumGetFn"), "h:61 NumGetFn");
    assert!(s.contains("using DblGetFn"), "h:63 DblGetFn");
    assert!(s.contains("using NtsGetFn"), "h:65 NtsGetFn");
    assert!(s.contains("using StrGetFn"), "h:67 StrGetFn");
    assert!(s.contains("static snort::FlowHashKeyOps& get_hash()"), "h:70 get_hash");
    assert!(s.contains("static const snort::Packet* get_packet()"), "h:76 get_packet");
    assert!(s.contains("static struct timeval get_timestamp"), "h:99 get_timestamp");
    assert!(s.contains("static uint64_t get_tenant_id"), "h:123 get_tenant_id");
    assert!(s.contains("static uint64_t get_uid"), "h:142 get_uid");
    assert!(s.contains("bool ExtractorEvent::filter(Flow* flow)"), "h:203 filter");
    assert!(s.contains("filter.set(service_type);"), "h:225 set face");

    // extractors.cc — 85 L / 2497 B / md5 f806d9a685cc792bea72e54db9c669c2
    let b = read(&base.join(GROUND_CC_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 85);
    assert_eq!(b.len(), 2497);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), GROUND_CC_MD5, "ground extractors.cc md5");
    let s = String::from_utf8_lossy(&b);
    assert!(s.contains("THREAD_LOCAL ExtractorLogger* ExtractorEvent::logger = nullptr;"), "cc:29 logger seat");
    assert!(s.contains("vector<const char*> ExtractorEvent::get_field_names() const"), "cc:42 get_field_names");
    assert!(s.contains("{\"ts\", get_timestamp}"), "cc:69 nts_getters entry");
    assert!(s.contains("{\"id.orig_h\", get_ip_src}"), "cc:74 sip_getters entry 1");
    assert!(s.contains("{\"id.resp_h\", get_ip_dst}"), "cc:75 sip_getters entry 2");
    assert!(s.contains("{\"id.orig_p\", ExtractorEvent::get_ip_src_port}"), "cc:80 num_getters entry 1");
    assert!(s.contains("{\"id.resp_p\", ExtractorEvent::get_ip_dst_port}"), "cc:81 num_getters entry 2");
    assert!(s.contains("{\"uid\", ExtractorEvent::get_uid}"), "cc:82 num_getters entry 3");
    assert!(s.contains("{\"pkt_num\", ExtractorEvent::get_pkt_num}"), "cc:83 num_getters entry 4");
    assert!(s.contains("{\"tenant_id\", ExtractorEvent::get_tenant_id}"), "cc:84 num_getters entry 5");
}

// ---------------------------------------------------------------------
// Landing identity pins — extractors.rs
// ---------------------------------------------------------------------

// Re-pinned 2026-12-24 by orchestrator (unit A3.1: log()/append() templates
// + module-level cstr_to_str grew extractors.rs, +5694 B).
#[test]
fn landing_identity_pins() {
    let base = Path::new("/opt/data/snort3-rust");

    // extractors.rs — 661 L / 30212 B / md5 3e4c476a6d7ec875e75e9412c4fe8f86
    // (re-pinned 2026-12-24 by orchestrator: unit A3.1 added the log()/append()
    //  templates over the six field vectors (extractors.h:149-175) + the
    //  module-level cstr_to_str helper, +5694 B; the pre-A3.1 identity
    //  543 L / 24518 B / 887fe454a19888faf572c08b8e9621f2 is stale)
    let b = read(&base.join(LANDING_REL));
    assert_eq!(b.iter().filter(|c| **c == b'\n').count(), 661);
    assert_eq!(b.len(), 30212);
    assert!(b.ends_with(b"\n"));
    assert_eq!(md5_hex(&b), LANDING_MD5, "landing extractors.rs md5");
}

// ---------------------------------------------------------------------
// DataField shape — h:38-:46 (name + get fn-pointer pair)
// ---------------------------------------------------------------------

#[test]
fn datafield_shape() {
    use snort3::framework::data_bus::DefaultDataEvent;
    use snort3::flow::flow::Flow;
    use snort3::network_inspectors::extractor::extractors::{
        get_uid, DataField, ExtractorCtx, NumField,
    };

    let event = DefaultDataEvent::default();
    let flow = Flow::new();

    // h:41-:42 the ctor face: name + get fn-pointer
    let f: NumField = DataField::new("uid", get_uid);
    assert_eq!(f.name, "uid");
    // the get fn-pointer rides the landed getter
    assert_eq!((f.get)(&event, &flow), get_uid(&event, &flow));

    // the variadic Context pack rides the ExtractorCtx marker seat
    let _ctx: std::marker::PhantomData<ExtractorCtx> = f._ctx;
}

// ---------------------------------------------------------------------
// Getter faces — h:99-:147
// ---------------------------------------------------------------------

#[test]
fn getter_faces() {
    use snort3::framework::data_bus::DefaultDataEvent;
    use snort3::flow::flow::Flow;
    use snort3::network_inspectors::extractor::extractors::{
        get_hash, get_ip_dst, get_ip_dst_port, get_ip_src, get_ip_src_port, get_pkt_num,
        get_timestamp, get_tenant_id, get_uid,
    };
    use snort3::sfip::sf_ip::SfIp;

    let event = DefaultDataEvent::default();
    let mut flow = Flow::new();

    // h:111-:112 get_ip_src -> flow->client_ip (the value-return DEVIATION)
    let mut src = SfIp::new();
    src.ip8[15] = 0x0a;
    src.ip8[14] = 0x01;
    flow.client_ip = src;
    assert_eq!(get_ip_src(&event, &flow), src);

    // h:114-:115 get_ip_dst -> flow->server_ip
    let mut dst = SfIp::new();
    dst.ip8[15] = 0x0a;
    dst.ip8[14] = 0x02;
    dst.ip8[12] = 0xc0;
    dst.ip8[13] = 0xa8;
    flow.server_ip = dst;
    assert_eq!(get_ip_dst(&event, &flow), dst);

    // h:117-:118 get_ip_src_port -> flow->client_port
    flow.client_port = 8080;
    assert_eq!(get_ip_src_port(&event, &flow), 8080);

    // h:120-:121 get_ip_dst_port -> flow->server_port
    flow.server_port = 443;
    assert_eq!(get_ip_dst_port(&event, &flow), 443);

    // h:123-:130 get_tenant_id reads flow.key.tenant_id (the by-value
    // key deviation: `->` folds to `.`)
    flow.key.tenant_id = 42;
    assert_eq!(get_tenant_id(&event, &flow), 42);

    // h:142-:147 get_uid: connection_id non-zero rides the value
    flow.connection_id = 4242;
    assert_eq!(get_uid(&event, &flow), 4242);

    // h:142-:147 get_uid: connection_id == 0 rides the do_hash fallback
    flow.connection_id = 0;
    let key_ptr: *const u8 = std::ptr::addr_of!(flow.key).cast::<u8>();
    let expected = get_hash().do_hash(key_ptr, 0) as u64;
    assert_eq!(get_uid(&event, &flow), expected);

    // h:99-:109 get_timestamp: no packet seat -> the packet clock
    // (the thread-local recent-packet clock NSDMS to {0, 0})
    let ts = get_timestamp(&event, &flow);
    assert_eq!(ts.tv_sec, 0);
    assert_eq!(ts.tv_usec, 0);

    // h:132-:140 get_pkt_num: no packet seat -> 0
    assert_eq!(get_pkt_num(&event, &flow), 0);
}

#[test]
fn getter_faces_with_packet_seat() {
    use snort3::detection::ips_context::{DAQ_PktHdr_t, IpsContext};
    use snort3::framework::data_bus::DefaultDataEvent;
    use snort3::flow::flow::Flow;
    use snort3::network_inspectors::extractor::extractors::{
        get_pkt_num, get_timestamp, set_current_packet,
    };
    use snort3::protocols::packet::Packet;

    let event = DefaultDataEvent::default();
    let flow = Flow::new();

    // the pkth face: p->pkth->ts (h:103-:104)
    let mut hdr = DAQ_PktHdr_t::default();
    hdr.ts_sec = 1700000000;
    hdr.ts_usec = 123456;
    let mut packet = Packet::new(Vec::new(), 1);
    packet.pkth = &hdr;
    set_current_packet(Some(&packet));
    let ts = get_timestamp(&event, &flow);
    assert_eq!(ts.tv_sec, 1700000000);
    assert_eq!(ts.tv_usec, 123456);

    // the context face: p->context->packet_number (h:136-:137)
    let mut ctx = IpsContext::default();
    ctx.packet_number = 77;
    packet.context = &mut ctx;
    assert_eq!(get_pkt_num(&event, &flow), 77);

    // the DEVIATION guards: a present packet with null inner seats rides
    // the documented fallbacks (the C would deref null)
    set_current_packet(None);
    let mut bare = Packet::new(Vec::new(), 1);
    bare.pkth = std::ptr::null();
    bare.context = std::ptr::null_mut();
    set_current_packet(Some(&bare));
    let ts = get_timestamp(&event, &flow);
    assert_eq!(ts.tv_sec, 0); // the clock fallback
    assert_eq!(get_pkt_num(&event, &flow), 0);

    set_current_packet(None);
}

// ---------------------------------------------------------------------
// filter() — h:203-:228 (manual bit ops on the u64 seat)
// ---------------------------------------------------------------------

#[test]
fn filter_null_flow() {
    use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
    use snort3::network_inspectors::extractor::extractors::ExtractorEvent;

    // h:205-:206  if (!flow) return false;
    let e = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Http), true, 0);
    assert!(!e.filter(None));
}

#[test]
fn filter_any_branch() {
    use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
    use snort3::network_inspectors::extractor::extractors::ExtractorEvent;
    use snort3::flow::flow::Flow;

    let any_mask = 1u64 << ServiceValue::Any as u64; // bit 10
    let http_mask = 1u64 << ServiceValue::Http as u64; // bit 0

    // h:218-:219 ANY bit set + matching service + tenant -> true
    let mut flow = Flow::new();
    flow.key.tenant_id = 7;
    flow.data_log_filtering_state = any_mask | http_mask;
    let e = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Http), false, 7);
    assert!(e.filter(Some(&mut flow)));

    // ANY bit set but the service bit NOT set -> false
    let mut flow = Flow::new();
    flow.key.tenant_id = 7;
    flow.data_log_filtering_state = any_mask;
    let e = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Http), false, 7);
    assert!(!e.filter(Some(&mut flow)));

    // ANY bit set, service set, tenant MISMATCH -> false
    let mut flow = Flow::new();
    flow.key.tenant_id = 8;
    flow.data_log_filtering_state = any_mask | http_mask;
    let e = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Http), false, 7);
    assert!(!e.filter(Some(&mut flow)));
}

#[test]
fn filter_pick_by_default_branch() {
    use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
    use snort3::network_inspectors::extractor::extractors::ExtractorEvent;
    use snort3::flow::flow::Flow;

    let http_mask = 1u64 << ServiceValue::Http as u64; // bit 0

    // h:221-:222  if (!pick_by_default) return false; (no ANY bit)
    let mut flow = Flow::new();
    flow.key.tenant_id = 3;
    let e = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Http), false, 3);
    assert!(!e.filter(Some(&mut flow)));
    // the early-out leaves the seat untouched
    assert_eq!(flow.data_log_filtering_state, 0);

    // h:224-:227 pick_by_default + tenant match: set() marks the bit,
    // then the test passes
    let mut flow = Flow::new();
    flow.key.tenant_id = 3;
    let e = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Http), true, 3);
    assert!(e.filter(Some(&mut flow)));
    // the set() face marked the service bit on the flow seat
    assert_eq!(flow.data_log_filtering_state, http_mask);

    // h:227 pick_by_default + tenant MISMATCH: set() still marks the
    // bit (the C sets BEFORE the test), but the return is false
    let mut flow = Flow::new();
    flow.key.tenant_id = 4;
    let e = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Http), true, 3);
    assert!(!e.filter(Some(&mut flow)));
    assert_eq!(flow.data_log_filtering_state, http_mask);
}

// ---------------------------------------------------------------------
// get_field_names — cc:40-:63 (the nts/sip/num/buf/str/dbl order)
// ---------------------------------------------------------------------

#[test]
fn get_field_names_order() {
    use snort3::network_inspectors::extractor::extractors::{
        get_ip_dst, get_ip_src, get_ip_src_port, get_timestamp, get_tenant_id, get_uid,
        BufField, DblField, ExtractorEvent, NtsField, NumField, SipField, StrField,
    };
    use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};

    let mut e = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Http), true, 0);

    // one field per vector, each vector's names distinct from the others
    e.nts_fields.push(NtsField::new("nts_1", get_timestamp));
    e.sip_fields.push(SipField::new("sip_1", get_ip_src));
    e.sip_fields.push(SipField::new("sip_2", get_ip_dst));
    e.num_fields.push(NumField::new("num_1", get_uid));
    e.buf_fields.push(BufField::new("buf_1", |_, _| std::ptr::null()));
    e.str_fields.push(StrField::new("str_1", |_, _| (std::ptr::null(), 0)));
    e.dbl_fields.push(DblField::new("dbl_1", |_, _| 0.0));

    // cc:46-:62 the push order: nts, sip, num, buf, str, dbl
    assert_eq!(
        e.get_field_names(),
        vec!["nts_1", "sip_1", "sip_2", "num_1", "buf_1", "str_1", "dbl_1"]
    );

    // the tenant getter rides the num vector too (the map entry name)
    e.num_fields.push(NumField::new("tenant_id", get_tenant_id));
    e.num_fields.push(NumField::new("num_2", get_ip_src_port));
    assert_eq!(
        e.get_field_names(),
        vec!["nts_1", "sip_1", "sip_2", "num_1", "tenant_id", "num_2", "buf_1", "str_1", "dbl_1"]
    );
}

// ---------------------------------------------------------------------
// The getter maps — cc:65-:85 (the exact ground entries)
// ---------------------------------------------------------------------

#[test]
fn getter_maps_exact_entries() {
    use snort3::network_inspectors::extractor::extractors::{
        get_ip_dst, get_ip_dst_port, get_ip_src, get_ip_src_port, get_pkt_num, get_timestamp,
        get_tenant_id, get_uid, NUM_GETTERS, SIP_GETTERS, NTS_GETTERS,
    };

    // cc:67-:70 nts_getters: {"ts", get_timestamp} — BEHAVIORAL ride:
    // fn-pointer identity is codegen-dependent under --release (the
    // sip/num entries compile to equal-or-not addresses per inlining);
    // the map faces are pinned by name + the behavioral leg below.
    assert_eq!(NTS_GETTERS.len(), 1);
    assert_eq!(NTS_GETTERS[0].0, "ts");

    // cc:72-:76 sip_getters: {"id.orig_h", get_ip_src}, {"id.resp_h", get_ip_dst}
    assert_eq!(SIP_GETTERS.len(), 2);
    assert_eq!(SIP_GETTERS[0].0, "id.orig_h");
    assert_eq!(SIP_GETTERS[1].0, "id.resp_h");

    // cc:78-:85 num_getters: {"id.orig_p", ...}, {"id.resp_p", ...},
    // {"uid", ...}, {"pkt_num", ...}, {"tenant_id", ...}
    assert_eq!(NUM_GETTERS.len(), 5);
    assert_eq!(NUM_GETTERS[0].0, "id.orig_p");
    assert_eq!(NUM_GETTERS[1].0, "id.resp_p");
    assert_eq!(NUM_GETTERS[2].0, "uid");
    assert_eq!(NUM_GETTERS[3].0, "pkt_num");
    assert_eq!(NUM_GETTERS[4].0, "tenant_id");

    // the behavioral leg: every map entry's fn rides the SAME landed
    // getter — call each entry and compare against the direct call.
    use snort3::flow::flow::Flow;
    use snort3::framework::data_bus::DefaultDataEvent;
    use snort3::sfip::sf_ip::SfIp;

    let event = DefaultDataEvent::default();
    let mut flow = Flow::new();
    let mut src = SfIp::new();
    src.ip8[15] = 0x0a;
    src.ip8[14] = 0x01;
    flow.client_ip = src;
    let mut dst = SfIp::new();
    dst.ip8[15] = 0x0a;
    dst.ip8[14] = 0x02;
    dst.ip8[12] = 0xc0;
    dst.ip8[13] = 0xa8;
    flow.server_ip = dst;
    flow.client_port = 8080;
    flow.server_port = 443;
    flow.key.tenant_id = 42;

    // nts: the "ts" entry rides get_timestamp (no packet seat -> the clock)
    assert_eq!((NTS_GETTERS[0].1)(&event, &flow), get_timestamp(&event, &flow));
    // sip: "id.orig_h" rides get_ip_src, "id.resp_h" rides get_ip_dst
    assert_eq!((SIP_GETTERS[0].1)(&event, &flow), get_ip_src(&event, &flow));
    assert_eq!((SIP_GETTERS[1].1)(&event, &flow), get_ip_dst(&event, &flow));
    // num: all five entries ride their landed getters
    assert_eq!((NUM_GETTERS[0].1)(&event, &flow), get_ip_src_port(&event, &flow));
    assert_eq!((NUM_GETTERS[1].1)(&event, &flow), get_ip_dst_port(&event, &flow));
    assert_eq!((NUM_GETTERS[2].1)(&event, &flow), get_uid(&event, &flow));
    assert_eq!((NUM_GETTERS[3].1)(&event, &flow), get_pkt_num(&event, &flow));
    assert_eq!((NUM_GETTERS[4].1)(&event, &flow), get_tenant_id(&event, &flow));
    // the port/uid/tenant legs read the flow seat values (the getters
    // are the same fns the maps hold, so the values match ground faces)
    assert_eq!((NUM_GETTERS[0].1)(&event, &flow), 8080);
    assert_eq!((NUM_GETTERS[1].1)(&event, &flow), 443);
    assert_eq!((NUM_GETTERS[4].1)(&event, &flow), 42);
}

// ---------------------------------------------------------------------
// The declaration seats + the empty static (h:81-:88, cc:31-:40)
// ---------------------------------------------------------------------

#[test]
fn declaration_seats_and_empty_handle() {
    use snort3::flow::flow::Flow;
    use snort3::framework::connector::ConnectorId;
    use snort3::framework::data_bus::DefaultDataEvent;
    use snort3::network_inspectors::extractor::extractor_enums::{ServiceType, ServiceValue};
    use snort3::network_inspectors::extractor::extractors::{
        get_logger, set_logger, ExtractorEvent,
    };

    let mut event = DefaultDataEvent::default();
    let mut flow = Flow::new();

    // h:88  static void handle(DataEvent&, Flow*) {} — the empty static
    ExtractorEvent::handle(&mut event, Some(&mut flow));

    // h:81-:82 the tinit/tterm faces — REAL bodies since unit 7
    // (cc:30-:40): tinit stores the logger seat, tterm nulls it out
    fn null_wide() -> *mut dyn snort3::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace
    {
        let thin: *const snort3::network_inspectors::extractor::extractor_logger::ExtractorLogger =
            std::ptr::null();
        thin as *const dyn snort3::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace
            as *mut dyn snort3::network_inspectors::extractor::extractor_logger::ExtractorLoggerFace
    }

    use snort3::framework::connector::Connector;
    use snort3::network_inspectors::extractor::extractor_logger::{
        ExtractorLogger, ExtractorLoggerFace,
    };
    use snort3::network_inspectors::extractor::extractor_null_conn::ExtractorNullConnector;

    let e = ExtractorEvent::new(ServiceType::from_value(ServiceValue::Http), true, 0);
    assert!(get_logger().is_null());
    // cc:30-:35 tinit stores the logger seat (internal_tinit deferred —
    // pure virtual, no port subclass target yet). Store a NON-null
    // leaked concrete impl so the seat assertion is meaningful.
    let nc = ExtractorNullConnector::new();
    let conn: *mut dyn Connector =
        &nc as &dyn Connector as *const dyn Connector as *mut dyn Connector;
    // SAFETY: the leak keeps the ExtractorLogger alive for 'static so
    // the wide seat pointer never dangles inside this test.
    let base = Box::leak(Box::new(ExtractorLogger::new(conn)));
    let wide: *mut dyn ExtractorLoggerFace =
        &mut *base as *mut ExtractorLogger as *mut dyn ExtractorLoggerFace;
    e.tinit(wide, Some(&ConnectorId::NULL));
    assert!(!get_logger().is_null()); // the seat holds the stored logger
    // cc:37-:40 tterm nulls the seat
    ExtractorEvent::tterm();
    assert!(get_logger().is_null());
    // the logger seat write face (set_logger)
    set_logger(null_wide());
    assert!(get_logger().is_null());
}
