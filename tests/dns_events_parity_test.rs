// dns_events_parity_test.rs — dns_events twin.
// Ground: pub_sub/dns_events.h 125 L / md5 3dcab83fdf8041280086da53213de4be.

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/http_msg_start_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/pub_sub/dns_events.h", ground_base())).as_str()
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


#[test]
fn dns_events_ground_identity() {
    let h_path = Path::new(ground_lit_1());
    let h_bytes = read(h_path);
    let h_md5 = md5_hex(&h_bytes);
    let h_lines = h_bytes.iter().filter(|&&b| b == b'\n').count();
    assert_eq!(h_md5, "3dcab83fdf8041280086da53213de4be", "dns_events.h md5");
    assert_eq!(h_lines, 125, "dns_events.h line count");
}

#[test]
fn dns_events_faces_callable() {
    use snort3::pub_sub::dns_events::*;
    use snort3::sfip::sf_ip::SfIp;

    // FqdnTtl
    let ttl = FqdnTtl::new("example.com".to_string(), 300);
    assert_eq!(ttl.fqdn, "example.com");
    assert_eq!(ttl.ttl, 300);

    // IPFqdnCacheItem
    let mut cache = IpfqdnCacheItem::new();
    cache.add_ip(&SfIp::new());
    cache.add_fqdn(&FqdnTtl::new("test.com".to_string(), 60));

    // DnsEventIds constants
    assert_eq!(DnsEventIds::DNS_RESPONSE_DATA, 0);
    assert_eq!(DnsEventIds::DNS_RESPONSE, 1);
    assert_eq!(DnsEventIds::NUM_IDS, 2);

    // DnsResponseDataEvents
    let mut events = DnsResponseDataEvents::new();
    assert!(events.empty());
    events.clear_data();
    let _pkt = events.get_packet();
    events.set_packet(std::ptr::null_mut());
    events.add_ip(std::ptr::null_mut());
    events.add_fqdn(std::ptr::null_mut(), 300);
    events.get_dns_data(&mut cache);

    // DnsResponseEvent faces
    let event = DnsResponseEvent::new();
    let _ = event.get_trans_id();
    let _ = event.get_query();
    let _ = event.get_query_class();
    let _ = event.get_query_class_name();
    let _ = event.get_query_type();
    let _ = event.get_query_type_name();
    let _ = event.get_rcode();
    let _ = event.get_rcode_name();
    let _ = event.get_aa();
    let _ = event.get_tc();
    let _ = event.get_rd();
    let _ = event.get_ra();
    let _ = event.get_z();
    let _ = event.get_answers();
    let _ = event.get_ttls();
    let _ = event.get_rejected();
    let _ = event.get_auth();
    let _ = event.get_addl();
}

#[test]
fn simple_getters_read_the_session() {
    // A2.5: the 14 simple DnsResponseEvent getters are wired to the landed
    // DNSData; ground bodies dns_events.cc:145-246.
    use snort3::pub_sub::dns_events::DnsResponseEvent;
    use snort3::service_inspectors::dns::dns::DNSData;
    use snort3::service_inspectors::dns::dns_rr_decoder_impl::qtype_name;

    let mut data = DNSData::default();
    data.hdr.id = 0x1234;
    // RESPONSE(0x8000) | AUTHORITATIVE(0x0400) | rcode bits 0x0003 = 0x8403
    data.hdr.flags = 0x8400 | 0x0400 | 0x0003;
    data.hdr.questions = 1;
    data.hdr.answers = 1;
    data.curr_q.type_ = 16;
    data.curr_q.dns_class = 1;
    data.resp_query = "example.com".to_string();

    let event = DnsResponseEvent::with_session(&data, std::ptr::null());

    assert_eq!(event.get_trans_id(), 0x1234);
    assert_eq!(event.get_query(), "example.com");
    assert_eq!(event.get_query_class(), 1);
    assert_eq!(event.get_query_class_name(), "C_INTERNET");
    assert_eq!(event.get_query_type(), 16);
    // ground dns_events.cc:173-179 -> qtype_name(16); the ported map
    // (dns_rr_decoder_impl.rs:55) has 16 => "TXT" (28 => "AAAA").
    assert_eq!(event.get_query_type_name(), qtype_name(16));
    assert_eq!(event.get_query_type_name(), "TXT");
    assert_eq!(event.get_rcode(), 3);
    assert_eq!(event.get_rcode_name(), "NXDOMAIN");
    assert!(event.get_aa()); // 0x0400 set in flags
    assert!(!event.get_tc()); // 0x0200 not set
    assert!(!event.get_rd()); // 0x0100 not set
    assert!(!event.get_ra()); // 0x0080 not set
    // Z bits are 0x0010|0x0020|0x0040 = 0x0070; 0x8403 & 0x0070 == 0
    assert_eq!(event.get_z(), 0);
    // ground cc:236-246: RESPONSE set; rcode bits != 0 but questions != 0 ->
    // first branch false; answers=1 -> not all-zero -> false.
    assert!(!event.get_rejected());

    // Null-session leg (documented deviation: `new()` yields null session;
    // ground's reference is never null). All getters return zeros/empties
    // without panicking.
    let null_event = DnsResponseEvent::new();
    assert_eq!(null_event.get_trans_id(), 0);
    assert_eq!(null_event.get_query(), "");
    assert_eq!(null_event.get_query_class(), 0);
    assert_eq!(null_event.get_query_class_name(), "");
    assert_eq!(null_event.get_query_type(), 0);
    assert_eq!(null_event.get_query_type_name(), "");
    assert_eq!(null_event.get_rcode(), 0);
    assert_eq!(null_event.get_rcode_name(), "");
    assert!(!null_event.get_aa());
    assert!(!null_event.get_tc());
    assert!(!null_event.get_rd());
    assert!(!null_event.get_ra());
    assert_eq!(null_event.get_z(), 0);
    assert!(!null_event.get_rejected());
}

#[test]
fn typed_dns_events_ride_the_trait_object_bus() {
    // A2: ground dns.cc:1314 publishes DnsResponseDataEvents as DNS_RESPONSE_DATA;
    // dns.cc:1316-1317 constructs a stack DnsResponseEvent and publishes it as
    // DNS_RESPONSE — both ride the DataEvent& bus. Post-A1 the bus takes
    // &mut dyn DataEvent; this test proves both typed dns structs are
    // publishable through it and that their DataEvent faces are faithful:
    // DnsResponseDataEvents overrides get_packet (dns_events.h:75-76),
    // DnsResponseEvent overrides NOTHING (dns_events.h:87-121 -> trait defaults).
    use snort3::framework::data_bus::{BaseDataHandler, DataBus, DataEvent, DataHandler, PubKey};
    use snort3::pub_sub::dns_events::{DnsEventIds, DnsResponseDataEvents, DnsResponseEvent};
    use snort3::protocols::packet::Packet;

    let name = "a2_dns_pub".to_string();
    let key = PubKey { publisher: name.as_ptr() as *const i8, num_events: 2 };
    let pid = DataBus::get_id(&key);

    let h = Box::into_raw(Box::new(BaseDataHandler::new("a2_dns_h".as_ptr() as *const i8)));
    let mut bus = DataBus::new();
    bus.subscribe_by_id(pid, 0, h);

    // ground dns.cc:1314: DataBus::publish(pid, DnsEventIds::DNS_RESPONSE_DATA, dns_events)
    let mut data_events = DnsResponseDataEvents::new();
    bus.publish_by_id(pid, DnsEventIds::DNS_RESPONSE_DATA, &mut data_events, std::ptr::null_mut());

    // ground dns.cc:1316-1317: stack DnsResponseEvent, publish as DNS_RESPONSE
    let mut response = DnsResponseEvent::new();
    bus.publish_by_id(pid, DnsEventIds::DNS_RESPONSE, &mut response, std::ptr::null_mut());

    // the get_packet override returns what set_packet stored (dns_events.h:75-76),
    // seen through the trait object
    let pkt = Packet::new(vec![0u8; 0], 0);
    let mut data_events2 = DnsResponseDataEvents::new();
    data_events2.set_packet(&pkt as *const Packet as *mut std::os::raw::c_void);
    let ev: &dyn DataEvent = &data_events2;
    assert_eq!(ev.get_packet(), &pkt as *const Packet);

    // the empty impl keeps the trait defaults (data_bus.h:55-67)
    let ev2: &dyn DataEvent = &response;
    assert!(ev2.get_packet().is_null());
    assert!(ev2.get_data().is_null());
    let mut len = 7u32;
    assert!(ev2.get_data_with_len(&mut len).is_null());
    assert_eq!(len, 0);

    unsafe {
        drop(Box::from_raw(h));
    }
}


#[test]
fn packet_machinery_getters_render_tabs() {
    // Task 4 (brief): the packet-machinery getters on DnsResponseEvent
    // (dns_events.cc:216-266) render the DNSData section tabs through the
    // A2.6 get_rr_data chain (dns_rr_decoder.cc:527-586). Fixture: a hand-
    // crafted DNS answer RR — an A record for "www.example" -> 192.168.1.1,
    // ttl 300. get_rr_data consumes the tabs: the FIRST tab is the name cursor
    // (ground dns.cc:578 emplaces the name offset BEFORE the RR_TYPE leg, so
    // the ported chain expects [name_off, type_off]; a single-tab list would
    // make get_rr_data treat the tab as the name cursor and never render —
    // documented deviation from the brief's one-tab example). Packet::new
    // sets dsize = 0 (packet.rs:338), so dsize is set explicitly; the ground
    // packet carries the real dsize.
    use snort3::protocols::packet::Packet;
    use snort3::pub_sub::dns_events::DnsResponseEvent;
    use snort3::service_inspectors::dns::dns::DNSData;

    // [3 "www"][7 "example"][0]  name wire format
    // [0x00 0x01] type=A, [0x00 0x01] class=IN, [300] ttl, [0x00 0x04] rdlen,
    // [192,168,1,1] rdata
    let mut wire: Vec<u8> = Vec::new();
    wire.push(3);
    wire.extend_from_slice(b"www");
    wire.push(7);
    wire.extend_from_slice(b"example");
    wire.push(0);
    let name_off = 0u16;
    let type_off = wire.len() as u16; // == name_off + 12
    wire.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // type A, class IN
    wire.extend_from_slice(&[0x00, 0x00, 0x01, 0x2c]); // ttl 300
    wire.extend_from_slice(&[0x00, 0x04]); // rdlength 4
    wire.extend_from_slice(&[192, 168, 1, 1]); // 192.168.1.1

    let mut data = DNSData::default();
    data.answer_tabs = vec![name_off, type_off];

    let mut packet = Packet::new(wire.clone(), 0);
    packet.dsize = wire.len() as u16; // get_rr_data guards on dsize (cc:546)

    // wired leg: get_answers renders the A record, get_TTLs renders the ttl
    let ev = DnsResponseEvent::with_session(&data, &packet as *const Packet);
    assert_eq!(ev.get_answers(), "192.168.1.1");
    assert_eq!(ev.get_ttls(), "300");

    // null-session leg (DnsResponseEvent::new): empty output, no panic
    // (get_rejected-style guards; dns_events.cc null-session deviation).
    let null_ev = DnsResponseEvent::new();
    assert_eq!(null_ev.get_answers(), "");
    assert_eq!(null_ev.get_ttls(), "");
    assert_eq!(null_ev.get_auth(), "");
    assert_eq!(null_ev.get_addl(), "");

    // null-packet leg: session present, packet null -> DNSData wrapper
    // null-guards and leaves the outputs empty (no panic).
    let nullpkt_ev = DnsResponseEvent::with_session(&data, std::ptr::null());
    assert_eq!(nullpkt_ev.get_answers(), "");
    assert_eq!(nullpkt_ev.get_ttls(), "");
}
