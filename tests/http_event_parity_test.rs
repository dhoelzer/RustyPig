// tests/http_event_parity_test.rs — row 897.
//
// The ground has NO dedicated test for
// `service_inspectors/http_inspect/http_event.h` (73 L) or its
// `helpers/infractions.h` (58 L) dependency. This twin pins both
// ground-header identities (md5 + line counts) and the landed faces:
// the Infractions bitset (record/read + bounds), the HttpInfractions +
// HttpEventGen using-aliases, and the two EventGen-derived faces
// (create_event_if_new reads-without-marking, is_event_suppressed reads).
//
// House twin pattern: the house MD5 block is spliced verbatim from
// tests/ssl_flow_data_parity_test.rs (the house-md5 law).

use std::fs;
use std::path::Path;

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/ssl_flow_data_parity_test.rs)
// ---------------------------------------------------------------------------
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src", ground_base())).as_str()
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

fn ground(rel: &str) -> Vec<u8> {
    let p = Path::new(ground_lit_1()).join(rel);
    read(&p)
}

const EVENT_REL: &str = "service_inspectors/http_inspect/http_event.h";
const INFRACTIONS_REL: &str = "helpers/infractions.h";

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[test]
fn ground_event_header_identity() {
    let h = ground(EVENT_REL);
    assert_eq!(h.len(), 2504, "http_event.h byte count");
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), 73, "http_event.h line count");
    assert!(h.ends_with(b"\n"), "http_event.h trailing newline");
    assert_eq!(md5_hex(&h), "f1d378c7927144402788389fcb9c584c", "http_event.h md5");
}

#[test]
fn ground_infractions_header_identity() {
    let h = ground(INFRACTIONS_REL);
    assert_eq!(h.len(), 2169, "infractions.h byte count");
    assert_eq!(h.iter().filter(|&&b| b == b'\n').count(), 58, "infractions.h line count");
    assert!(h.ends_with(b"\n"), "infractions.h trailing newline");
    assert_eq!(md5_hex(&h), "e8c678856991138004ab22303c3751ef", "infractions.h md5");
}

#[test]
fn infractions_default_is_all_clear() {
    use snort3::helpers::infractions::Infractions;
    // Ground infractions.h:49 `Infractions() = default` + :54 bitset 0-init:
    // every SID reads false before any record_infraction.
    let inf: Infractions<8> = Infractions::default();
    for sid in 1..=8 {
        assert!(!inf.is_infraction_recorded(sid), "sid {} clear at default", sid);
    }
}

#[test]
fn infractions_record_then_read() {
    use snort3::helpers::infractions::Infractions;
    // Ground infractions.h:52 record_infraction sets infractions[inf-1]=true;
    // :51 is_infraction_recorded reads it back.
    let mut inf: Infractions<8> = Infractions::default();
    inf.record_infraction(3);
    inf.record_infraction(8);
    assert!(inf.is_infraction_recorded(3), "sid 3 recorded");
    assert!(inf.is_infraction_recorded(8), "sid 8 recorded");
    assert!(!inf.is_infraction_recorded(1), "sid 1 untouched");
    assert!(!inf.is_infraction_recorded(7), "sid 7 untouched");
    // Idempotent: re-record does not flip.
    inf.record_infraction(3);
    assert!(inf.is_infraction_recorded(3), "sid 3 still recorded");
}

#[test]
fn infractions_bounds_are_1_to_max() {
    use snort3::helpers::infractions::Infractions;
    // Ground assert (inf > 0) && (inf <= MAX_VALUE): sid 0 and sid > MAX
    // panic (debug). sid 1 and sid == MAX are the legal edges.
    let mut inf: Infractions<8> = Infractions::default();
    inf.record_infraction(1); // low edge legal
    assert!(inf.is_infraction_recorded(1));
    inf.record_infraction(8); // high edge legal (== MAX)
    assert!(inf.is_infraction_recorded(8));

    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut x: Infractions<8> = Infractions::default();
        x.record_infraction(0);
    }));
    assert!(res.is_err(), "sid 0 out of 1..=8 must panic");

    let res2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut x: Infractions<8> = Infractions::default();
        x.record_infraction(9);
    }));
    assert!(res2.is_err(), "sid 9 > MAX must panic");
}

#[test]
fn http_event_alias_consts() {
    use snort3::service_inspectors::http_inspect::http_event::{EVENT__MAX_VALUE, EVENT__NONE};
    // http_enum.h:341 EVENT__NONE = -1, :501 EVENT__MAX_VALUE = 307.
    assert_eq!(EVENT__NONE, -1);
    assert_eq!(EVENT__MAX_VALUE, 307);
}

#[test]
fn http_infractions_alias_instantiates() {
    use snort3::service_inspectors::http_inspect::http_event::HttpInfractions;
    // http_event.h:23 `using HttpInfractions = Infractions<INF__MAX_VALUE>`
    // (INF__MAX_VALUE=149). The alias must instantiate at the right bound.
    let mut inf: HttpInfractions = HttpInfractions::default();
    // SID 149 is the top legal edge (== INF__MAX_VALUE).
    inf.record_infraction(149);
    assert!(inf.is_infraction_recorded(149), "sid 149 (INF__MAX_VALUE) recorded");
    assert!(!inf.is_infraction_recorded(148), "sid 148 untouched");
    // SID 150 is out of bounds (== INF__MAX_VALUE + 1).
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut x: HttpInfractions = HttpInfractions::default();
        x.record_infraction(150);
    }));
    assert!(res.is_err(), "sid 150 > INF__MAX_VALUE must panic");
}

#[test]
fn http_event_gen_create_event_if_new_reads_without_marking() {
    use snort3::helpers::event_gen::DetectionEventSink;
    use snort3::service_inspectors::http_inspect::http_event::HttpEventGen;

    struct Sink {
        queued: Vec<(u32, u32)>,
    }
    impl DetectionEventSink for Sink {
        fn queue_event(&mut self, gid: u32, sid: u32) {
            self.queued.push((gid, sid));
        }
    }

    // http_event.h:46-54 create_event_if_new queues when NOT suppressed but
    // does NOT set the suppressed bit (one-shot marking is the caller's job).
    let eg = HttpEventGen::new();
    let mut sink = Sink { queued: vec![] };
    eg.create_event_if_new(5, &mut sink);
    eg.create_event_if_new(5, &mut sink); // second call: bit STILL clear -> queues again
    assert_eq!(sink.queued, vec![(119, 5), (119, 5)], "create_event_if_new queues every call (no auto-mark)");
    // The suppressed bit was never set, so is_event_suppressed stays false.
    assert!(!eg.is_event_suppressed(5), "create_event_if_new does not mark suppressed");
}

#[test]
fn http_event_gen_is_event_suppressed_reads_inherited_bitset() {
    use snort3::helpers::event_gen::DetectionEventSink;
    use snort3::service_inspectors::http_inspect::http_event::HttpEventGen;

    struct Sink {
        queued: Vec<(u32, u32)>,
    }
    impl DetectionEventSink for Sink {
        fn queue_event(&mut self, gid: u32, sid: u32) {
            self.queued.push((gid, sid));
        }
    }

    // is_event_suppressed (http_event.h:56-59) reads the inherited suppressed
    // bitset. Pre-seed via suppress_event (the inherited setter), then read.
    let mut eg = HttpEventGen::new();
    assert!(!eg.is_event_suppressed(7), "sid 7 clear by default");
    eg.suppress_event(7);
    assert!(eg.is_event_suppressed(7), "sid 7 suppressed after suppress_event");
    // A suppressed SID does not queue through create_event_if_new.
    let mut sink = Sink { queued: vec![] };
    eg.create_event_if_new(7, &mut sink);
    assert!(sink.queued.is_empty(), "suppressed sid 7 does not queue");
    // An unsuppressed SID still queues.
    eg.create_event_if_new(9, &mut sink);
    assert_eq!(sink.queued, vec![(119, 9)], "unsuppressed sid 9 queues");
}