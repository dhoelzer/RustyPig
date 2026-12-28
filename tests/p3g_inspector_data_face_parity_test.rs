// P3g twin test — Inspector DATA FACE parity.
//
// Proves the port's Inspector (src/framework/inspector.rs) now carries the
// ground private data face (inspector.h :212-:218) as a constructible
// stateful object:
//   - Inspector::new() zeroes the ref_count seat (ground cc :51-:57 —
//     `ref_count = new std::atomic_uint[1+instance_max]; for each i:
//     ref_count[i] = 0;`) and the NSDMI defaults: api null (h :213),
//     snort_protocol_id 0 (h :216), alias_name empty (h :217),
//     network_policy_user_id 0 (h :218).
//   - set_api stores the api pointer (h :158-:159 `api = p`).
//   - set_service stores the service id (h :133-:134
//     `snort_protocol_id = snort_protocol_id_param`).
//   - set_alias_name stores the name (h :166-:167 `alias_name = name`).
//   - add_global_ref increments ref_count[0] (cc :132-:133
//     `{ ++ref_count[0]; }`).
//
// Ground identity pins (inspector.h md5 df586e2ad090ab1bee96e7efdce26508
// 289 L; inspector.cc md5 f386fc85c85ff1420dec2cd21f52c1f5 175 L) are
// pinned by tests/inspector_parity_test.rs; not duplicated here.

use snort3::framework::inspector::{InspectApi, Inspector, InspectorType};

/// A ground-shaped api seat for the set_api/get_api leg. All opaque slots
/// null; the data fields are the port's landed InspectApi face (h :263-:280).
/// Built as a local fn (raw-pointer seats are not Sync, so no `static`).
fn test_api() -> InspectApi {
    InspectApi {
        base: std::ptr::null(),
        inspector_type: InspectorType::Service,
        proto_bits: 0x1234,
        buffers: std::ptr::null(),
        service: std::ptr::null(),
        pinit: std::ptr::null(),
        pterm: std::ptr::null(),
        tinit: std::ptr::null(),
        tterm: std::ptr::null(),
        // P3h: the ctor seat is typed `Option<InspectNew>` (h :276);
        // null-slot ground shape is None.
        ctor: None,
        dtor: std::ptr::null(),
        ssn: std::ptr::null(),
        reset: std::ptr::null(),
    }
}

/// (a) Inspector::new() zeroes the ref_count seat + the ground NSDMI defaults
/// (inspector.cc :51-:57; inspector.h :213, :216, :217, :218).
#[test]
fn new_zeroes_ref_seat_and_nsmi_defaults() {
    let ins = Inspector::new();
    // ground field pins (h :212-:218 defaults)
    assert!(ins.get_api().is_null(), "api defaults to nullptr (h :213)");
    assert_eq!(ins.get_service(), 0, "snort_protocol_id defaults to 0 (h :216)");
    assert_eq!(ins.get_alias_name(), "", "alias_name defaults empty (h :217)");
    assert_eq!(
        ins.get_network_policy_user_id(),
        0,
        "network_policy_user_id defaults to 0 (h :218)"
    );
    // cc :51-:57 — every ref_count cell starts at 0
    for i in 0..2 {
        assert_eq!(ins.get_ref(i), 0, "ref_count[{}] starts at 0 (cc :51-:57)", i);
    }
    // seat shape: 1 + instance_max cells (harness instance_max == 1 -> 2 cells)
    assert_eq!(ins.get_ref(1), 0);
}

/// (b) set_api stores the api pointer (h :158-:159 `void set_api(const
/// InspectApi* p) { api = p; }`).
#[test]
fn set_api_stores_pointer() {
    let mut ins = Inspector::new();
    assert!(ins.get_api().is_null());
    let api = test_api();
    ins.set_api(&api);
    assert!(
        std::ptr::eq(ins.get_api(), &api),
        "get_api returns the pointer set_api stored (h :158-:159)"
    );
}

/// (c) set_service stores the id (h :133-:134 `void set_service(SnortProtocolId
/// snort_protocol_id_param) { snort_protocol_id = snort_protocol_id_param; }`).
/// Ground SnortProtocolId is uint16_t (snort_protocols.h :31) — the seat is
/// u16, and a non-zero id round-trips through get_service (h :136).
#[test]
fn set_service_stores_id() {
    let mut ins = Inspector::new();
    assert_eq!(ins.get_service(), 0);
    ins.set_service(80); // HTTP
    assert_eq!(ins.get_service(), 80, "get_service returns the stored id (h :133-:134)");
    ins.set_service(u16::MAX);
    assert_eq!(ins.get_service(), u16::MAX, "full u16 range (snort_protocols.h :31)");
}

/// (d) set_alias_name stores the name (h :166-:167 `void set_alias_name(const
/// char* name) { alias_name = name; }`).
#[test]
fn set_alias_name_stores_name() {
    let mut ins = Inspector::new();
    assert_eq!(ins.get_alias_name(), "");
    ins.set_alias_name("http");
    assert_eq!(ins.get_alias_name(), "http", "get_alias_name returns the stored name");
    ins.set_alias_name("tls-cert-select");
    assert_eq!(ins.get_alias_name(), "tls-cert-select", "re-set overwrites (std::string assign)");
}

/// (e) add_global_ref increments ref_count[0] (cc :132-:133
/// `void Inspector::add_global_ref() { ++ref_count[0]; }`).
#[test]
fn add_global_ref_increments_cell_zero() {
    let mut ins = Inspector::new();
    assert_eq!(ins.get_ref(0), 0);
    ins.add_global_ref();
    assert_eq!(ins.get_ref(0), 1, "cc :132-:133 — ref_count[0] incremented");
    ins.add_global_ref();
    assert_eq!(ins.get_ref(0), 2, "cc :132-:133 — increments again");
    // per-thread cells untouched by the global seat (cc :126 indexes
    // 1+instance_id, never 0)
    assert_eq!(ins.get_ref(1), 0);
}

/// set_ref/get_ref seat face (cc :121-:122 `unsigned get_ref(unsigned i)` /
/// `void set_ref(unsigned i, unsigned r)`) — the ref_count seat reads/writes
/// directly, out-of-range reads return 0.
#[test]
fn set_ref_get_ref_seat_face() {
    let mut ins = Inspector::new();
    ins.set_ref(0, 7);
    assert_eq!(ins.get_ref(0), 7);
    ins.set_ref(1, 3);
    assert_eq!(ins.get_ref(1), 3);
    assert_eq!(ins.get_ref(99), 0, "out-of-range reads 0 (bounds-guarded seat)");
    // add_global_ref rides the same seat
    ins.add_global_ref();
    assert_eq!(ins.get_ref(0), 8, "add_global_ref and set_ref share the seat");
}