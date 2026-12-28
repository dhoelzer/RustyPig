// P3q twin test — the typed ctor+dtor faces for all five service inspectors
// (dns/http/http2/sip/socks), wired into the framework-`InspectApi` typed
// carrier faces.
//
// Ground identity pins (dns.cc:1372-:1381 / http_api.cc:37-:41 + http_api.h:85 /
// http2_api.cc:34-:38 + http2_api.h:44 / sip.cc:307-:316 / socks.cc:1665-:1666)
// are pinned in the api-record header comments; NOT duplicated here.
//
// Proves, per the P3q deliverable:
//   (a) each typed ctor face returns a NON-NULL Inspector* (the P3h
//       file_ctor posture — the twins allocate the landed `Inspector` base,
//       the CITED-DEV subtype seam: the port's Dns/HttpInspect/Http2Inspect/
//       Socks payloads are NOT subtypes of the landed base yet, and sip has
//       no landed inspector struct at all — the DEV-029 subtype/dispatch
//       sub-unit binds the payload later);
//   (b) each typed dtor face runs without panic and recovers the Box exactly
//       once (the ground `delete p` mirror, the P3k file_dtor posture);
//   (c) each api record's ctor/dtor slots are correct: the loader record
//       (`InspectApiRecord`) keeps its presence bools ctor: true / dtor: true
//       (UNCHANGED, the U52 two-carrier split), and the framework-`InspectApi`
//       typed carrier face carries `ctor: Some(<svc>_ctor)` /
//       `dtor: Some(<svc>_dtor)` with the standalone seat consts pinning the
//       same fn identity (the FILE_INSPECT_API / FILE_CTOR_SEAT /
//       FILE_DTOR_SEAT precedent, file_inspect.rs:574/:601/:636-:650).

use snort3::framework::inspector::{InspectApi, InspectDelFunc, InspectNew, Inspector};
use snort3::service_inspectors::dns::dns_api::{
    DNS_API, DNS_CTOR_SEAT, DNS_DTOR_SEAT, DNS_INSPECT_API, dns_ctor, dns_dtor,
};
use snort3::service_inspectors::http2_inspect::http2_api::{
    HTTP2_API, HTTP2_CTOR_SEAT, HTTP2_DTOR_SEAT, HTTP2_INSPECT_API, http2_ctor, http2_dtor,
};
use snort3::service_inspectors::http_inspect::http_api::{
    HTTP_API, HTTP_CTOR_SEAT, HTTP_DTOR_SEAT, HTTP_INSPECT_API, http_ctor, http_dtor,
};
use snort3::service_inspectors::sip::sip_api::{
    SIP_API, SIP_CTOR_SEAT, SIP_DTOR_SEAT, SIP_INSPECT_API, sip_ctor, sip_dtor,
};
use snort3::service_inspectors::socks::socks_api::{
    SOCKS_API, SOCKS_CTOR_SEAT, SOCKS_DTOR_SEAT, SOCKS_INSPECT_API, socks_ctor, socks_dtor,
};

/// (a) Each typed ctor face returns a non-null Inspector*.
///
/// The ground ctors (dns.cc:1372-:1376, http_api.cc:37-:41,
/// http2_api.cc:34-:38, sip.cc:307-:311, socks.cc:1665) each `return new
/// <Inspector>(...)`; the port twins allocate the landed `Inspector` base
/// (the file_ctor file_inspect.rs:566-:569 posture — the CITED-DEV subtype
/// seam). The `Module*` parameter folds as the opaque null handle (the
/// unported Module row; the P3h test's null-mod call, p3h_ctor_fnptr_parity
/// _test.rs:129 precedent).
#[test]
fn typed_ctor_faces_return_non_null_inspector() {
    // SAFETY: each ctor allocates a fresh uniquely-owned heap Inspector via
    // Box::into_raw and never dereferences the (null) Module handle; the
    // returned pointer is live and uniquely owned by this test until the
    // matching dtor call below.
    let pins: [*mut Inspector; 5] = unsafe {
        [
            dns_ctor(std::ptr::null_mut()),
            http_ctor(std::ptr::null_mut()),
            http2_ctor(std::ptr::null_mut()),
            sip_ctor(std::ptr::null_mut()),
            socks_ctor(std::ptr::null_mut()),
        ]
    };
    for (i, p) in pins.iter().enumerate() {
        assert!(
            !p.is_null(),
            "service ctor #{i} returned non-null Inspector* (ground `new …`)"
        );
    }
    // SAFETY: each pin is a live uniquely-owned heap Inspector from the
    // matching ctor; recovered exactly once by the matching dtor below
    // (the ground `delete p` mirror).
    unsafe {
        dns_dtor(pins[0]);
        http_dtor(pins[1]);
        http2_dtor(pins[2]);
        sip_dtor(pins[3]);
        socks_dtor(pins[4]);
    }
}

/// (b) Each typed dtor face runs without panic on a ctor-produced pin.
///
/// The ground dtors (dns.cc:1378-:1381, http_api.h:85, http2_api.h:44,
/// sip.cc:313-:316, socks.cc:1666) are `delete p`; the port twins
/// `Box::from_raw` + drop (the file_dtor file_inspect.rs:589-:596 posture,
/// P3k). A dtor panic (double-free / bad-recovery) would abort the test.
#[test]
fn typed_dtor_faces_run_without_panic() {
    // dns (dns.cc:1378-:1381 `delete p`)
    // SAFETY: dns_ctor allocated a live uniquely-owned heap Inspector; the
    // dtor recovers the Box exactly once (the ground `delete p` mirror).
    unsafe { dns_dtor(dns_ctor(std::ptr::null_mut())) };
    // http (http_api.h:85 `delete p`)
    // SAFETY: http_ctor allocated a live uniquely-owned heap Inspector; the
    // dtor recovers the Box exactly once (the ground `delete p` mirror).
    unsafe { http_dtor(http_ctor(std::ptr::null_mut())) };
    // http2 (http2_api.h:44 `delete p`)
    // SAFETY: http2_ctor allocated a live uniquely-owned heap Inspector; the
    // dtor recovers the Box exactly once (the ground `delete p` mirror).
    unsafe { http2_dtor(http2_ctor(std::ptr::null_mut())) };
    // sip (sip.cc:313-:316 `delete p`)
    // SAFETY: sip_ctor allocated a live uniquely-owned heap Inspector; the
    // dtor recovers the Box exactly once (the ground `delete p` mirror).
    unsafe { sip_dtor(sip_ctor(std::ptr::null_mut())) };
    // socks (socks.cc:1666 `delete p`)
    // SAFETY: socks_ctor allocated a live uniquely-owned heap Inspector; the
    // dtor recovers the Box exactly once (the ground `delete p` mirror).
    unsafe { socks_dtor(socks_ctor(std::ptr::null_mut())) };
}

/// (c) The api records' ctor/dtor slots are correct on BOTH carriers:
///     - the loader record (`InspectApiRecord`) keeps ctor: true / dtor: true
///       (presence bools, UNCHANGED — the U52 split, file_inspect.rs:631-:635);
///     - the framework-`InspectApi` typed carrier face carries
///       `ctor: Some(<svc>_ctor)` / `dtor: Some(<svc>_dtor)` (the
///       FILE_INSPECT_API file_inspect.rs:646-:647 posture);
///     - the standalone seat consts pin the same fn identity (the
///       FILE_CTOR_SEAT/FILE_DTOR_SEAT file_inspect.rs:574/:601 pattern).
#[test]
fn api_records_ctor_dtor_slots_are_correct() {
    // ---- (c1) loader records: presence bools UNCHANGED (ctor/dtor = true) ----
    for (name, rec) in [
        ("dns", &DNS_API),
        ("http", &HTTP_API),
        ("http2", &HTTP2_API),
        ("sip", &SIP_API),
        ("socks", &SOCKS_API),
    ] {
        assert!(rec.ctor, "{name} record ctor presence bool is true (ground-live ctor seat)");
        assert!(rec.dtor, "{name} record dtor presence bool is true (ground-live dtor seat)");
    }

    // ---- (c2) typed carrier faces: ctor/dtor seats are Some(<svc>_ctor/dtor) ----
    let dns_seat = DNS_INSPECT_API.ctor.unwrap();
    let expected_dns_ctor: InspectNew = dns_ctor;
    assert!(
        dns_seat as usize == expected_dns_ctor as usize,
        "DNS_INSPECT_API.ctor == dns_ctor (dns.cc:1405)"
    );
    let dns_dseat = DNS_INSPECT_API.dtor.unwrap();
    let expected_dns_dtor: InspectDelFunc = dns_dtor;
    assert!(
        dns_dseat as usize == expected_dns_dtor as usize,
        "DNS_INSPECT_API.dtor == dns_dtor (dns.cc:1406)"
    );

    let http_seat = HTTP_INSPECT_API.ctor.unwrap();
    let expected_http_ctor: InspectNew = http_ctor;
    assert!(
        http_seat as usize == expected_http_ctor as usize,
        "HTTP_INSPECT_API.ctor == http_ctor (http_api.cc:78)"
    );
    let http_dseat = HTTP_INSPECT_API.dtor.unwrap();
    let expected_http_dtor: InspectDelFunc = http_dtor;
    assert!(
        http_dseat as usize == expected_http_dtor as usize,
        "HTTP_INSPECT_API.dtor == http_dtor (http_api.cc:79)"
    );

    let http2_seat = HTTP2_INSPECT_API.ctor.unwrap();
    let expected_http2_ctor: InspectNew = http2_ctor;
    assert!(
        http2_seat as usize == expected_http2_ctor as usize,
        "HTTP2_INSPECT_API.ctor == http2_ctor (http2_api.cc:73)"
    );
    let http2_dseat = HTTP2_INSPECT_API.dtor.unwrap();
    let expected_http2_dtor: InspectDelFunc = http2_dtor;
    assert!(
        http2_dseat as usize == expected_http2_dtor as usize,
        "HTTP2_INSPECT_API.dtor == http2_dtor (http2_api.cc:74)"
    );

    let sip_seat = SIP_INSPECT_API.ctor.unwrap();
    let expected_sip_ctor: InspectNew = sip_ctor;
    assert!(
        sip_seat as usize == expected_sip_ctor as usize,
        "SIP_INSPECT_API.ctor == sip_ctor (sip.cc:347)"
    );
    let sip_dseat = SIP_INSPECT_API.dtor.unwrap();
    let expected_sip_dtor: InspectDelFunc = sip_dtor;
    assert!(
        sip_dseat as usize == expected_sip_dtor as usize,
        "SIP_INSPECT_API.dtor == sip_dtor (sip.cc:348)"
    );

    let socks_seat = SOCKS_INSPECT_API.ctor.unwrap();
    let expected_socks_ctor: InspectNew = socks_ctor;
    assert!(
        socks_seat as usize == expected_socks_ctor as usize,
        "SOCKS_INSPECT_API.ctor == socks_ctor (socks.cc:1689)"
    );
    let socks_dseat = SOCKS_INSPECT_API.dtor.unwrap();
    let expected_socks_dtor: InspectDelFunc = socks_dtor;
    assert!(
        socks_dseat as usize == expected_socks_dtor as usize,
        "SOCKS_INSPECT_API.dtor == socks_dtor (socks.cc:1690)"
    );

    // ---- (c3) standalone seat consts pin the same fn identity ----
    let seat_dns_ctor: InspectNew = DNS_CTOR_SEAT;
    assert!(seat_dns_ctor as usize == expected_dns_ctor as usize, "DNS_CTOR_SEAT == dns_ctor");
    let seat_dns_dtor: InspectDelFunc = DNS_DTOR_SEAT;
    assert!(seat_dns_dtor as usize == expected_dns_dtor as usize, "DNS_DTOR_SEAT == dns_dtor");
    let seat_http_ctor: InspectNew = HTTP_CTOR_SEAT;
    assert!(seat_http_ctor as usize == expected_http_ctor as usize, "HTTP_CTOR_SEAT == http_ctor");
    let seat_http_dtor: InspectDelFunc = HTTP_DTOR_SEAT;
    assert!(seat_http_dtor as usize == expected_http_dtor as usize, "HTTP_DTOR_SEAT == http_dtor");
    let seat_http2_ctor: InspectNew = HTTP2_CTOR_SEAT;
    assert!(seat_http2_ctor as usize == expected_http2_ctor as usize, "HTTP2_CTOR_SEAT == http2_ctor");
    let seat_http2_dtor: InspectDelFunc = HTTP2_DTOR_SEAT;
    assert!(seat_http2_dtor as usize == expected_http2_dtor as usize, "HTTP2_DTOR_SEAT == http2_dtor");
    let seat_sip_ctor: InspectNew = SIP_CTOR_SEAT;
    assert!(seat_sip_ctor as usize == expected_sip_ctor as usize, "SIP_CTOR_SEAT == sip_ctor");
    let seat_sip_dtor: InspectDelFunc = SIP_DTOR_SEAT;
    assert!(seat_sip_dtor as usize == expected_sip_dtor as usize, "SIP_DTOR_SEAT == sip_dtor");
    let seat_socks_ctor: InspectNew = SOCKS_CTOR_SEAT;
    assert!(seat_socks_ctor as usize == expected_socks_ctor as usize, "SOCKS_CTOR_SEAT == socks_ctor");
    let seat_socks_dtor: InspectDelFunc = SOCKS_DTOR_SEAT;
    assert!(seat_socks_dtor as usize == expected_socks_dtor as usize, "SOCKS_DTOR_SEAT == socks_dtor");

    // ---- (c4) the typed carrier faces are IT_SERVICE with the ground
    //      proto_bits (the record pins, re-read off the typed face) ----
    use snort3::framework::decode_data::{PROTO_BIT__ANY_PDU, PROTO_BIT__PDU, PROTO_BIT__UDP};
    use snort3::framework::inspector::InspectorType;
    assert_eq!(DNS_INSPECT_API.inspector_type, InspectorType::Service); // dns.cc:1397
    assert_eq!(DNS_INSPECT_API.proto_bits, PROTO_BIT__ANY_PDU); // dns.cc:1398
    assert_eq!(HTTP_INSPECT_API.inspector_type, InspectorType::Service); // http_api.cc:70
    assert_eq!(HTTP_INSPECT_API.proto_bits, PROTO_BIT__PDU); // http_api.cc:71
    assert_eq!(HTTP2_INSPECT_API.inspector_type, InspectorType::Service); // http2_api.cc:65
    assert_eq!(HTTP2_INSPECT_API.proto_bits, PROTO_BIT__PDU); // http2_api.cc:66
    assert_eq!(SIP_INSPECT_API.inspector_type, InspectorType::Service); // sip.cc:339
    assert_eq!(
        SIP_INSPECT_API.proto_bits,
        PROTO_BIT__UDP | PROTO_BIT__PDU
    ); // sip.cc:340
    assert_eq!(SOCKS_INSPECT_API.inspector_type, InspectorType::Service); // socks.cc:1681
    assert_eq!(SOCKS_INSPECT_API.proto_bits, PROTO_BIT__ANY_PDU); // socks.cc:1682

    // The typed carrier faces are `Copy` const values placed on the caller's
    // stack (the FILE_INSPECT_API file_inspect.rs:626-:629 precedent — raw-
    // pointer seats are not Sync, so NOT a `static`); reading them is safe.
    let _: InspectApi = DNS_INSPECT_API;
    let _: InspectApi = HTTP_INSPECT_API;
    let _: InspectApi = HTTP2_INSPECT_API;
    let _: InspectApi = SIP_INSPECT_API;
    let _: InspectApi = SOCKS_INSPECT_API;
}