// P3r twin test — the payload subtype binding: the landed `Inspector` base
// carries a `payload: *mut c_void` subtype seat (framework/inspector.rs —
// CITED-DEV: the port has no Deref/subtype seat, and a tagged union/enum
// would break the opaque `*mut Inspector` pointer the C integration
// expects); the service ctors allocate their real payload structs and bind
// them into the seat; the dtors recover and free them exactly once.
//
// Proves, per the P3r deliverable:
//   (a) each ctor's Inspector has a NON-NULL payload seat for the four
//       landed payloads (dns `Dns` / http `HttpInspect` / http2
//       `Http2Inspect` / socks `Socks`), and a NULL seat where the brief
//       measured no faithful payload to bind (sip — no landed `Sip`
//       inspector struct; file — file_ctor allocates the base today and the
//       `FileInspect` steal ctor needs the unported FileIdModule row);
//   (b) each dtor runs without panic on a ctor-produced pin (the ground
//       `delete p` mirror: subtype dtor then base dtor, exactly once);
//   (c) the payload seat is correctly typed (`*mut c_void` — a compile-time
//       type pin below) and the dns seat casts back to the live `Dns`
//       payload (runtime type witness: `config` null, the value
//       `Dns::new` produces, dns.rs:307-:311);
//   (d) the seat discipline: default null (Inspector::new), and
//       take_payload() recovers the pointer exactly once (second take is
//       null — no double-free path).
//
// REFUTATION pinned here (measurement over brief): the brief's socks
// payload `SocksCurse` (socks_curse.rs:3) does NOT exist (0 grep hits);
// the landed socks payload is `Socks` (socks.rs:3, `Socks::new()`), as the
// socks_api.rs P3q CITED-DEV pin already said.

use snort3::file_api::file_inspect::{file_ctor, file_dtor};
use snort3::framework::inspector::Inspector;
use snort3::service_inspectors::dns::dns::Dns;
use snort3::service_inspectors::dns::dns_api::{dns_ctor, dns_dtor};
use snort3::service_inspectors::http2_inspect::http2_api::{http2_ctor, http2_dtor};
use snort3::service_inspectors::http_inspect::http_api::{http_ctor, http_dtor};
use snort3::service_inspectors::sip::sip_api::{sip_ctor, sip_dtor};
use snort3::service_inspectors::socks::socks_api::{socks_ctor, socks_dtor};

/// (a)+(c) The four landed-payload ctors bind a non-null, correctly typed
/// seat; sip and file leave the seat null (measured — no faithful payload).
#[test]
fn ctor_payload_seats_bound() {
    // SAFETY: each ctor allocates a fresh uniquely-owned heap Inspector via
    // Box::into_raw and never dereferences the (null) Module handle; the
    // returned pointer is live and uniquely owned by this test until the
    // matching dtor call below.
    let dns = unsafe { dns_ctor(std::ptr::null_mut()) };
    let http = unsafe { http_ctor(std::ptr::null_mut()) };
    let http2 = unsafe { http2_ctor(std::ptr::null_mut()) };
    let socks = unsafe { socks_ctor(std::ptr::null_mut()) };
    let sip = unsafe { sip_ctor(std::ptr::null_mut()) };
    let file = unsafe { file_ctor(std::ptr::null_mut()) };
    assert!(!dns.is_null() && !http.is_null() && !http2.is_null() && !socks.is_null());
    assert!(!sip.is_null() && !file.is_null());

    // SAFETY: each pin is a live uniquely-owned heap Inspector; the
    // non-destructive payload() read borrows it for the duration of the
    // call only.
    unsafe {
        // (c) compile-time type pin: the seat reads as `*mut c_void`.
        let dns_seat: *mut std::os::raw::c_void = (*dns).payload();
        let http_seat: *mut std::os::raw::c_void = (*http).payload();
        let http2_seat: *mut std::os::raw::c_void = (*http2).payload();
        let socks_seat: *mut std::os::raw::c_void = (*socks).payload();
        let sip_seat: *mut std::os::raw::c_void = (*sip).payload();
        let file_seat: *mut std::os::raw::c_void = (*file).payload();

        // (a) four landed payloads bound; sip/file seats null by design.
        assert!(!dns_seat.is_null(), "dns payload seat non-null (Dns bound)");
        assert!(!http_seat.is_null(), "http payload seat non-null (HttpInspect bound)");
        assert!(!http2_seat.is_null(), "http2 payload seat non-null (Http2Inspect bound)");
        assert!(!socks_seat.is_null(), "socks payload seat non-null (Socks bound)");
        assert!(sip_seat.is_null(), "sip payload seat null (no landed Sip inspector struct)");
        assert!(file_seat.is_null(), "file payload seat null (FileInspect binding = DEV-029)");

        // (c) runtime type witness: the dns seat casts back to the live
        // Dns payload with the exact value Dns::new produces (dns.rs:307-:311).
        let d = &*(dns_seat as *const Dns);
        assert!(d.config.is_null(), "Dns payload config is null (Dns::new shape)");
    }

    // (b) each dtor runs without panic (a dtor panic / double-free would
    // abort the test). SAFETY: each pin is recovered exactly once by its
    // matching dtor (the ground `delete p` mirror: the dtor takes the
    // payload seat, frees it, then drops the base).
    unsafe {
        dns_dtor(dns);
        http_dtor(http);
        http2_dtor(http2);
        socks_dtor(socks);
        sip_dtor(sip);
        file_dtor(file);
    }
}

/// (d) The seat discipline on the landed base: Inspector::new() defaults
/// the seat to null, set_payload() binds, take_payload() recovers exactly
/// once (a second take is null — no double-free path).
#[test]
fn payload_seat_default_null_and_take_once() {
    let mut insp = Inspector::new();
    assert!(insp.payload().is_null(), "Inspector::new() payload seat defaults null");

    // SAFETY: the pointer below is a live Box-allocated HttpInspect owned
    // by this test; take_payload() hands ownership back exactly once, and
    // the Box::from_raw recovery below drops it exactly once (ZST payload —
    // the Box handles zero-size allocations per std).
    let seat = unsafe {
        Box::into_raw(Box::new(snort3::service_inspectors::http_inspect::http_inspect::HttpInspect::new()))
            as *mut std::os::raw::c_void
    };
    insp.set_payload(seat);
    assert!(!insp.payload().is_null(), "set_payload() binds the seat (non-destructive read)");
    let taken = insp.take_payload();
    assert_eq!(taken, seat, "take_payload() returns the bound pointer");
    assert!(insp.payload().is_null(), "take_payload() nulls the seat");
    assert!(insp.take_payload().is_null(), "second take_payload() is null (no double-free)");
    drop(unsafe { Box::from_raw(seat as *mut snort3::service_inspectors::http_inspect::http_inspect::HttpInspect) });
}

/// (b) The sip/file dtors run without panic on null-seat pins (the seat is
/// null, so the dtor's payload branch is a no-op and only the base drops).
#[test]
fn null_seat_dtor_no_panic() {
    // SAFETY: ctor-produced live pins with null payload seats; each dtor
    // recovers its Box exactly once (the null-seat arm skips the payload
    // free and drops the base only).
    let sip = unsafe { sip_ctor(std::ptr::null_mut()) };
    let file = unsafe { file_ctor(std::ptr::null_mut()) };
    unsafe {
        sip_dtor(sip);
        file_dtor(file);
    }
}