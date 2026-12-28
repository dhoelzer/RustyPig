// P3h twin test — the typed ctor fn-ptr seat (InspectNew) + the
// PHInstance-ctor-shaped consumer.
//
// Ground identity pins (inspector.h md5 df586e2ad090ab1bee96e7efdce26508
// 289 L; inspector_manager.cc PHInstance ctor :736-:758) are pinned by the
// inspector_parity / registration parity tests; NOT duplicated here.
//
// P3i update: ph_instance_construct now lands the FULL ground ctor (cc:756
// `iid = curr_iv->add(np, ip, s, pi)` included) and returns Option<PHInstance>
// instead of Option<Inspector>. The mutator legs (b) are re-proved through
// PHInstance::get_handler() (the cc:707-710 face reading the iv pin seat).
//
// Proves, per the P3h deliverable:
//   (a) the typed ctor seat (framework InspectApi.ctor, inspector.rs:490,
//       h :276 `InspectNew ctor;`) is a TYPED `Option<InspectNew>` and is
//       FILLED for the file inspector (Some(file_ctor), h :258).
//   (b) the PHInstance-shaped consumer (ph_instance_construct) CALLS the
//       typed ctor and drives the P3g mutators in GROUND order
//       (cc:743-:755): ctor -> set_api -> add_global_ref -> set_service ->
//       set_alias_name, then registers into curr_iv (cc:756, P3i arm).
//   (c) the presence-bool registration is UNCHANGED — all six inspector
//       records (file/dns/socks/sip/http/http2) still carry ctor: true.

use snort3::file_api::file_inspect::{
    FILE_CTOR_SEAT, FILE_INSPECT_API, SIN_FILE_FLOW, file_ctor,
};
use snort3::framework::inspector::{InspectApi, Inspector, InspectorType};
use snort3::managers::inspector_manager::{
    InspectorManager, InspectorVector, ph_instance_construct,
};
use snort3::service_inspectors::dns::dns_api::DNS_API;
use snort3::service_inspectors::http2_inspect::http2_api::HTTP2_API;
use snort3::service_inspectors::http_inspect::http_api::HTTP_API;
use snort3::service_inspectors::sip::sip_api::SIP_API;
use snort3::service_inspectors::socks::socks_api::SOCKS_API;

/// (a) The typed ctor seat is filled for the file inspector.
/// h :258 `typedef Inspector* (* InspectNew)(Module*);` / h :276
/// `InspectNew ctor;`. The seat type is `Option<InspectNew>` and the file
/// record rides `Some(file_ctor)` (cc:169 file_ctor, cc:136-:140).
#[test]
fn typed_ctor_seat_is_filled_for_file() {
    // The seat value is a real InspectNew fn-ptr type, not a KD opaque
    // handle: reading the seat yields Some(fn).
    let seat = FILE_INSPECT_API.ctor;
    assert!(
        seat.is_some(),
        "FILE_INSPECT_API.ctor is Some (cc:169 file_ctor) — typed seat FILLED"
    );
    // The seat IS file_ctor (h :258 InspectNew twin, cc:136-:140).
    let ctor = seat.unwrap();
    // fn-item -> typed fn-ptr binding, then pointer comparison (the
    // fn_item_in_casts lint forbids casting the fn item directly).
    let expected: snort3::framework::inspector::InspectNew = file_ctor;
    assert!(
        ctor as usize == expected as usize,
        "the seat fn == file_ctor (cc:136-:140)"
    );
    // The standalone seat const pins the same identity.
    let seat_const: snort3::framework::inspector::InspectNew = FILE_CTOR_SEAT;
    assert!(
        seat_const as usize == expected as usize,
        "FILE_CTOR_SEAT == file_ctor"
    );
    // The seat type is exactly InspectNew (a fn-ptr), asserted by the
    // assignment below compiling: Option<InspectNew> == Option<unsafe
    // extern "C" fn(*mut c_void) -> *mut Inspector>.
    let _as_type: Option<
        unsafe extern "C" fn(*mut std::os::raw::c_void) -> *mut Inspector,
    > = seat;
}

/// (b) The PHInstance-shaped consumer calls the typed ctor and drives the
/// P3g mutators in ground order (cc:743-:755), then registers into curr_iv
/// (cc:756, P3i arm). Each mutator leg is re-read through the PHInstance
/// handler face (cc:707-710 get_handler -> iv get_pin -> Inspector).
#[test]
fn consumer_calls_ctor_and_drives_mutators_in_ground_order() {
    // Build a concrete InspectApi carrier (the file seat), then hand its
    // address to the consumer exactly as ground hands `icon->api`.
    let api = FILE_INSPECT_API;

    // cc:756 arm — the consumer needs a live curr_iv seat (ground UBs on a
    // null seat at cc:756; the port bails None before building).
    // SAFETY: fresh heap InspectorVector, ownership parked in the seat
    // (same shape as tests/inspector_manager_get_inspector_parity_test.rs:247).
    let iv = InspectorManager::curr_iv();
    assert!(iv.is_null(), "test thread starts with a null curr_iv seat");
    let iv = Box::into_raw(Box::new(InspectorVector::new()));
    InspectorManager::set_curr_iv(iv);

    // cc:743-:756 — drive the ctor body through the consumer. service_id
    // stands in for cc:752 `sc->proto_ref->add(service)` (unported lookup);
    // a NON-zero id proves the set_service leg fired (the default is 0).
    let built = ph_instance_construct(
        &api,
        std::ptr::null_mut(),
        Some("file"),
        42,
        std::ptr::null(),
        std::ptr::null(),
    );
    let ph = built.expect("consumer returns the PHInstance");

    // cc:756 — iid is the index the iv add() returned (first add -> 0,
    // cc:373 `iv.size() - 1`).
    assert_eq!(ph.iid, 0, "cc:756/iid = curr_iv->add(...) returned index");

    // SAFETY: ph.iid indexes the live seat iv (asserted populated below);
    // get_handler is the ground cc:707-710 face (field copy, no ownership).
    let ins = ph.get_handler();
    assert!(!ins.is_null(), "cc:708 get_handler reads the iv pin");

    // cc:748 — pi->set_api(icon->api): the instance's api seat == the api
    // pointer handed in (the same ground `icon->api`).
    // SAFETY: `ins` is the live pinned Inspector (ph.iid -> iv pin, written
    // once by the consumer's Box::into_raw at cc:756); reads below borrow it.
    assert!(
        std::ptr::eq(unsafe { (*ins).get_api() }, &api),
        "cc:748 set_api(icon->api) — the api seat == the pointer handed in"
    );
    // cc:749 — pi->add_global_ref(): ref_count[0] incremented from 0 to 1.
    assert_eq!(
        unsafe { (*ins).get_ref(0) },
        1,
        "cc:749 add_global_ref -> ref_count[0] == 1"
    );
    // cc:751-:752 — the file record's service seat is non-null (cc:164
    // \"file\"), so set_service fires with the supplied id (42 here; the
    // default seat is 0, so this asserts the leg FIRED).
    assert_eq!(
        unsafe { (*ins).get_service() },
        42,
        "cc:751-:752 set_service fired (file service seat non-null)"
    );
    // cc:754-:755 — pi->set_alias_name(s) with s = alias.
    assert_eq!(
        unsafe { (*ins).get_alias_name() },
        "file",
        "cc:755 set_alias_name(s), s = the alias"
    );

    // cc:745-:746 — a null ctor seat yields None (null arm mirror). The
    // null-ctor check precedes the iv seat read, so the seat state is
    // irrelevant on that path.
    let mut null_ctor_api = FILE_INSPECT_API;
    null_ctor_api.ctor = None;
    assert!(
        ph_instance_construct(
            &null_ctor_api,
            std::ptr::null_mut(),
            None,
            0,
            std::ptr::null(),
            std::ptr::null(),
        )
        .is_none(),
        "cc:745-:746 — a null ctor seat produces no instance"
    );

    // Cleanup (test-only; the ground frees these in the Manager teardown
    // faces — DOCUMENT-DEFERRED, module header): drop the iv box. The
    // pinned Inspector was intentionally leaked by cc:756 (ground ctor
    // never frees it either); freeing lives with the teardown unit.
    unsafe { drop(Box::from_raw(iv)) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

/// (b, order) The alias-fallback arm: a None alias leaves the alias_name at
/// its std::string default (empty) — the safe mirror of cc:754
/// `alias ? alias : pi->get_name()` where the port get_name() is a null
/// placeholder (inspector.rs:336). Also proves set_service does NOT fire
/// when the service seat is null (cc:751 guard).
#[test]
fn consumer_alias_fallback_and_null_service_guard() {
    let mut api = FILE_INSPECT_API;
    // Null the service seat -> cc:751-:752 guard must skip set_service.
    api.service = std::ptr::null();

    // cc:756 arm needs a live seat (see sibling test).
    // SAFETY: fresh heap InspectorVector parked in the seat (house
    // test precedent, inspector_manager_get_inspector_parity_test.rs:247).
    let iv = Box::into_raw(Box::new(InspectorVector::new()));
    InspectorManager::set_curr_iv(iv);

    let built = ph_instance_construct(
        &api,
        std::ptr::null_mut(),
        None,
        99,
        std::ptr::null(),
        std::ptr::null(),
    );
    let ph = built.expect("ctor still fires with a null service seat");

    // SAFETY: ph.iid indexes the live seat iv; get_handler is the cc:708
    // field-copy face (no ownership transfer).
    let ins = ph.get_handler();
    assert!(!ins.is_null(), "cc:708 handler live");
    // cc:754-:755 — None alias -> alias_name stays default (empty).
    assert_eq!(
        unsafe { (*ins).get_alias_name() },
        "",
        "cc:754 — None alias leaves the default alias_name"
    );
    // cc:751 — null service seat -> set_service NOT called -> id stays 0.
    assert_eq!(
        unsafe { (*ins).get_service() },
        0,
        "cc:751-:752 — null service seat skips set_service (id stays 0)"
    );
    // cc:749 still fires.
    assert_eq!(
        unsafe { (*ins).get_ref(0) },
        1,
        "cc:749 add_global_ref still fires"
    );

    unsafe { drop(Box::from_raw(iv)) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

/// (c) The presence-bool registration is UNCHANGED — all six inspector
/// records still register with ctor: true (the V7_api presence pins). The
/// typed seat landed ALONGSIDE, not instead of, the loader-face bools.
#[test]
fn presence_bool_registration_unchanged_all_six_seats() {
    // The six registration seats (each carries `ctor: true` on its
    // InspectApiRecord). File rides SIN_FILE_FLOW directly; the other five
    // ride their *_API records.
    assert!(SIN_FILE_FLOW.ctor, "file record ctor presence bool UNCHANGED");
    assert!(DNS_API.ctor, "dns record ctor presence bool UNCHANGED");
    assert!(SOCKS_API.ctor, "socks record ctor presence bool UNCHANGED");
    assert!(SIP_API.ctor, "sip record ctor presence bool UNCHANGED");
    assert!(HTTP_API.ctor, "http record ctor presence bool UNCHANGED");
    assert!(HTTP2_API.ctor, "http2 record ctor presence bool UNCHANGED");

    // The framework InspectApi face type still exists with its opaque
    // companion slots untouched (only ctor is typed) — the seven non-ctor
    // fn slots remain *const c_void.
    let api: InspectApi = FILE_INSPECT_API;
    assert_eq!(api.inspector_type, InspectorType::Passive);
    assert!(api.ctor.is_some(), "typed ctor seat filled");
    // The opaque slots are unchanged KD handles (null in the file seat).
    assert!(api.pinit.is_null());
    // P3k: the dtor seat is now typed `Option<InspectDelFunc>` (h :259,
    // the file record's file_dtor, cc:170) — Some, not the null opaque.
    assert!(api.dtor.is_some(), "typed dtor seat filled (P3k, cc:170)");
    assert!(api.ssn.is_null());
    assert!(api.reset.is_null());

    // The cc:756 arm's null-seat guard: with no curr_iv, the consumer
    // bails BEFORE building (port deviation, documented in the fn docs —
    // ground would UB at cc:756).
    assert!(InspectorManager::curr_iv().is_null(), "null-seat precondition");
    let none = ph_instance_construct(
        &api,
        std::ptr::null_mut(),
        Some("file"),
        0,
        std::ptr::null(),
        std::ptr::null(),
    );
    assert!(none.is_none(), "null curr_iv seat -> None before building");
}