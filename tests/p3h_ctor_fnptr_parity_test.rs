// P3h twin test — the typed ctor fn-ptr seat (InspectNew) + the
// PHInstance-ctor-shaped consumer.
//
// Ground identity pins (inspector.h md5 df586e2ad090ab1bee96e7efdce26508
// 289 L; inspector_manager.cc PHInstance ctor :736-:758) are pinned by the
// inspector_parity / registration parity tests; NOT duplicated here.
//
// Proves, per the P3h deliverable:
//   (a) the typed ctor seat (framework InspectApi.ctor, inspector.rs:490,
//       h :276 `InspectNew ctor;`) is a TYPED `Option<InspectNew>` and is
//       FILLED for the file inspector (Some(file_ctor), h :258).
//   (b) the PHInstance-shaped consumer (ph_instance_construct) CALLS the
//       typed ctor and drives the P3g mutators in GROUND order
//       (cc:743-:755): ctor -> set_api -> add_global_ref -> set_service ->
//       set_alias_name.
//   (c) the presence-bool registration is UNCHANGED — all six inspector
//       records (file/dns/socks/sip/http/http2) still carry ctor: true.

use snort3::file_api::file_inspect::{
    FILE_CTOR_SEAT, FILE_INSPECT_API, SIN_FILE_FLOW, file_ctor,
};
use snort3::framework::inspector::{InspectApi, Inspector, InspectorType};
use snort3::managers::inspector_manager::ph_instance_construct;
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
/// P3g mutators in ground order (cc:743-:755).
#[test]
fn consumer_calls_ctor_and_drives_mutators_in_ground_order() {
    // Build a concrete InspectApi carrier (the file seat), then hand its
    // address to the consumer exactly as ground hands `icon->api`.
    let api = FILE_INSPECT_API;

    // cc:743-:755 — drive the ctor body through the consumer. service_id
    // stands in for cc:752 `sc->proto_ref->add(service)` (unported lookup);
    // a NON-zero id proves the set_service leg fired (the default is 0).
    let built = ph_instance_construct(&api, std::ptr::null_mut(), Some("file"), 42);
    let ins = built.expect("consumer returns the built inspector");

    // cc:748 — pi->set_api(icon->api): the instance's api seat == the api
    // pointer handed in (the same ground `icon->api`).
    assert!(
        std::ptr::eq(ins.get_api(), &api),
        "cc:748 set_api(icon->api) — the api seat == the pointer handed in"
    );
    // cc:749 — pi->add_global_ref(): ref_count[0] incremented from 0 to 1.
    assert_eq!(
        ins.get_ref(0),
        1,
        "cc:749 add_global_ref -> ref_count[0] == 1"
    );
    // cc:751-:752 — the file record's service seat is non-null (cc:164
    // "file"), so set_service fires with the supplied id (42 here; the
    // default seat is 0, so this asserts the leg FIRED).
    assert_eq!(
        ins.get_service(),
        42,
        "cc:751-:752 set_service fired (file service seat non-null)"
    );
    // cc:754-:755 — pi->set_alias_name(s) with s = alias.
    assert_eq!(
        ins.get_alias_name(),
        "file",
        "cc:755 set_alias_name(s), s = the alias"
    );
    // cc:743 — the ctor actually allocated an Inspector base (the object
    // exists + is driveable): get_api returns the pointer we set via
    // set_api. The consumer stored the local `api` address; compare the
    // pointer identity of the seat value the consumer received.
    // (The ground cc:748 set_api(icon->api); here the consumer set it to
    // the address of THIS local `api`, which is what we passed.)
    // Sanity: a null ctor seat yields None (cc:745-:746 null arm mirror).
    let mut null_ctor_api = FILE_INSPECT_API;
    null_ctor_api.ctor = None;
    assert!(
        ph_instance_construct(&null_ctor_api, std::ptr::null_mut(), None, 0).is_none(),
        "cc:745-:746 — a null ctor seat produces no instance"
    );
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
    let built = ph_instance_construct(&api, std::ptr::null_mut(), None, 99);
    let ins = built.expect("ctor still fires with a null service seat");
    // cc:754-:755 — None alias + null get_name -> alias_name stays default.
    assert_eq!(
        ins.get_alias_name(),
        "",
        "cc:754 — None alias leaves the default alias_name"
    );
    // cc:751 — null service seat -> set_service NOT called -> id stays 0.
    assert_eq!(
        ins.get_service(),
        0,
        "cc:751-:752 — null service seat skips set_service (id stays 0)"
    );
    // cc:749 still fires.
    assert_eq!(ins.get_ref(0), 1, "cc:749 add_global_ref still fires");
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
    assert!(api.dtor.is_null());
    assert!(api.ssn.is_null());
    assert!(api.reset.is_null());
}