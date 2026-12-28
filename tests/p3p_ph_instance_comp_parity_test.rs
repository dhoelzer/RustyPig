// P3p twin test — the PHInstance static comparator `comp` (ground
// inspector_manager.cc cc:716-718) + the InspectorType Ord derive that
// backs it.
//
// GROUND (verbatim, cc:715-718):
// ```
// // cppcheck-suppress unusedFunction ; entry point retained for external,
// // conditional, or test use
// static bool comp(const PHInstance* a, const PHInstance* b)
// { return ( a->get_type() < b->get_type() ); }
// ```
//
// REFUTATION OF THE P3p BRIEF: the brief's scope quoted the ground as
// `a->get_iid() < b->get_iid()` at cc:712-714. Measured ground wins:
// (1) cc:712-714 are the TAIL of get_handler(), not comp; comp's body is
// cc:718 and it compares `get_type()`; (2) `get_iid` does not exist
// anywhere in the ground tree (grep of src/ returns NONE); (3) the iid
// field (cc:703) is public and read directly in the ground — there is no
// accessor face to port. The port therefore lands comp on get_type() and
// does NOT land a get_iid() face (there is nothing to mirror).
//
// Proves:
//   (a) comp returns true when a->get_type() < b->get_type()
//       (Passive=0 < Stream=2).
//   (b) comp returns false when a->get_type() >= b->get_type()
//       (both the strictly-greater case and the equal case).
//   (c) the face is STATIC — `PHInstance::comp(&a, &b)` is called with no
//       receiver, mirroring the ground's `static bool comp(...)`.
//   (d) the InspectorType ordering used by comp matches the ground's
//       enumerator order (Passive < Packet < Stream < ... < Max).

use snort3::file_api::file_inspect::FILE_INSPECT_API;
use snort3::framework::inspector::{InspectApi, InspectorType};
use snort3::managers::inspector_manager::{InspectorManager, InspectorVector, PHInstance, ph_instance_construct};

/// Build a carrier api on the P3i file carrier with an overridden type tag.
/// The P3i test nulled the service seat for orthogonality (P3i test:33-41);
/// same here. `itype` is what the cc:748 `set_api` seat will carry, so
/// get_type() (cc:719-720) reads it back.
fn carrier_api_with_type(itype: InspectorType) -> InspectApi {
    let mut api = FILE_INSPECT_API;
    api.service = std::ptr::null();
    assert!(api.ctor.is_some());
    api.inspector_type = itype;
    api
}

/// Park a fresh InspectorVector in the curr_iv seat (same helper shape as
/// the P3i twin test).
fn seat_iv() {
    assert!(
        InspectorManager::curr_iv().is_null(),
        "fresh test thread starts with a null curr_iv seat"
    );
    // SAFETY: fresh heap InspectorVector, ownership parked in the thread
    // seat (same shape as tests/p3i_phinstance_phvector_parity_test.rs:50).
    let iv = Box::into_raw(Box::new(InspectorVector::new()));
    InspectorManager::set_curr_iv(iv);
}

/// Construct a PHInstance on the seat with the given api + alias.
/// CITED-DEV (P3p test): the ground's ctor stores `icon->api` (a long-lived
/// pointer) into the Inspector (cc:748 `pi->set_api(icon->api)`); the test
/// api must outlive the Inspector, so leak it here (the P3i twin test
/// achieves the same by holding `api` in the test frame; leaking is the
/// simpler lifetime guarantee — the ground never frees these apis either).
fn build(alias: &str, itype: InspectorType) -> PHInstance {
    let api = carrier_api_with_type(itype);
    // SAFETY (test-local): Box::leak transfers ownership to a leaked
    // &'static mut; we immediately cast to *const to match the ground's
    // `const InspectApi*` (h :276). The leak is test-local and mirrors
    // the P3i twin test's `api` frame-lifetime strategy (P3i test:33-41,
    // ph_instance_construct reads &api for the duration of the ctor).
    let api: *const InspectApi = Box::leak(Box::new(api));
    ph_instance_construct(
        api,
        std::ptr::null_mut(),
        Some(alias),
        0,
        std::ptr::null(),
        std::ptr::null(),
    )
    .expect("ctor fires on a live seat")
}

fn teardown() {
    // SAFETY: the seat holds the one InspectorVector parked by seat_iv().
    unsafe { drop(Box::from_raw(InspectorManager::curr_iv())) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

/// (a) + (c): comp returns true when a's type < b's type; the face is a
/// static associated fn (no receiver — the call shape IS the assertion).
#[test]
fn comp_true_when_a_type_lt_b_type() {
    seat_iv();
    let a = build("file_passive", InspectorType::Passive);
    let b = build("file_stream", InspectorType::Stream);

    // (c) static face: no `self`, no receiver — ground `static bool comp`.
    assert!(
        PHInstance::comp(&a, &b),
        "(a) Passive(0) < Stream(2) -> comp true (cc:718)"
    );

    teardown();
}

/// (b): comp returns false when a's type >= b's type — both the strictly
/// greater case and the equal case (the ground `<` is strict).
#[test]
fn comp_false_when_a_type_ge_b_type() {
    seat_iv();
    let a = build("file_stream", InspectorType::Stream);
    let b = build("file_passive", InspectorType::Passive);
    let b2 = build("file_stream2", InspectorType::Stream);

    // Strictly greater: Stream(2) < Passive(0) is false.
    assert!(
        !PHInstance::comp(&a, &b),
        "(b) Stream(2) < Passive(0) false -> comp false (cc:718)"
    );
    // Equal: `<` is strict, equal types -> false.
    assert!(
        !PHInstance::comp(&a, &b2),
        "(b) equal types -> strict < false (cc:718)"
    );

    teardown();
}

/// (d): the Ord ordering the derive now carries matches the ground's
/// enumerator order exactly (cc ordinals: Passive=0 ... Max=8), so the
/// `<` inside comp ranks types the way the C enum comparison does.
#[test]
fn inspector_type_ord_matches_ground_ordinal_order() {
    // Seat the iv so the build() calls inside the comp_fn check below
    // (which drives ph_instance_construct) have a live seat.
    seat_iv();

    assert!(
        InspectorType::Passive < InspectorType::Packet
            && InspectorType::Packet < InspectorType::Stream
            && InspectorType::Stream < InspectorType::Network
            && InspectorType::Network < InspectorType::Service
            && InspectorType::Service < InspectorType::Control
            && InspectorType::Control < InspectorType::Probe
            && InspectorType::Probe < InspectorType::ProbeFirst
            && InspectorType::ProbeFirst < InspectorType::Max,
        "(d) derive(Ord) on the #[repr(u32)] enum ranks by ordinal (h :247-:255)"
    );
    // The comparator's operand face agrees with the raw ordinal.
    let a = build("x_passive", InspectorType::Passive);
    let b = build("x_stream", InspectorType::Stream);
    let comp_fn: fn(&PHInstance, &PHInstance) -> bool = PHInstance::comp;
    assert!(
        comp_fn(&a, &b),
        "(c) comp IS the get_type() comparison, as a static fn pointer"
    );

    teardown();
}
