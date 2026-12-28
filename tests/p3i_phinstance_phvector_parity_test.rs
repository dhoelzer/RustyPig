// P3i twin test — the PHInstance struct (cc:701-:733) + the cc:756
// curr_iv->add arm of the PHInstance ctor + PHVector (cc:765-:790,
// add/add_control appid-first rule).
//
// Ground identity pins (inspector_manager.cc PHInstance cc:701-:733, ctor
// cc:736-:757, PHInstanceList cc:763, app_id cc:67, PHVector cc:765-:790)
// are quoted verbatim in the landing's doc comments; NOT duplicated here.
//
// Proves, per the P3i deliverable:
//   (a) the PHInstance ctor (ph_instance_construct) REGISTERS the built
//       Inspector into curr_iv (cc:756) and its `iid` is the index that
//       InspectorVector::add returned (cc:373 `iv.size() - 1`).
//   (b) the readers read back correctly: get_handler (cc:707-710),
//       get_api (cc:716-717), get_key (cc:722-723), is (cc:725-726).
//   (c) PHVector::add pushes (cc:772-775).
//   (d) PHVector::add_control puts appid first (cc:779-790): empty vec ->
//       append (both the appid and non-appid arms); non-empty vec ->
//       appid lands at vec[0] and the old head is preserved (cc:786-787).
//   (e) the cc:756 arm FIRES: iv.len() grew by one per construction and
//       iid tracks it (iid != 0 for the second slot).
//
// Each test runs on its own thread (default harness), so the thread-local
// curr_iv seat (cc:494) is per-test and cannot cross-contaminate.

use snort3::file_api::file_inspect::{FILE_INSPECT_API, file_ctor};
use snort3::framework::inspector::{InspectApi, Inspector, InspectorType};
use snort3::managers::inspector_manager::{
    APP_ID, InspectorManager, InspectorVector, PHInstance, PHInstanceList, PHVector,
    ph_instance_construct,
};

/// Build a file-ctor carrier api with an optional null service seat.
fn carrier_api() -> InspectApi {
    let mut api = FILE_INSPECT_API;
    // Null the service seat so cc:751-:752 never fires (keeps the legs
    // under test orthogonal to the service id).
    api.service = std::ptr::null();
    // The typed ctor seat is the P3h file producer (cc:743 `icon->api->ctor(mod)`).
    assert!(api.ctor.is_some());
    api
}

/// Park a fresh InspectorVector in the curr_iv seat; returns the raw
/// pointer so the test can inspect iv.len() (assertion (e)).
fn seat_iv() -> *mut InspectorVector {
    assert!(
        InspectorManager::curr_iv().is_null(),
        "fresh test thread starts with a null curr_iv seat"
    );
    // SAFETY: fresh heap InspectorVector, ownership parked in the thread
    // seat (same shape as tests/inspector_manager_get_inspector_parity_test.rs:247).
    let iv = Box::into_raw(Box::new(InspectorVector::new()));
    InspectorManager::set_curr_iv(iv);
    iv
}

/// Lift a PHInstance onto the heap so the tests hold `*mut PHInstance`
/// exactly like the ground `vector<PHInstance*>` / `new PHInstance` faces
/// (cc:763, cc:1300). The ground never frees these in the landed faces
/// either (Trash/purge_trash, cc:793+, is a later unit), so the leak is
/// ground-faithful and test-local.
fn lift(ph: PHInstance) -> *mut PHInstance {
    Box::leak(Box::new(ph))
}

/// (a) + (e): the ctor registers into curr_iv; iid is the returned index;
/// iv.len() grows one per construction; the second slot proves iid != 0.
#[test]
fn ctor_registers_into_curr_iv_and_iid_is_returned_index() {
    let iv = seat_iv();
    let api = carrier_api();

    // First construction -> iid 0 (cc:373 `iv.size() - 1`), iv.len() 1.
    let ph1 = ph_instance_construct(
        &api,
        std::ptr::null_mut(),
        Some("file"),
        0,
        std::ptr::null(),
        std::ptr::null(),
    )
    .expect("cc:743-:756 all legs live -> PHInstance");
    assert_eq!(ph1.iid, 0, "(a) iid == the index add() returned");

    // Second construction -> iid 1 (!= 0 sentinel), iv.len() 2.
    let ph2 = ph_instance_construct(
        &api,
        std::ptr::null_mut(),
        Some("file2"),
        0,
        std::ptr::null(),
        std::ptr::null(),
    )
    .expect("second construction registers too");
    assert_eq!(ph2.iid, 1, "(a)+(e) iid tracks the slot, != 0 sentinel");

    // (e) the cc:756 arm FIRED: iv.len() grew one per construction.
    // SAFETY: `iv` is the live seat vector (owned by the thread seat); all
    // mutations are done — the explicit reference is created once, read
    // through only (the implicit-autoref lint forbids `(*iv).iv[i]` chains).
    let ivr: &InspectorVector = unsafe { &*iv };
    assert_eq!(ivr.iv.len(), 2, "(e) cc:756 arm grew iv twice");

    // The iv slot carries the registered NAME (cc:756 passes `s` through
    // to InspectorVector::add, cc:370-374).
    assert_eq!(ivr.iv[0].name.as_str(), "file");
    assert_eq!(ivr.iv[1].name.as_str(), "file2");

    unsafe { drop(Box::from_raw(iv)) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

/// (b): get_handler/get_api/get_type/get_key/is read the registered
/// instance back correctly (cc:707-726).
#[test]
fn readers_read_back_the_registered_instance() {
    let iv = seat_iv();
    let api = carrier_api();
    let ph = lift(
        ph_instance_construct(
            &api,
            std::ptr::null_mut(),
            Some("file"),
            0,
            std::ptr::null(),
            std::ptr::null(),
        )
        .expect("ctor fires"),
    );

    // cc:707-710 get_handler: the iv pin is the Inspector the ctor built.
    let h = unsafe { (*ph).get_handler() };
    assert!(!h.is_null(), "(b) cc:708 get_handler non-null");
    // SAFETY: `h` is the live pinned Inspector (the cc:756 arm's
    // Box::into_raw, written once); all reads below borrow it.
    assert!(
        std::ptr::eq(unsafe { (*h).get_api() }, &api),
        "(b) cc:716-717 get_api walks to the api set at cc:748"
    );
    // cc:716-717 PHInstance::get_api is the same pointer the handler holds.
    assert!(
        std::ptr::eq(unsafe { (*ph).get_api() }, &api),
        "(b) get_api() == get_handler()->get_api()"
    );
    // cc:719-720 get_type reads the api's type tag (h :266).
    assert_eq!(
        unsafe { (*ph).get_type() },
        InspectorType::Passive,
        "(b) get_type() == api->type (file carrier is Passive)"
    );
    // cc:722-723 get_key == the alias set at cc:755.
    assert_eq!(
        unsafe { (*ph).get_key() },
        "file",
        "(b) get_key() == alias_name (cc:723)"
    );
    // cc:725-726 is(): strcmp mirror.
    assert!(unsafe { (*ph).is("file") }, "(b) is(alias) true (cc:726)");
    assert!(!unsafe { (*ph).is("appid") }, "(b) is(other) false");
    assert!(!unsafe { (*ph).is("File") }, "(b) is() is strcmp, not ci");
    assert_eq!(APP_ID, "appid", "cc:67 #define app_id \"appid\"");

    // The PHInstanceList typedef (cc:763) holds these pointers.
    let list: PHInstanceList = vec![ph, ph];
    assert_eq!(list.len(), 2);

    let _ = iv;
    unsafe { drop(Box::from_raw(InspectorManager::curr_iv())) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

/// (c): PHVector::add pushes in order (cc:772-775).
#[test]
fn phvector_add_pushes() {
    let iv = seat_iv();
    let api = carrier_api();
    let a = lift(
        ph_instance_construct(&api, std::ptr::null_mut(), Some("a"), 0, std::ptr::null(), std::ptr::null())
            .expect("a"),
    );
    let b = lift(
        ph_instance_construct(&api, std::ptr::null_mut(), Some("b"), 0, std::ptr::null(), std::ptr::null())
            .expect("b"),
    );

    let mut v = PHVector::new();
    assert!(v.vec.is_empty(), "cc:770 default-empty vec");
    v.add(a);
    v.add(b);
    assert_eq!(v.vec.len(), 2, "(c) cc:774 push_back grows the vec");
    // SAFETY: `a`/`b` are live caller-owned PHInstances (Box::leak above);
    // the pointer comparison never derefs.
    assert_eq!(v.vec[0], a, "(c) append order preserved");
    assert_eq!(v.vec[1], b, "(c) append order preserved");

    let _ = iv;
    unsafe { drop(Box::from_raw(InspectorManager::curr_iv())) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

/// (d): the add_control appid-first rule (cc:779-790). Ground comment
/// (cc:776-778): "for now we only require that appid run first among
/// controls."
#[test]
fn phvector_add_control_appid_first_rule() {
    let iv = seat_iv();
    let api = carrier_api();
    let ctl = |alias: &str| -> *mut PHInstance {
        lift(
            ph_instance_construct(
                &api,
                std::ptr::null_mut(),
                Some(alias),
                0,
                std::ptr::null(),
                std::ptr::null(),
            )
            .expect(alias),
        )
    };

    let mut v = PHVector::new();

    // Empty vec + non-appid -> plain append (cc:779-781 `vec.empty()` arm).
    let first = ctl("dce_ctl");
    v.add_control(first);
    assert_eq!(v.vec.len(), 1, "(d) empty vec -> append");
    assert_eq!(v.vec[0], first);

    // Empty vec + appid -> STILL plain append (cc:779 `vec.empty()` arm
    // short-circuits the or).
    let mut v2 = PHVector::new();
    let appid0 = ctl("appid");
    v2.add_control(appid0);
    assert_eq!(v2.vec.len(), 1, "(d) appid into empty vec -> append");
    assert_eq!(v2.vec[0], appid0);

    // Non-empty vec + non-appid -> plain append (no shuffle).
    let second = ctl("sip_ctl");
    v.add_control(second);
    assert_eq!(v.vec.len(), 2, "(d) non-appid appends, no shuffle");
    assert_eq!(v.vec[0], first);
    assert_eq!(v.vec[1], second);

    // Non-empty vec + appid -> the cc:786-787 shuffle: old head re-pushed
    // (kept at index 1), appid takes slot 0.
    let mut v3 = PHVector::new();
    let head = ctl("perf_monitor");
    v3.add(head);
    let appid = ctl("appid");
    v3.add_control(appid);
    // SAFETY: all pointers are live caller-owned PHInstances (Box::leak
    // above); comparisons never deref.
    assert_eq!(v3.vec.len(), 2, "(d) cc:786 keeps the old head");
    assert_eq!(v3.vec[0], appid, "(d) cc:787 appid lands at vec[0]");
    assert_eq!(v3.vec[1], head, "(d) cc:786 preserves the old head at [1]");

    let _ = iv;
    unsafe { drop(Box::from_raw(InspectorManager::curr_iv())) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

/// (d, guard): a null curr_iv seat makes the ctor bail BEFORE building
/// (port deviation from ground's cc:756 UB, documented in the fn docs) —
/// the appid-first machinery never runs against a dead seat.
#[test]
fn null_seat_guards_the_cc756_arm() {
    assert!(InspectorManager::curr_iv().is_null(), "null-seat precondition");
    let api = carrier_api();
    let none = ph_instance_construct(
        &api,
        std::ptr::null_mut(),
        Some("appid"),
        0,
        std::ptr::null(),
        std::ptr::null(),
    );
    assert!(none.is_none(), "null curr_iv -> None, nothing built/registered");
    let _: Option<Inspector> = None;
}