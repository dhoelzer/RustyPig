// P3o twin test — PigPen delegates to InspectorManager (ground
// framework/pig_pen.cc:53-66, verbatim pure-delegation arms).
//
// Ground identity pins are quoted verbatim in the landing's doc comments;
// NOT duplicated here.
//
// Proves, per the P3o deliverable:
//   (a) each wired face delegates correctly — a ServicePig is installed
//       via P3n's install_test_service_pig, cached Inspector pins are
//       pushed into its caches, and PigPen::get_service_inspector(id/name)
//       returns exactly those cached Inspector* (pig_pen.cc:62-63/:65-66
//       delegate to InspectorManager, which reads the pig's caches);
//   (b) the other wired faces delegate to InspectorManager faces that are
//       still stubs returning null — PigPen::get_binder,
//       PigPen::get_file_inspector, PigPen::acquire_file_inspector return
//       null (ground pig_pen.cc:53-54/:56-57/:59-60 delegate 1:1; the
//       delegation is what P3o lands, the IM stub arms are later units);
//   (c) find-miss through PigPen returns null (delegation preserves the
//       IM find-miss posture, ground cc:1200-1213).
//
// Seats are thread-local (curr_iv, SERVICE_PIG) so each test runs on its
// own harness thread without cross-contamination.
//
// CITED-DEV coverage: the IM service read faces take the ServicePig from
// the test-only SERVICE_PIG seat (install_test_service_pig, P3n) because
// InspectionPolicy.service_group is PERMANENTLY UNWIRED (policy.rs:129;
// P3j refutation #1) — PigPen inherits that posture through delegation.

use snort3::file_api::file_inspect::FILE_INSPECT_API;
use snort3::framework::inspector::{InspectApi, Inspector, InspectorType};
use snort3::framework::pig_pen::PigPen;
use snort3::managers::inspector_manager::{
    install_test_service_pig, InspectorManager, InspectorVector, PHInstance,
    ph_instance_construct,
};

// ---------------------------------------------------------------------------
// Harness helpers (P3i/P3k/P3m/P3n idioms).
// ---------------------------------------------------------------------------

/// Park a fresh InspectorVector in the curr_iv seat (P3k `seat_iv` —
/// required before ph_instance_construct's cc:756 curr_iv->add leg and
/// before IM::get_inspector's curr_iv read).
fn seat_iv() {
    // SAFETY: fresh heap InspectorVector, ownership parked in the thread
    // seat (P3k seat_iv idiom).
    let iv = Box::into_raw(Box::new(InspectorVector::new()));
    InspectorManager::set_curr_iv(iv);
}

/// Tear down the curr_iv seat (P3k `teardown_iv`).
fn teardown_iv() {
    // SAFETY: the seat holds the Box::into_raw'd InspectorVector from
    // seat_iv; recovered exactly once; seat nulled after.
    unsafe { drop(Box::from_raw(InspectorManager::curr_iv())) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

/// A leaked 'static copy of the file api (the P3m carrier_api idiom).
fn carrier_api(itype: InspectorType) -> *const InspectApi {
    let mut api = FILE_INSPECT_API;
    api.inspector_type = itype;
    Box::leak(Box::new(api))
}

/// A live, opaque, non-null Module* handle (the P3l dummy_module idiom;
/// the producer ignores it).
fn dummy_module() -> *mut std::os::raw::c_void {
    // SAFETY: a live heap allocation reinterpreted as the opaque Module*
    // seam; never dereferenced as a Module.
    Box::into_raw(Box::new(0u32)) as *mut std::os::raw::c_void
}

/// Construct one PHInstance and Box::leak it into a raw pointer — the
/// exact ownership shape the pig ilist carries (the P3n lift_row idiom).
fn lift_row(
    api: *const InspectApi,
    modh: *mut std::os::raw::c_void,
    alias: &str,
) -> (*mut PHInstance, *mut Inspector) {
    let ph = ph_instance_construct(
        api,
        modh,
        Some(alias),
        0,
        std::ptr::null(),
        std::ptr::null(),
    )
    .expect("P3o: instantiate leg live");
    // SAFETY: the handler pin is live (get_handler reads the seated iv);
    // field copy, no ownership transfer.
    let pin = ph.get_handler();
    // SAFETY: `ph` is a live value PHInstance; Box::leak lifts it onto
    // the heap exactly like the ground `new PHInstance` + the cc:1359
    // push; no ownership transfer.
    let ptr = Box::leak(Box::new(ph));
    (ptr, pin)
}

// ---------------------------------------------------------------------------
// (a) each wired face delegates correctly
// ---------------------------------------------------------------------------

#[test]
fn pig_pen_get_service_inspector_by_id_delegates_to_inspector_manager() {
    seat_iv();
    let pig = install_test_service_pig();
    let modh = dummy_module();
    let api = carrier_api(InspectorType::Service);

    let (_row, pin) = lift_row(api, modh, "http");
    let proto_id: u16 = 6; // HTTP
    pig.inspector_cache_by_id.insert(proto_id, pin);

    // Ground pig_pen.cc:62-63: PigPen::get_service_inspector(id) is a pure
    // delegation to InspectorManager — the cached Inspector* must come back
    // through the PigPen face verbatim.
    let result = PigPen::get_service_inspector(proto_id);

    assert_eq!(
        result as usize, pin as usize,
        "(a) PigPen::get_service_inspector(id) returns the cached Inspector* via \
         IM::get_service_inspector_by_protocol (ground pig_pen.cc:62-63)"
    );
    teardown_iv();
}

#[test]
fn pig_pen_get_service_inspector_by_name_delegates_to_inspector_manager() {
    seat_iv();
    let pig = install_test_service_pig();
    let modh = dummy_module();
    let api = carrier_api(InspectorType::Service);

    let (_row, pin) = lift_row(api, modh, "ftp");
    let name = b"ftp\0";
    pig.inspector_cache_by_service
        .insert(String::from("ftp"), pin);

    // Ground pig_pen.cc:65-66: PigPen::get_service_inspector(svc) is a pure
    // delegation to InspectorManager — the cached Inspector* must come back
    // through the PigPen face verbatim.
    let result = PigPen::get_service_inspector_by_name(name.as_ptr() as *const std::os::raw::c_char);

    assert_eq!(
        result as usize, pin as usize,
        "(a) PigPen::get_service_inspector(svc) returns the cached Inspector* via \
         IM::get_service_inspector_by_name (ground pig_pen.cc:65-66)"
    );
    teardown_iv();
}

// ---------------------------------------------------------------------------
// (b) the other wired faces delegate to still-stub IM faces -> null
// ---------------------------------------------------------------------------

#[test]
fn pig_pen_get_binder_delegates_to_stub_returns_null() {
    // Ground pig_pen.cc:53-54: pure delegation; the IM::get_binder face is
    // a stub returning null (inspector_manager.rs:1350, C integration
    // point) — so the PigPen leg returns null until that face lands.
    assert!(
        PigPen::get_binder().is_null(),
        "(b) PigPen::get_binder() delegates to the stub IM::get_binder -> null \
         (ground pig_pen.cc:53-54)"
    );
}

#[test]
fn pig_pen_get_file_inspector_delegates_to_im_returns_null() {
    // Ground pig_pen.cc:56-57: pure delegation to
    // IM::get_file_inspector(sc) (cc:1900-1903 get_inspector(file_id,
    // GLOBAL)); with an empty curr_iv seat the IM read is the null-bail
    // arm, so the PigPen leg is null.
    let result = PigPen::get_file_inspector(std::ptr::null_mut());
    assert!(
        result.is_null(),
        "(b) PigPen::get_file_inspector(null) delegates to IM::get_file_inspector \
         -> null with empty curr_iv (ground pig_pen.cc:56-57)"
    );
}

#[test]
fn pig_pen_acquire_file_inspector_delegates_to_stub_returns_null() {
    // Ground pig_pen.cc:59-60: pure delegation; IM::acquire_file_inspector
    // is C43 DOCUMENT-DEFERRED (inspector_manager.rs:1363) returning null
    // until the refcount pins land — the delegation mirrors ground 1:1.
    assert!(
        PigPen::acquire_file_inspector().is_null(),
        "(b) PigPen::acquire_file_inspector() delegates to the deferred \
         IM::acquire_file_inspector -> null (ground pig_pen.cc:59-60)"
    );
}

// ---------------------------------------------------------------------------
// (c) find-miss through PigPen returns null (delegation preserves posture)
// ---------------------------------------------------------------------------

#[test]
fn pig_pen_service_inspector_miss_returns_null() {
    let _pig = install_test_service_pig();

    let proto_id: u16 = 9999;
    assert!(
        PigPen::get_service_inspector(proto_id).is_null(),
        "(c) PigPen::get_service_inspector(id) find-miss -> null (IM posture, \
         ground cc:1207-1213)"
    );

    let name = b"nonexistent_service\0";
    assert!(
        PigPen::get_service_inspector_by_name(name.as_ptr() as *const std::os::raw::c_char)
            .is_null(),
        "(c) PigPen::get_service_inspector(svc) find-miss -> null (IM posture, \
         ground cc:1200-1205)"
    );
}