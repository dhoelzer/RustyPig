// P3n twin test — the get_service_inspector read faces (by protocol id +
// by service name).
//
// Ground identity pins are quoted verbatim in the landing's doc comments;
// NOT duplicated here.
//
// Proves, per the P3n deliverable:
//   (a) find-miss returns null (both faces);
//   (b) find-hit returns the cached Inspector* (both faces);
//   (c) both name and id arms work.
//
// Seats are thread-local (curr_iv, SERVICE_PIG) so each test runs on its
// own harness thread without cross-contamination.
//
// CITED-DEV coverage (the landing's doc comments carry the full text):
//   - the ground reads `pi->service_group` — the port's seam is
//     PERMANENTLY UNWIRED (Option<()>); the read face takes the ServicePig
//     from the test-only SERVICE_PIG seat (install_test_service_pig, P3n).
//     An empty seat is the ground's assert-bail arm read as the port's
//     defensive null bail.

use snort3::file_api::file_inspect::FILE_INSPECT_API;
use snort3::framework::inspector::{InspectApi, Inspector, InspectorType};
use snort3::managers::inspector_manager::{
    install_test_service_pig, InspectorManager, InspectorVector, PHInstance,
    ph_instance_construct,
};

// ---------------------------------------------------------------------------
// Harness helpers (P3i/P3k/P3m idioms).
// ---------------------------------------------------------------------------

/// Park a fresh InspectorVector in the curr_iv seat (P3k `seat_iv` —
/// required before ph_instance_construct's cc:756 curr_iv->add leg).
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
/// exact ownership shape the pig ilist carries (the P3m lift_row idiom).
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
    .expect("P3n: instantiate leg live");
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
// (a) find-miss returns null (both faces)
// ---------------------------------------------------------------------------

#[test]
fn get_service_inspector_by_protocol_miss_returns_null() {
    let _pig = install_test_service_pig();
    let proto_id = 9999;

    let result = InspectorManager::get_service_inspector_by_protocol(proto_id);

    assert!(
        result.is_null(),
        "(a) protocol id miss returns null (ground cc:1207-1213: find-miss -> nullptr)"
    );
}

#[test]
fn get_service_inspector_by_name_miss_returns_null() {
    let _pig = install_test_service_pig();
    let name = b"nonexistent_service\0";

    let result = InspectorManager::get_service_inspector_by_name(name.as_ptr() as *const i8);

    assert!(
        result.is_null(),
        "(a) service name miss returns null (ground cc:1200-1205: find-miss -> nullptr)"
    );
}

// ---------------------------------------------------------------------------
// (b) find-hit returns the cached Inspector* (both faces)
// ---------------------------------------------------------------------------

#[test]
fn get_service_inspector_by_protocol_hit_returns_cached() {
    seat_iv();
    let pig = install_test_service_pig();
    let modh = dummy_module();
    let api = carrier_api(InspectorType::Service);

    let (_row, pin) = lift_row(api, modh, "http");
    let proto_id = 6; // HTTP

    pig.inspector_cache_by_id.insert(proto_id, pin);

    let result = InspectorManager::get_service_inspector_by_protocol(proto_id);

    assert_eq!(
        result as usize, pin as usize,
        "(b) protocol id hit returns the cached Inspector* (ground cc:1207-1213: find-hit -> g->second)"
    );
    teardown_iv();
}

#[test]
fn get_service_inspector_by_name_hit_returns_cached() {
    seat_iv();
    let pig = install_test_service_pig();
    let modh = dummy_module();
    let api = carrier_api(InspectorType::Service);

    let (_row, pin) = lift_row(api, modh, "ftp");
    let name = b"ftp\0";

    pig.inspector_cache_by_service
        .insert(String::from("ftp"), pin);

    let result = InspectorManager::get_service_inspector_by_name(name.as_ptr() as *const i8);

    assert_eq!(
        result as usize, pin as usize,
        "(b) service name hit returns the cached Inspector* (ground cc:1200-1205: find-hit -> g->second)"
    );
    teardown_iv();
}

// ---------------------------------------------------------------------------
// (c) both name and id arms work (cross-check: different keys, same pig)
// ---------------------------------------------------------------------------

#[test]
fn get_service_inspector_both_arms_independent() {
    seat_iv();
    let pig = install_test_service_pig();
    let modh = dummy_module();
    let api_http = carrier_api(InspectorType::Service);
    let api_ssh = carrier_api(InspectorType::Service);

    let (_row_http, pin_http) = lift_row(api_http, modh, "http");
    let (_row_ssh, pin_ssh) = lift_row(api_ssh, modh, "ssh");

    pig.inspector_cache_by_id.insert(6, pin_http);
    pig.inspector_cache_by_id.insert(22, pin_ssh);
    pig.inspector_cache_by_service
        .insert(String::from("http"), pin_http);
    pig.inspector_cache_by_service
        .insert(String::from("ssh"), pin_ssh);

    let name_http = b"http\0";
    let name_ssh = b"ssh\0";

    let res_http_id = InspectorManager::get_service_inspector_by_protocol(6);
    let res_ssh_id = InspectorManager::get_service_inspector_by_protocol(22);
    let res_http_name = InspectorManager::get_service_inspector_by_name(name_http.as_ptr() as *const i8);
    let res_ssh_name = InspectorManager::get_service_inspector_by_name(name_ssh.as_ptr() as *const i8);

    assert_eq!(
        res_http_id as usize, pin_http as usize,
        "(c) http by id finds the right pin"
    );
    assert_eq!(
        res_ssh_id as usize, pin_ssh as usize,
        "(c) ssh by id finds the right pin"
    );
    assert_eq!(
        res_http_name as usize, pin_http as usize,
        "(c) http by name finds the right pin"
    );
    assert_eq!(
        res_ssh_name as usize, pin_ssh as usize,
        "(c) ssh by name finds the right pin"
    );
    teardown_iv();
}
