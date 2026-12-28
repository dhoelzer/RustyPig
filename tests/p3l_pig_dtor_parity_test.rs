// P3l twin test — the PolicyInspectorGroup dtor effect
// (inspector_manager.cc:858-867): old_np_id/old_ip_id write-back
// (cc:859-860) + the ilist walk routing each row through dump_handler
// (cc:863) and freeing it (cc:865 `delete p`).
//
// Ground identity pins are quoted verbatim in the landing's doc comments;
// NOT duplicated here.
//
// Proves, per the P3l deliverable:
//   (a) destroy() sets OLD_NP_ID/OLD_IP_ID to the pig's np_id/ip_id
//       (cc:859-860; the C43 AtomicU64 seats are the port's mirror of the
//       ground's `static uint64_t old_np_id/old_ip_id`, cc:899-900).
//   (b) destroy() walks ilist and calls dump_handler per row — observed
//       through the s_trash/s_trash2 seats (the ONLY writer is
//       dump_handler, cc:886/:888): an active passive row lands in
//       s_trash2, an active service row in s_trash.
//   (c) destroy() Box::from_raw's each row (the cc:865 `delete p`
//       mirror): ilist is DRAINED afterwards and a second destroy() is
//       idempotent (no double-free); the pinned Inspectors survive (the
//       ground's `delete p` frees only the PHInstance) and are reclaimed
//       through their api dtor seats via InspectorManager::empty_trash.
//   (d) the dump_handler routing itself (IT_PASSIVE -> s_trash2, else ->
//       s_trash; inactive-after-rem -> outright dtor) is tested in P3k;
//       here it is verified that destroy CALLS it — both the trash-seat
//       arm (b) and the inactive-outright-dtor arm (below).
//
// Seats are thread-local (S_TRASH/S_TRASH2, curr_iv) so each test runs on
// its own harness thread without cross-contamination; OLD_NP_ID/OLD_IP_ID
// are PROCESS-wide statics (cc:899-900), so every test touching them holds
// the file-local SEAT_LOCK (the get_inspector parity test's seat_guard
// precedent, tests/inspector_manager_get_inspector_parity_test.rs:134).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use snort3::file_api::file_inspect::FILE_INSPECT_API;
use snort3::framework::inspector::{InspectApi, InspectDelFunc, Inspector, InspectorType};
use snort3::managers::inspector_manager::{
    OLD_IP_ID, OLD_NP_ID, InspectorManager, InspectorVector, PolicyInspectorGroup,
    ph_instance_construct, trash_seat_len,
};

// ---------------------------------------------------------------------------
// Process-wide OLD_* seat lock (the cc:899-900 statics).
// ---------------------------------------------------------------------------

static SEAT_LOCK: Mutex<()> = Mutex::new(());

fn seat_guard() -> std::sync::MutexGuard<'static, ()> {
    SEAT_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// Counting dtor producers (the file_dtor `delete p` mirror + a count).
// Each test gets its OWN counter — harness threads run in parallel.
// ---------------------------------------------------------------------------

static DTOR_P: AtomicU32 = AtomicU32::new(0);
static DTOR_S: AtomicU32 = AtomicU32::new(0);
static DTOR_X: AtomicU32 = AtomicU32::new(0);

macro_rules! counting_dtor {
    ($name:ident, $counter:expr) => {
        unsafe extern "C" fn $name(p: *mut Inspector) {
            $counter.fetch_add(1, Ordering::SeqCst);
            // SAFETY: `p` is the live uniquely-owned heap Inspector the
            // producer allocated (the file_dtor `delete p` mirror); this
            // seat is invoked exactly once per pin.
            drop(unsafe { Box::from_raw(p) });
        }
    };
}
counting_dtor!(dtor_p, DTOR_P);
counting_dtor!(dtor_s, DTOR_S);
counting_dtor!(dtor_x, DTOR_X);

// ---------------------------------------------------------------------------
// Harness helpers (P3i/P3j/P3k idioms).
// ---------------------------------------------------------------------------

/// A leaked 'static copy of the file api with the type/dtor swapped
/// (the P3k carrier_api idiom — the api seat needs a 'static carrier).
fn carrier_api(
    itype: InspectorType,
    dtor: Option<InspectDelFunc>,
) -> *const InspectApi {
    let mut api = FILE_INSPECT_API;
    api.service = std::ptr::null();
    api.inspector_type = itype;
    api.dtor = dtor;
    Box::leak(Box::new(api))
}

/// Park a fresh InspectorVector in the curr_iv seat (P3k `seat_iv`).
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

/// A live, opaque, non-null Module* handle (the P3k dummy_module idiom;
/// the producer ignores it).
fn dummy_module() -> *mut std::os::raw::c_void {
    // SAFETY: a live heap allocation reinterpreted as the opaque Module*
    // seam; never dereferenced as a Module.
    Box::into_raw(Box::new(0u32)) as *mut std::os::raw::c_void
}

/// Construct one PHInstance and Box::leak it into a raw pointer — the
/// exact ownership shape instantiate() pushes into pig->ilist (cc:1359,
/// inspector_manager.rs:2094 `Box::leak(Box::new(ppi))`).
fn lift_row(
    api: *const InspectApi,
    modh: *mut std::os::raw::c_void,
    alias: &str,
    keep_active: bool,
) -> (*mut snort3::managers::inspector_manager::PHInstance, *mut Inspector) {
    let ph = ph_instance_construct(
        api,
        modh,
        Some(alias),
        0,
        std::ptr::null(),
        std::ptr::null(),
    )
    .expect("P3l: instantiate leg live");
    // SAFETY: the handler pin is live (get_handler reads the seated iv);
    // field copy, no ownership transfer.
    let pin = ph.get_handler();
    if keep_active {
        // ph_instance_construct did add_global_ref (cc:749) => ref 1; a
        // second ref keeps the pin ACTIVE after dump_handler's cc:874 rem
        // (ref 2 -> 1), so it routes to a trash seat instead of the
        // outright-dtor arm.
        // SAFETY: `pin` live; cell write.
        unsafe { (*pin).add_global_ref() };
    }
    // SAFETY: `ph` is a live value PHInstance; Box::leak lifts it onto
    // the heap exactly like the ground `new PHInstance` + the cc:1359
    // push; no ownership transfer.
    let ptr = Box::leak(Box::new(ph));
    (ptr, pin)
}

// ---------------------------------------------------------------------------
// (a) destroy() writes back OLD_NP_ID/OLD_IP_ID (cc:859-860)
// ---------------------------------------------------------------------------
#[test]
fn destroy_writes_back_old_policy_ids() {
    let _g = seat_guard();
    // Start from a known non-matching state so the write-back is observed,
    // not an accidental default.
    OLD_NP_ID.store(999, Ordering::Relaxed);
    OLD_IP_ID.store(999, Ordering::Relaxed);

    let mut pig = PolicyInspectorGroup::new();
    // cc:897-898 — the outgoing ids the dtor rides.
    pig.np_id = 11;
    pig.ip_id = 22;

    pig.destroy();

    assert_eq!(
        OLD_NP_ID.load(Ordering::Relaxed),
        11,
        "(a) cc:859 old_np_id = np_id"
    );
    assert_eq!(
        OLD_IP_ID.load(Ordering::Relaxed),
        22,
        "(a) cc:860 old_ip_id = ip_id"
    );

    // Restore the cold statics (cc:908-909 defaults) for other tests.
    OLD_NP_ID.store(0, Ordering::Relaxed);
    OLD_IP_ID.store(0, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------
// (b)+(c)+(d) destroy() walks ilist: dump_handler per row + Box::from_raw
// each row (drain + idempotent second call = no double-free).
// ---------------------------------------------------------------------------
#[test]
fn destroy_walks_ilist_dumping_and_freeing_rows() {
    let _g = seat_guard();
    OLD_NP_ID.store(0, Ordering::Relaxed);
    OLD_IP_ID.store(0, Ordering::Relaxed);
    seat_iv();
    let modh = dummy_module();

    // One active PASSIVE row (-> s_trash2, cc:886) + one active SERVICE
    // row (-> s_trash, cc:888). Both pins stay active through the cc:874
    // rem, so both route to a seat — the seats' only writer is
    // dump_handler, so a non-zero seat after destroy() proves destroy()
    // CALLED dump_handler per row (the (b)/(d) legs).
    let api_p = carrier_api(InspectorType::Passive, Some(dtor_p));
    let api_s = carrier_api(InspectorType::Service, Some(dtor_s));
    let (row_p, pin_p) = lift_row(api_p, modh, "p0", true);
    let (row_s, pin_s) = lift_row(api_s, modh, "s0", true);

    let mut pig = PolicyInspectorGroup::new();
    pig.np_id = 7;
    pig.ip_id = 9;
    pig.ilist.push(row_p);
    pig.ilist.push(row_s);

    pig.destroy();

    // (b)/(d): dump_handler ran per row — the trash seats hold it.
    assert_eq!(
        trash_seat_len(true),
        1,
        "(b) cc:863->cc:886 passive row routed to s_trash2 via dump_handler"
    );
    assert_eq!(
        trash_seat_len(false),
        1,
        "(b) cc:863->cc:888 service row routed to s_trash via dump_handler"
    );

    // (a) again with rows present: the write-back rides the fields.
    assert_eq!(OLD_NP_ID.load(Ordering::Relaxed), 7, "(a) write-back np_id");
    assert_eq!(OLD_IP_ID.load(Ordering::Relaxed), 9, "(a) write-back ip_id");

    // (c): the cc:865 `delete p` mirror — every row was Box::from_raw'd:
    // ilist is drained (no stale raw pointers) ...
    assert!(pig.ilist.is_empty(), "(c) cc:865 rows consumed; ilist drained");
    // ... and a second destroy() is idempotent (a stale row would
    // double-free here — the harness would abort, not merely fail).
    pig.destroy();
    assert!(pig.ilist.is_empty(), "(c) second destroy() stays drained");

    // The pinned Inspectors SURVIVED destroy() (the ground's `delete p`
    // frees only the PHInstance, cc:865; the pin's life is the trash
    // seat / api dtor). Reclaim them through the seats: zero the refs so
    // InspectorManager::empty_trash drains both and fires each api dtor
    // seat (cc:825 shape).
    // SAFETY: both pins are live (queued in the trash seats above);
    // set_ref is a bounds-guarded cell write.
    unsafe {
        (*pin_p).set_ref(0, 0);
        (*pin_s).set_ref(0, 0);
    }
    InspectorManager::empty_trash();
    assert_eq!(trash_seat_len(true), 0, "(c) s_trash2 drained");
    assert_eq!(trash_seat_len(false), 0, "(c) s_trash drained");
    assert_eq!(DTOR_P.load(Ordering::SeqCst), 1, "(c) passive pin freed once");
    assert_eq!(DTOR_S.load(Ordering::SeqCst), 1, "(c) service pin freed once");

    // SAFETY: `modh` is the live heap Module* seam (dummy_module idiom);
    // recovered exactly once here at test end.
    drop(unsafe { Box::from_raw(modh as *mut u32) });
    OLD_NP_ID.store(0, Ordering::Relaxed);
    OLD_IP_ID.store(0, Ordering::Relaxed);
    teardown_iv();
}

// ---------------------------------------------------------------------------
// (d-bis) destroy() calls dump_handler's inactive-outright-dtor arm
// (cc:876-882): a pin at ref 1 goes inactive on the cc:874 rem, gets
// dtor'd through its api seat, and NO trash row is created.
// ---------------------------------------------------------------------------
#[test]
fn destroy_inactive_row_frees_via_dump_handler_outright() {
    let _g = seat_guard();
    OLD_NP_ID.store(0, Ordering::Relaxed);
    OLD_IP_ID.store(0, Ordering::Relaxed);
    seat_iv();
    let modh = dummy_module();

    let api = carrier_api(InspectorType::Service, Some(dtor_x));
    let (row, _pin) = lift_row(api, modh, "x0", false);
    // No extra ref: ph_instance_construct's cc:749 add_global_ref => ref
    // 1; dump_handler's cc:874 rem drops it to 0 => inactive => the
    // cc:880-881 outright-dtor arm.

    let mut pig = PolicyInspectorGroup::new();
    pig.ilist.push(row);
    pig.destroy();

    assert_eq!(DTOR_X.load(Ordering::SeqCst), 1, "(d-bis) cc:881 dtor fired via destroy -> dump_handler");
    assert_eq!(trash_seat_len(true), 0, "(d-bis) no trash row (outright-dtor arm)");
    assert_eq!(trash_seat_len(false), 0, "(d-bis) no trash row (outright-dtor arm)");
    assert!(pig.ilist.is_empty(), "(d-bis) row consumed");

    // SAFETY: `modh` live; recovered exactly once at test end.
    drop(unsafe { Box::from_raw(modh as *mut u32) });
    teardown_iv();
}

// ---------------------------------------------------------------------------
// (e) field defaults (cc:897-898 `uint64_t np_id = 0; ip_id = 0;`)
// ---------------------------------------------------------------------------
#[test]
fn pig_fields_default_to_zero() {
    let _g = seat_guard();
    let pig = PolicyInspectorGroup::new();
    assert_eq!(pig.np_id, 0, "(e) cc:897 np_id default 0");
    assert_eq!(pig.ip_id, 0, "(e) cc:898 ip_id default 0");
    assert!(pig.ilist.is_empty(), "(e) ilist default empty");
}