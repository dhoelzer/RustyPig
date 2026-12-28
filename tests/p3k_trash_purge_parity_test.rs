// P3k twin test — the Trash/purge_trash teardown cluster
// (inspector_manager.cc:798-848) + PolicyInspectorGroup::dump_handler
// (inspector_manager.cc:869-889).
//
// Ground identity pins are quoted verbatim in the landing's doc comments;
// NOT duplicated here.
//
// Proves, per the P3k deliverable:
//   (a) Trash ctor (cc:802-804) stores the PluginManager::get_plugin
//       result (keyed on pin->get_name()) + the pin.
//   (b) purge_trash with an INACTIVE pin (cc:812-831) calls the api dtor
//       seat + deletes the Trash row (can drained, dtor observed).
//   (c) purge_trash with an ACTIVE pin fires the cc:819 WarningMessage
//       ("Inspector found in the trash is still in use: '<name>'.") + the
//       cc:823-824 set_ref(i, 0) loop shape + dtor.
//   (d) empty_trash (cc:833-848) with an ACTIVE pin re-queues to the back
//       + returns (row survives, dtor NOT called); with an inactive pin it
//       drains (dtor + delete).
//   (e) dump_handler (cc:869-889): IT_PASSIVE -> s_trash2, else s_trash;
//       an inactive-after-rem pin is dtor'd outright (cc:876-882).
//
// Seats are thread-local (S_TRASH/S_TRASH2, CITED-DEV in the landing); each
// test runs on its own harness thread so the seats + curr_iv seat + LOAD_SET
// seat are per-test and cannot cross-contaminate.
//
// Warning capture: ONE global sink (the reload_survivor_subscriptions
// set_warning_sink is keep-first, so it is installed exactly once behind a
// OnceLock) appends to WARN_LOG; ONLY the (c) test asserts its content.

use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use snort3::file_api::file_inspect::{FILE_INSPECT_API, file_ctor};
use snort3::framework::inspector::{InspectApi, InspectDelFunc, Inspector, InspectorType};
use snort3::framework::reload_survivor_subscriptions::{set_warning_sink, WarningSink};
use snort3::managers::inspector_manager::{
    InspectorManager, InspectorVector, PolicyInspectorGroup, Trash, TrashCan, empty_trash,
    ph_instance_construct, purge_trash, trash_seat_len,
};
use snort3::managers::plugin::Plugin;
use snort3::managers::plugin_manager::{PlugSet, PluginManager};

// ---------------------------------------------------------------------------
// Warning capture (exactly one registration per test binary).
// ---------------------------------------------------------------------------

static WARN_LOG: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

struct CaptureSink;
impl WarningSink for CaptureSink {
    fn on_warning(&self, text: &str) {
        WARN_LOG
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .unwrap()
            .push(text.to_string());
    }
}

fn warn_log() -> &'static Mutex<Vec<String>> {
    WARN_LOG.get_or_init(|| Mutex::new(Vec::new()))
}

fn ensure_sink() {
    set_warning_sink(Box::new(CaptureSink));
}

// ---------------------------------------------------------------------------
// Counting dtor producers (observe the api dtor seat calls). Each is the
// file_dtor twin (file_inspect.cc:142-145 `delete p`) plus a count.
// ---------------------------------------------------------------------------

// NOTE: each test gets its OWN counter — the harness runs tests in parallel
// threads and a shared counter would race (measured: (a) observed (b)'s
// increments).
static DTOR_A: AtomicU32 = AtomicU32::new(0);
static DTOR_B: AtomicU32 = AtomicU32::new(0);
static DTOR_C: AtomicU32 = AtomicU32::new(0);
static DTOR_D: AtomicU32 = AtomicU32::new(0);
static DTOR_E: AtomicU32 = AtomicU32::new(0);
static DTOR_E2: AtomicU32 = AtomicU32::new(0);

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
counting_dtor!(dtor_a, DTOR_A);
counting_dtor!(dtor_b, DTOR_B);
counting_dtor!(dtor_c, DTOR_C);
counting_dtor!(dtor_d, DTOR_D);
counting_dtor!(dtor_e, DTOR_E);
counting_dtor!(dtor_e2, DTOR_E2);

// ---------------------------------------------------------------------------
// Harness helpers (P3i/P3j idioms).
// ---------------------------------------------------------------------------

/// A leaked 'static copy of the file api with an optional type/dtor swap.
/// The Inspector api seat needs a 'static carrier (the ground's
/// `static const InspectApi file_inspect_api`, cc:147); a stack copy would
/// dangle after the frame, so the copy is leaked (test-local; the ground
/// record is itself 'static).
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

/// A heap pin (file_ctor, the cc:136-:140 producer) with the api seated
/// (cc:748 set_api). Returns the raw Inspector* (the ground `Inspector*`
/// seam; freed exactly once through the api dtor seat).
fn heap_pin(api: *const InspectApi) -> *mut Inspector {
    // SAFETY: file_ctor allocates a uniquely-owned heap Inspector
    // (Box::into_raw of Inspector::new); the Module* seam is null and the
    // producer ignores it (the P3h file_ctor contract).
    let pin = unsafe { file_ctor(std::ptr::null_mut()) };
    // SAFETY: `pin` is a live uniquely-owned heap Inspector from file_ctor
    // (Box::into_raw); set_api is a field write; `pin` stays live below.
    unsafe { (*pin).set_api(api) };
    pin
}

/// Park a fresh InspectorVector in the curr_iv seat (P3i/P3j `seat_iv`).
fn seat_iv() -> *mut InspectorVector {
    // SAFETY: fresh heap InspectorVector, ownership parked in the thread
    // seat (P3i seat_iv idiom, tests/p3i_phinstance_phvector_parity_test.rs).
    let iv = Box::into_raw(Box::new(InspectorVector::new()));
    InspectorManager::set_curr_iv(iv);
    iv
}

/// Tear down the curr_iv seat (P3i teardown idiom).
fn teardown_iv() {
    // SAFETY: the seat holds the Box::into_raw'd InspectorVector from
    // seat_iv; recovered exactly once; seat nulled after.
    unsafe { drop(Box::from_raw(InspectorManager::curr_iv())) };
    InspectorManager::set_curr_iv(std::ptr::null_mut());
}

/// Seed a PlugSet whose plug_map carries a Plugin under "file_inspect"
/// (the ground plug_map get_plugin keys, plugin_manager.cc:882-888) and
/// park it in the thread LOAD_SET seat. The PlugSet is leaked
/// (ground-faithful: the load_set outlives the landed faces).
fn seed_plugin() {
    let mut ps = PlugSet::new();
    ps.plug_map.insert(
        "file_inspect".to_string(),
        Plugin {
            source: String::new(),
            type_: std::ptr::null(),
            handle: std::ptr::null_mut(),
            api: std::ptr::null(),
            mod_: std::ptr::null_mut(),
            luapi: std::ptr::null_mut(),
            pin: std::ptr::null_mut(),
            pin_deleter: None,
        },
    );
    let ps_ptr = Box::into_raw(Box::new(ps));
    // SAFETY: `ps_ptr` is a live heap PlugSet; set_plugins parks it in the
    // thread-local LOAD_SET seat (plugin_manager.rs:469-476). Single
    // setter, single reader (get_plugin), no aliasing.
    PluginManager::set_plugins(ps_ptr);
}

// ---------------------------------------------------------------------------
// (a) Trash ctor stores plugin + pin (cc:802-804)
// ---------------------------------------------------------------------------
#[test]
fn trash_ctor_stores_plugin_and_pin() {
    seed_plugin();
    let api = carrier_api(InspectorType::Passive, Some(dtor_a));
    let pin = heap_pin(api);

    let t = Trash::new(pin);
    // cc:800 — pin stored verbatim.
    assert_eq!(t.pin, pin, "(a) cc:800 pin seat == the ctor arg");
    // cc:803 — plugin(PluginManager::get_plugin(p->get_name())): the pin's
    // api base name is "file_inspect" (FILE_BASE_API), seeded in plug_map.
    assert!(
        !t.plugin.is_null(),
        "(a) cc:803 plugin seat = get_plugin(get_name()) resolved non-null"
    );
    // The Trash does NOT own the pin (ground: the api dtor seat frees it).
    drop(t);
    // SAFETY: `pin` is the live heap Inspector (heap_pin above); the api
    // dtor seat (dtor_b, read off the 'static carrier) frees it once.
    let dtor = unsafe { (*api).dtor }.unwrap();
    unsafe { dtor(pin) };
    assert_eq!(
        DTOR_A.load(Ordering::SeqCst),
        1,
        "(a) pin freed once via dtor seat"
    );
}

// ---------------------------------------------------------------------------
// (b) purge_trash with an inactive pin: dtor + delete, can drained
// ---------------------------------------------------------------------------
#[test]
fn purge_trash_inactive_pin_frees_and_drains() {
    let api = carrier_api(InspectorType::Passive, Some(dtor_b));
    let pin = heap_pin(api);
    // Fresh Inspector::new ref_count is all-zero => is_inactive() true
    // (ground cc:71-78); file_ctor allocates via Inspector::new().
    // SAFETY: `pin` live; is_inactive reads the ref_count seat.
    assert!(
        unsafe { (*pin).is_inactive() },
        "(b) fresh pin is inactive"
    );

    let t = Box::into_raw(Box::new(Trash::new(pin)));
    let mut can: TrashCan = vec![t];
    purge_trash(&mut can);

    assert!(can.is_empty(), "(b) cc:813 loop drained the can");
    assert_eq!(
        DTOR_B.load(Ordering::SeqCst),
        1,
        "(b) cc:825 api dtor fired once"
    );
}

// ---------------------------------------------------------------------------
// (c) purge_trash with an active pin: WarningMessage + set_ref loop + dtor
// ---------------------------------------------------------------------------
#[test]
fn purge_trash_active_pin_warns_zeroes_and_frees() {
    ensure_sink();
    warn_log().lock().unwrap().clear();

    let api = carrier_api(InspectorType::Passive, Some(dtor_c));
    let pin = heap_pin(api);
    // cc:818 — the pin must be ACTIVE: ref_count[0] = 1 (ground cc:132).
    // SAFETY: `pin` live; add_global_ref is a cell write.
    unsafe { (*pin).add_global_ref() };
    // SAFETY: `pin` live; is_inactive reads the ref_count seat.
    assert!(!unsafe { (*pin).is_inactive() }, "(c) pin is active");

    let t = Box::into_raw(Box::new(Trash::new(pin)));
    let mut can: TrashCan = vec![t];
    purge_trash(&mut can);

    assert!(can.is_empty(), "(c) can drained");
    assert_eq!(
        DTOR_C.load(Ordering::SeqCst),
        1,
        "(c) cc:825 dtor fired once"
    );

    // cc:819 — the warning fired with the api base name.
    let log = warn_log().lock().unwrap();
    let hits: Vec<&String> = log.iter().filter(|s| s.contains("still in use")).collect();
    assert!(!hits.is_empty(), "(c) cc:819 WarningMessage fired");
    assert!(
        hits[0].contains("file_inspect"),
        "(c) cc:819 message carries the api base.name ('file_inspect'): {:?}",
        hits[0]
    );
    drop(log);

    // cc:823-824 — the zeroing loop SHAPE on the landed ref seat: the
    // active pin is un-inactivatable until every 0..=instance_max cell is
    // zeroed (the purge loop's exact bound; the pin itself is freed above
    // so the shape is re-proved on a local seat).
    let mut ins = Inspector::new();
    // SAFETY: local `ins`; set_ref is a bounds-guarded cell write.
    unsafe { ins.set_ref(0, 5) };
    // SAFETY: local `ins`; is_inactive reads the ref_count seat.
    assert!(!ins.is_inactive(), "(c) ref seat read face: 5 => active");
    for i in 0..=(snort3::main::thread_config::ThreadConfig::get_instance_max() as usize) {
        // SAFETY: local `ins`; bounds-guarded write (the cc:823-824 loop).
        unsafe { ins.set_ref(i, 0) };
    }
    // SAFETY: local `ins`; is_inactive reads the ref_count seat.
    assert!(
        ins.is_inactive(),
        "(c) the cc:823-824 loop shape zeroes all cells"
    );
}

// ---------------------------------------------------------------------------
// (d) empty_trash: active pin re-queues + returns; inactive drains
// ---------------------------------------------------------------------------
#[test]
fn empty_trash_active_requeues_inactive_drains() {
    let api_d = carrier_api(InspectorType::Passive, Some(dtor_d));

    // Active pin: re-queued to the back, drain STOPS (cc:839-841).
    let pin_active = heap_pin(api_d);
    // SAFETY: `pin_active` live; cell write.
    unsafe { (*pin_active).add_global_ref() };
    let t_active = Box::into_raw(Box::new(Trash::new(pin_active)));

    // Inactive pin: dtor + delete (cc:846-848).
    let pin_inactive = heap_pin(api_d);
    let t_inactive = Box::into_raw(Box::new(Trash::new(pin_inactive)));

    let mut can: TrashCan = vec![t_inactive, t_active];
    empty_trash(&mut can);

    // The inactive row drained first (front), then the active row was
    // re-queued (back) and the drain returned: can == [t_active].
    assert_eq!(can.len(), 1, "(d) cc:840-841 active row re-queued, drain stopped");
    assert_eq!(can[0], t_active, "(d) the survivor is the active row");
    assert_eq!(
        DTOR_D.load(Ordering::SeqCst),
        1,
        "(d) cc:846 inactive dtor fired once"
    );

    // Second pass with the ref zeroed: now inactive => drains.
    // SAFETY: `t_active` is the live re-queued row (in `can`); its pin is
    // live; set_ref is a bounds-guarded cell write.
    unsafe { (*(*t_active).pin).set_ref(0, 0) };
    empty_trash(&mut can);
    assert!(can.is_empty(), "(d) second pass drained the can");
    assert_eq!(
        DTOR_D.load(Ordering::SeqCst),
        2,
        "(d) cc:846 dtor fired twice total"
    );
}

// ---------------------------------------------------------------------------
// (e) dump_handler routing: IT_PASSIVE -> s_trash2, else s_trash
// ---------------------------------------------------------------------------
#[test]
fn dump_handler_routes_passive_and_nonpassive() {
    let _iv = seat_iv();
    // SAFETY: a live heap allocation reinterpreted as the opaque Module*
    // seam (the P3j dummy_module idiom); the producer ignores it.
    let modh = Box::into_raw(Box::new(0u32)) as *mut std::os::raw::c_void;

    // Passive api (the FILE_INSPECT_API type) with a counting dtor; the
    // pin stays ACTIVE after the cc:874 rem (ref 2 -> 1) so it routes to a
    // seat (cc:884-889).
    let api_p = carrier_api(InspectorType::Passive, Some(dtor_e));
    let ph_p = ph_instance_construct(
        api_p,
        modh,
        Some("p0"),
        0,
        std::ptr::null(),
        std::ptr::null(),
    )
    .expect("(e) passive instantiate");
    // SAFETY: the handler pin is live (get_handler reads the seated iv);
    // add_global_ref keeps it active after the cc:874 rem.
    let hp = ph_p.get_handler();
    assert!(!hp.is_null(), "(e) handler pin non-null");
    // SAFETY: `hp` live; cell write.
    unsafe { (*hp).add_global_ref() };

    // Non-passive (Service) api — routes to s_trash (cc:888). The pin must
    // stay ACTIVE after the cc:874 rem (ref 2 -> 1) too, else the
    // cc:876-882 inactive branch frees it instead of trashing.
    let api_s = carrier_api(InspectorType::Service, None);
    let ph_s = ph_instance_construct(
        api_s,
        modh,
        Some("s0"),
        0,
        std::ptr::null(),
        std::ptr::null(),
    )
    .expect("(e) service instantiate");
    // SAFETY: handler pin live; cell write keeps it active after the rem.
    unsafe { (*ph_s.get_handler()).add_global_ref() };

    PolicyInspectorGroup::dump_handler(&ph_p);
    PolicyInspectorGroup::dump_handler(&ph_s);

    assert_eq!(trash_seat_len(true), 1, "(e) cc:886 IT_PASSIVE -> s_trash2");
    assert_eq!(trash_seat_len(false), 1, "(e) cc:888 else -> s_trash");

    // Cleanup: zero the refs so InspectorManager::empty_trash
    // (cc:1155-1159) drains both seats and frees the pins through their
    // api dtor seats (the Service pin's dtor seat is None => the port's
    // defensive skip arm — the pin leaks test-locally, ground-faithful:
    // the ground would crash on the nullptr call).
    // SAFETY: both handler pins are live (queued in the seats above);
    // set_ref is a bounds-guarded cell write.
    unsafe {
        (*ph_p.get_handler()).set_ref(0, 0);
        (*ph_s.get_handler()).set_ref(0, 0);
    }
    InspectorManager::empty_trash();
    assert_eq!(trash_seat_len(true), 0, "(e) s_trash2 drained");
    assert_eq!(trash_seat_len(false), 0, "(e) s_trash drained");
    assert_eq!(
        DTOR_E.load(Ordering::SeqCst),
        1,
        "(e) passive pin freed once through its dtor seat"
    );
    // SAFETY: `modh` is the live heap Module* seam (dummy_module idiom);
    // recovered exactly once here at test end.
    drop(unsafe { Box::from_raw(modh as *mut u32) });

    teardown_iv();
}

/// (e-bis) dump_handler with an inactive-after-rem pin dtor's it outright
/// (cc:876-882) — no Trash row is created.
#[test]
fn dump_handler_inactive_pin_frees_outright() {
    let _iv = seat_iv();
    // SAFETY: opaque Module* seam (dummy_module idiom); producer ignores it.
    let modh = Box::into_raw(Box::new(0u32)) as *mut std::os::raw::c_void;

    let api = carrier_api(InspectorType::Service, Some(dtor_e2));
    let ph = ph_instance_construct(
        api,
        modh,
        Some("x0"),
        0,
        std::ptr::null(),
        std::ptr::null(),
    )
    .expect("(e-bis) instantiate");
    // ph_instance_construct did add_global_ref (cc:749) => ref 1; the
    // cc:874 rem_global_ref drops it to 0 => inactive => cc:880 dtor.

    PolicyInspectorGroup::dump_handler(&ph);

    assert_eq!(
        DTOR_E2.load(Ordering::SeqCst),
        1,
        "(e-bis) cc:881 dtor fired"
    );
    assert_eq!(trash_seat_len(true), 0, "(e-bis) no trash row");
    assert_eq!(trash_seat_len(false), 0, "(e-bis) no trash row");
    // SAFETY: `modh` live; recovered exactly once at test end.
    drop(unsafe { Box::from_raw(modh as *mut u32) });
    teardown_iv();
}