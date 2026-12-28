// P3m twin test — the GlobalPig/TrafficPig/ServicePig subclass hierarchy
// (inspector_manager.cc:910-:1080) + the vectorize bodies + the group
// create/delete faces (cc:1181-1198).
//
// Ground identity pins are quoted verbatim in the landing's doc comments;
// NOT duplicated here.
//
// Proves, per the P3m deliverable:
//   (a) TrafficPig::vectorize routes IT_PACKET->packet (cc:926),
//       IT_CONTROL->control (cc:928); IT_PASSIVE is dropped (cc:925).
//   (b) GlobalPig::vectorize routes IT_PROBE->probe (cc:967),
//       IT_PROBE_FIRST->probe_first (cc:969), IT_CONTROL->control via
//       add_control (cc:971 — appid lands slot 0), IT_STREAM->flow
//       (cc:973), IT_PASSIVE+file_id->file (cc:965); a passive WITHOUT
//       file_id is dropped (the ground switch has no arm).
//   (c) ServicePig::vectorize routes IT_PACKET->packet (cc:1041),
//       IT_NETWORK->network (cc:1043), IT_SERVICE->service (cc:1045);
//       IT_PASSIVE+bind_id->binder (cc:1039); IT_SERVICE+wiz_id->wizard
//       (cc:1045); the caches rebuild (cc:1056-1058) — by service name
//       always, by protocol id only when the proto_ref find hits.
//   (d) create_global_group / create_service_group / create_traffic_group
//       each return a non-null pointer (cc:1181/:1187/:1195).
//   (e) delete_group_* frees the pig: the ground `delete pig` runs the
//       dtor chain (~subclass + ~PolicyInspectorGroup cc:858-:867), so
//       the observable leg is the base destroy body — the ilist rows are
//       consumed and their pins routed through dump_handler (the trash
//       seats are the ONLY writer, P3k), which is asserted here through
//       the create/delete faces.
//
// Seats are thread-local (curr_iv, S_TRASH/S_TRASH2) so each test runs on
// its own harness thread without cross-contamination.
//
// CITED-DEV coverage (the landing's doc comments carry the full text):
//   - the `disable(sc)` leg is the port's zero-arg stub (ground h:101
//     default body never reads sc; SnortConfig WALLED) — the routing
//     arms are exercised with the stub's false posture.
//   - the np_id/ip_id policy-id legs + the proto_ref seam are bailed
//     (walled read faces, policy.rs:1106); the proto parameter is None
//     = the ground find-miss arm unless a test installs a real
//     ProtocolReference.

use snort3::file_api::file_inspect::FILE_INSPECT_API;
use snort3::framework::inspector::{InspectApi, Inspector, InspectorType};
use snort3::managers::inspector_manager::{
    BIND_ID, FILE_ID, GlobalPig, InspectorManager, InspectorVector, PHInstance, PHVector,
    ServicePig, TrafficPig, WIZ_ID, ph_instance_construct, trash_seat_len,
};
use snort3::target_based::snort_protocols::ProtocolReference;

// ---------------------------------------------------------------------------
// Harness helpers (P3i/P3k/P3l idioms).
// ---------------------------------------------------------------------------

/// A leaked 'static copy of the file api with the type swapped (the P3k
/// carrier_api idiom — the api seat needs a 'static carrier; the service
/// seat rides FILE_INSPECT_API's "file" C-string seat for the cache legs).
fn carrier_api(itype: InspectorType) -> *const InspectApi {
    let mut api = FILE_INSPECT_API;
    api.inspector_type = itype;
    // The cc:170 dtor seat is kept (file_dtor) so an inactive pin frees
    // cleanly through trash_dtor if a test path ever rem's it to zero.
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

/// A live, opaque, non-null Module* handle (the P3l dummy_module idiom;
/// the producer ignores it).
fn dummy_module() -> *mut std::os::raw::c_void {
    // SAFETY: a live heap allocation reinterpreted as the opaque Module*
    // seam; never dereferenced as a Module.
    Box::into_raw(Box::new(0u32)) as *mut std::os::raw::c_void
}

/// Construct one PHInstance and Box::leak it into a raw pointer — the
/// exact ownership shape the pig ilist carries (the instantiate cc:1359
/// push / P3l lift_row idiom). keep_active=true adds a second global ref
/// so the pin stays ACTIVE through dump_handler's rem (routes to a trash
/// seat, not the outright-dtor arm).
fn lift_row(
    api: *const InspectApi,
    modh: *mut std::os::raw::c_void,
    alias: &str,
    keep_active: bool,
) -> (*mut PHInstance, *mut Inspector) {
    let ph = ph_instance_construct(
        api,
        modh,
        Some(alias),
        0,
        std::ptr::null(),
        std::ptr::null(),
    )
    .expect("P3m: instantiate leg live");
    // SAFETY: the handler pin is live (get_handler reads the seated iv);
    // field copy, no ownership transfer.
    let pin = ph.get_handler();
    if keep_active {
        // SAFETY: `pin` live; cell write.
        unsafe { (*pin).add_global_ref() };
    }
    // SAFETY: `ph` is a live value PHInstance; Box::leak lifts it onto
    // the heap exactly like the ground `new PHInstance` + the cc:1359
    // push; no ownership transfer.
    let ptr = Box::leak(Box::new(ph));
    (ptr, pin)
}

/// The vectorize routing arms assert against a PHVector: the rows are the
/// same raw pointers the ilist carried (ground `vector<PHInstance*>`
/// posture — identity, not just length).
fn vec_ptrs(v: &PHVector) -> Vec<*mut PHInstance> {
    v.vec.clone()
}

// ---------------------------------------------------------------------------
// (a) TrafficPig::vectorize — cc:918-947
// ---------------------------------------------------------------------------
#[test]
fn traffic_pig_vectorize_routes_packet_and_control() {
    seat_iv();
    let modh = dummy_module();

    let api_pkt = carrier_api(InspectorType::Packet);
    let api_ctl = carrier_api(InspectorType::Control);
    let api_pas = carrier_api(InspectorType::Passive);

    let (row_pkt, _) = lift_row(api_pkt, modh, "pkt1", true);
    let (row_ctl, _) = lift_row(api_ctl, modh, "ctl1", true);
    let (row_pas, _) = lift_row(api_pas, modh, "pas1", true);

    let mut pig = TrafficPig::new();
    pig.base.ilist.push(row_pkt);
    pig.base.ilist.push(row_pas); // cc:925 — dropped (no vector)
    pig.base.ilist.push(row_ctl);

    pig.vectorize();

    // cc:926 — IT_PACKET -> packet; cc:928 — IT_CONTROL -> control.
    assert_eq!(
        vec_ptrs(&pig.packet),
        vec![row_pkt],
        "(a) cc:926 IT_PACKET routed to packet"
    );
    assert_eq!(
        vec_ptrs(&pig.control),
        vec![row_ctl],
        "(a) cc:928 IT_CONTROL routed to control"
    );

    // Drain + free the pins through the ground dtor chain (base destroy:
    // dump_handler per row, then Box::from_raw per row) so the seats end
    // clean; the passive row routes too (dump_handler has no type gate on
    // the walk).
    pig.base.destroy();
    assert!(pig.base.ilist.is_empty(), "(a) destroy drained ilist");
    teardown_iv();
}

// ---------------------------------------------------------------------------
// (b) GlobalPig::vectorize — cc:959-1003
// ---------------------------------------------------------------------------
#[test]
fn global_pig_vectorize_routes_all_arms() {
    seat_iv();
    let modh = dummy_module();

    let api_file = carrier_api(InspectorType::Passive); // alias file_id
    let api_probe = carrier_api(InspectorType::Probe);
    let api_pfirst = carrier_api(InspectorType::ProbeFirst);
    let api_ctl = carrier_api(InspectorType::Control);
    let api_flow = carrier_api(InspectorType::Stream);
    let api_pas = carrier_api(InspectorType::Passive); // no file_id

    let (row_file, _) = lift_row(api_file, modh, FILE_ID, true);
    let (row_probe, _) = lift_row(api_probe, modh, "pr1", true);
    let (row_pfirst, _) = lift_row(api_pfirst, modh, "pf1", true);
    let (row_ctl_appid, _) = lift_row(api_ctl, modh, "appid", true);
    let (row_ctl_other, _) = lift_row(api_ctl, modh, "oth", true);
    let (row_flow, _) = lift_row(api_flow, modh, "st1", true);
    let (row_pas, _) = lift_row(api_pas, modh, "pas1", true);

    let mut pig = GlobalPig::new();
    // Order matters for the add_control appid-first shuffle (cc:779-790):
    // the non-appid control lands first, then appid takes slot 0.
    pig.base.ilist.push(row_pas); // dropped (passive without file_id)
    pig.base.ilist.push(row_probe);
    pig.base.ilist.push(row_pfirst);
    pig.base.ilist.push(row_ctl_other);
    pig.base.ilist.push(row_ctl_appid);
    pig.base.ilist.push(row_flow);
    pig.base.ilist.push(row_file);

    pig.vectorize();

    // cc:967 — IT_PROBE -> probe.
    assert_eq!(
        vec_ptrs(&pig.probe),
        vec![row_probe],
        "(b) cc:967 IT_PROBE routed to probe"
    );
    // cc:969 — IT_PROBE_FIRST -> probe_first.
    assert_eq!(
        vec_ptrs(&pig.probe_first),
        vec![row_pfirst],
        "(b) cc:969 IT_PROBE_FIRST routed to probe_first"
    );
    // cc:971 — IT_CONTROL -> control.add_control: appid takes slot 0,
    // the old head is preserved (cc:786-787).
    assert_eq!(
        vec_ptrs(&pig.control),
        vec![row_ctl_appid, row_ctl_other],
        "(b) cc:971 add_control put appid at slot 0"
    );
    // cc:973 — IT_STREAM -> flow.
    assert_eq!(
        vec_ptrs(&pig.flow),
        vec![row_flow],
        "(b) cc:973 IT_STREAM routed to flow"
    );
    // cc:965 — IT_PASSIVE + file_id -> file.
    assert_eq!(
        vec_ptrs(&pig.file),
        vec![row_file],
        "(b) cc:965 IT_PASSIVE+file_id routed to file"
    );

    pig.base.destroy();
    assert!(pig.base.ilist.is_empty(), "(b) destroy drained ilist");
    teardown_iv();
}

// ---------------------------------------------------------------------------
// (c) ServicePig::vectorize + add_inspector_to_cache — cc:1021-1080
// ---------------------------------------------------------------------------
#[test]
fn service_pig_vectorize_routes_and_caches() {
    seat_iv();
    let modh = dummy_module();

    let api_bind = carrier_api(InspectorType::Passive);
    let api_pkt = carrier_api(InspectorType::Packet);
    let api_nw = carrier_api(InspectorType::Network);
    let api_flow = carrier_api(InspectorType::Stream);
    let api_wiz = carrier_api(InspectorType::Service);
    let api_svc = carrier_api(InspectorType::Service);

    let (row_bind, pin_bind) = lift_row(api_bind, modh, BIND_ID, true);
    let (row_pkt, _) = lift_row(api_pkt, modh, "pk1", true);
    let (row_nw, _) = lift_row(api_nw, modh, "nw1", true);
    let (row_flow, _) = lift_row(api_flow, modh, "st1", true);
    let (row_wiz, pin_wiz) = lift_row(api_wiz, modh, WIZ_ID, true);
    let (row_svc, pin_svc) = lift_row(api_svc, modh, "sv1", true);

    let mut pig = ServicePig::new();
    pig.base.ilist.push(row_bind);
    pig.base.ilist.push(row_pkt);
    pig.base.ilist.push(row_nw);
    pig.base.ilist.push(row_flow);
    pig.base.ilist.push(row_wiz);
    pig.base.ilist.push(row_svc);

    // --- Pass 1: no proto seam (None = the ground find-miss arm).
    pig.vectorize(None);

    // cc:1039 — IT_PASSIVE+bind_id -> binder (the raw handler pin).
    assert!(
        !pig.binder.is_null() && pig.binder == pin_bind,
        "(c) cc:1039 binder = the passive+binder handler pin"
    );
    // cc:1045 — IT_SERVICE+wiz_id -> wizard.
    assert!(
        !pig.wizard.is_null() && pig.wizard == pin_wiz,
        "(c) cc:1045 wizard = the service+wiz_id handler pin"
    );
    // cc:1041 — IT_PACKET -> packet.
    assert_eq!(
        vec_ptrs(&pig.packet),
        vec![row_pkt],
        "(c) cc:1041 IT_PACKET routed to packet"
    );
    // cc:1043 — IT_NETWORK -> network.
    assert_eq!(
        vec_ptrs(&pig.network),
        vec![row_nw],
        "(c) cc:1043 IT_NETWORK routed to network"
    );
    // cc:1044 — IT_STREAM -> dropped (break arm).
    assert_eq!(
        vec_ptrs(&pig.service),
        vec![row_svc],
        "(c) cc:1045 non-wizard IT_SERVICE routed to service"
    );

    // cc:1056-1058 cache rebuild — the carrier service seat is "file"
    // (FILE_INSPECT_API cc:164). The rebuild pass walks ALL ilist rows:
    // the wizard row is Service-type WITH a service seat, so it caches
    // too (the ground's cc:1058 loop has no wizard filter); last writer
    // wins on the shared "file" key.
    assert_eq!(
        pig.inspector_cache_by_service.get("file"),
        Some(&pin_svc),
        "(c) cc:1058 cache_by_service holds the last service row's pin"
    );
    assert!(
        pig.inspector_cache_by_id.is_empty(),
        "(c) cc:1027 id cache empty on the find-miss arm (proto None)"
    );

    // --- Pass 2: real proto seam — "unknown" first (id 0 =
    // UNKNOWN_PROTOCOL_ID, the ground's own seed), then "file".
    let mut proto = ProtocolReference::new();
    proto.add("unknown");
    let fid = proto.add("file");
    assert_ne!(fid, 0, "(c) test setup: file resolved to a real id");

    pig.vectorize(Some(&proto));

    // cc:1025-1028 — the find hit arms the id-keyed insert.
    assert_eq!(
        pig.inspector_cache_by_id.get(&fid),
        Some(&pin_svc),
        "(c) cc:1027 id cache filled on the find hit"
    );
    // The routing legs are stable across a re-vectorize (the ground
    // re-routes; the vectors append — the cc:1056 clear only touches the
    // caches).
    assert_eq!(
        pig.packet.vec.len(),
        2,
        "(c) re-vectorize appends (ground re-routes without clear)"
    );

    pig.base.destroy();
    assert!(pig.base.ilist.is_empty(), "(c) destroy drained ilist");
    teardown_iv();
}

// ---------------------------------------------------------------------------
// (d) create_*_group faces — cc:1181-1198: non-null pointers.
// ---------------------------------------------------------------------------
#[test]
fn create_group_faces_return_non_null() {
    let g = InspectorManager::create_global_group();
    let s = InspectorManager::create_service_group();
    let t = InspectorManager::create_traffic_group();
    assert!(!g.is_null(), "(d) cc:1181 create_global_group non-null");
    assert!(!s.is_null(), "(d) cc:1187 create_service_group non-null");
    assert!(!t.is_null(), "(d) cc:1195 create_traffic_group non-null");

    // Free the empty pigs (the ground `delete gp` on a fresh pig: the
    // base dtor body with an empty ilist + the member teardowns).
    InspectorManager::delete_group_global(g);
    InspectorManager::delete_group_service(s);
    InspectorManager::delete_group_traffic(t);
}

// ---------------------------------------------------------------------------
// (e) delete_group_* frees the pig — the dtor chain runs: rows consumed +
// pins routed through dump_handler (the trash seats are its only writer).
// ---------------------------------------------------------------------------
#[test]
fn delete_group_faces_run_the_dtor_chain() {
    seat_iv();
    let modh = dummy_module();

    // (e1) traffic: create -> route -> delete; the delete runs the base
    // destroy (dump_handler per row -> trash seats).
    let t = InspectorManager::create_traffic_group();
    assert!(!t.is_null());
    let api_pkt = carrier_api(InspectorType::Packet);
    let (row_pkt, _) = lift_row(api_pkt, modh, "pkt1", true);
    {
        // SAFETY: `t` is the Box::into_raw'd TrafficPig from
        // create_traffic_group (P3m face contract); the mutable borrow
        // is exclusive and ends before the delete face recovers the Box.
        let pig = unsafe { &mut *(t as *mut TrafficPig) };
        pig.base.ilist.push(row_pkt);
        pig.vectorize();
        assert_eq!(pig.packet.vec.len(), 1, "(e1) routed before delete");
    }
    InspectorManager::delete_group_traffic(t);
    // dump_handler ran: the active packet pin sits in s_trash (the
    // seats' only writer is dump_handler, P3k).
    assert_eq!(
        trash_seat_len(false),
        1,
        "(e1) cc:1197 delete ran the base dtor body (dump_handler)"
    );

    // (e2) global: create -> delete on a FRESH pig (empty ilist) — the
    // no-op destroy path must not touch the seats or crash.
    let g = InspectorManager::create_global_group();
    InspectorManager::delete_group_global(g);
    assert_eq!(
        trash_seat_len(false),
        1,
        "(e2) empty-ilist delete left the seats alone"
    );

    // (e3) service: create -> vectorize -> delete; the wizard/binder/
    // service pins route through the trash seats via the base dtor body.
    let s = InspectorManager::create_service_group();
    assert!(!s.is_null());
    let api_wiz = carrier_api(InspectorType::Service);
    let (row_wiz, _) = lift_row(api_wiz, modh, WIZ_ID, true);
    {
        // SAFETY: `s` is the Box::into_raw'd ServicePig from
        // create_service_group (P3m face contract); the mutable borrow
        // is exclusive and ends before the delete face recovers the Box.
        let pig = unsafe { &mut *(s as *mut ServicePig) };
        pig.base.ilist.push(row_wiz);
        pig.vectorize(None);
        assert!(
            !pig.wizard.is_null(),
            "(e3) wizard routed before delete"
        );
    }
    InspectorManager::delete_group_service(s);
    assert_eq!(
        trash_seat_len(false),
        2,
        "(e3) cc:1190 delete ran the base dtor body (service pin routed)"
    );

    // Reclaim the trashed pins through their api dtor seats (the ground's
    // release_plugins leg) so the iv teardown is clean.
    InspectorManager::empty_trash();
    teardown_iv();
}
