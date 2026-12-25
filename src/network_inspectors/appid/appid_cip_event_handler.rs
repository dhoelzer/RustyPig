//! CIP event handler — port of `network_inspectors/appid/appid_cip_event_handler.{h,cc}`
//! (C41 unit).
//!
//! Ground identity (verified 2026-12-25):
//!   appid_cip_event_handler.h  — 44 L / 1662 B / md5 c0d851ca9c952f7f6e4ee494aa217689
//!   appid_cip_event_handler.cc — 118 L / 3998 B / md5 e8157783430f52f881810528a5878a35
//!
//! Ground faces:
//!   h:30-44  class CipEventHandler : public snort::DataHandler
//!              ctor h:33-35 `CipEventHandler(AppIdInspector&) : DataHandler(MOD_NAME), inspector(inspector)`
//!              h:37   `void handle(snort::DataEvent&, snort::Flow*) override;`
//!              h:40   `static void client_handler(AppIdSession&);`
//!              h:41   `static void service_handler(const snort::Packet&, AppIdSession&);`
//!              h:43   `AppIdInspector& inspector;`
//!   cc:31-37 client_handler: set_client_id(APP_ID_CIP); set_client_detected();
//!                             set_client_inferred_service_id(APP_ID_CIP);
//!   cc:39-61 service_handler: direction select (p.is_from_client() cc:44-48 vs cc:50-55),
//!                             then set_server_info(*ip, port, group) cc:57,
//!                             set_service_id(APP_ID_CIP, asd.get_odp_ctxt()) cc:58,
//!                             set_service_detected() cc:59.
//!   cc:63-118 handle(): guard chain + static_cast<CipEvent&> dispatch (see walls below).
//!
//! Pattern: the extractor_ssh.rs DataHandler port (commit 0ea51dbd) —
//!   typed-handler struct impls the port DataHandler trait, overrides handle(),
//!   companion free fns carry the session-dependent bodies (ssh_version_handle_into,
//!   extractor_ssh.rs:1079-1086).
//!
//! DOCUMENTED DEFERRALS (measured, this unit):
//! 1. The ground ctor seat `AppIdInspector& inspector` (h:43) is used ONLY by the
//!    cc:102 debug leg (`inspector.get_ctxt().config.log_all_sessions`). `get_ctxt()`
//!    is DOCUMENTED-DEFERRED on the port AppIdInspector (appid_inspector.rs —
//!    "AppIdContext not ported"), and the whole debug leg is deferred (wall 6).
//!    The port struct therefore rides only the module-name seat.
//! 2. `handle()` cannot reach a `CipEvent`: the port `CipEvent` (src/pub_sub/
//!    cip_events.rs) does NOT impl the port `framework::data_bus::DataEvent` trait
//!    (deviation #1 of that port: "the C base snort::DataEvent has NO Rust analog
//!    ... nothing in the port publishes or subscribes data-bus events yet"), and
//!    its `get_packet()`/`get_event_data()` ride opaque `*const u8` seats while the
//!    ground needs `const Packet*`/`const CipEventData*`. The ground cc:84
//!    `static_cast<CipEvent&>(event)` leg is therefore UNREACHABLE — handle()
//!    ports only the null-flow guard (cc:64-65) and the trait dispatch stays live
//!    (same posture as the ssh handlers, whose bodies rode companion fns).
//! 3. cc:67 `appid_api.get_appid_session(*flow)` — WALL: the port AppidApi
//!    (appid_api.rs) is a bare stub; no session-lookup face exists.
//! 4. cc:72-73 `pkt_thread_odp_ctxt` guard — WALL: no thread-local ODP-context
//!    seat exists in the port (grep: pkt_thread_odp_ctxt appears only as a
//!    doc/fold reference, e.g. appid_session.rs:755-761 folds it to false).
//! 5. cc:75-76 `get_session_flags(APPID_SESSION_DISCOVER_APP | APPID_SESSION_SPECIAL_MONITORED)`
//!    guard — NOT ported: the session is a companion-fn PARAMETER here (handle()
//!    cannot resolve one, wall 3), so the guard has no seat; the companion fns
//!    run unguarded. (The constants exist: appid_types.rs:205, :163.)
//! 6. cc:96-98 `get_cip_matchers().get_cip_payload_id(event_data)` + `set_payload_id`
//!    — WALLS: no CipMatchChecker port (CIP service inspector never landed) and no
//!    `set_payload_id` face (grep: zero hits). cc:98-99 `set_ss_application_ids`
//!    is ported (appid_session.rs:950) but its payload_id input is unavailable.
//! 7. cc:101-117 the change_bits/appidDebug/publish/CPU-profiling tail — WALLS:
//!    `inspector.get_ctxt().config.log_all_sessions` (AppIdContext unported),
//!    `is_appid_cpu_profiler_running` (DOCUMENTED-DEFERRED, appid_config.rs:331),
//!    `publish_appid_event(change_bits, *p)` (only the flags-only
//!    `publish_appid_event_flags` face exists, appid_session.rs:1246).
//! 8. cc:57 `asd.set_server_info(*ip, ...)` — the ground dereferences the raw
//!    `const SfIp*` from `get_dst()/get_src()` UNCONDITIONALLY (UB when the
//!    IpApi type is IAT_NONE). The port accessors return `Option<&SfIp>`
//!    (ip_api.rs:201-216), so the port SKIPS set_server_info when the address
//!    is unset; cc:58-59 still run (faithful on the only path the ground
//!    itself does not make UB).

use crate::framework::data_bus::{DataEvent, DataHandler};
use crate::network_inspectors::appid::appid_inspector::AppIdInspector;
use crate::network_inspectors::appid::appid_session::AppIdSession;
use crate::network_inspectors::appid::appid_session_api::APP_ID_CIP;
use crate::protocols::packet::Packet;

/// The ground's `MOD_NAME` (appid_module.h:47 `#define MOD_NAME "appid"`) —
/// the module-name seat the ctor passes to `DataHandler(MOD_NAME)` (h:34).
/// Same byte-seat convention as extractor_ssh.rs (SSH_HANDLER_MODULE_NAME).
pub const CIP_HANDLER_MODULE_NAME: &[u8] = b"appid\0";

/// Ground h:30-44 — `class CipEventHandler : public snort::DataHandler`.
/// The ctor seat `AppIdInspector& inspector` (h:43) is a documented wall
/// (wall 1 above: its only ground use is the deferred cc:102 debug leg), so
/// the struct carries the module name only — the same owner-seat posture as
/// the ssh handler ports (extractor_ssh.rs SshVersionHandler).
pub struct CipEventHandler {
    module_name: *const i8,
}

impl CipEventHandler {
    /// Ground h:33 `CipEventHandler(AppIdInspector& inspector)` — the ctor
    /// signature keeps the ground face; the reference seat is not retained
    /// (wall 1: unused outside the deferred debug leg).
    pub fn new(_inspector: &AppIdInspector) -> Self {
        Self {
            module_name: CIP_HANDLER_MODULE_NAME.as_ptr() as *const i8,
        }
    }
}

impl DataHandler for CipEventHandler {
    /// Ground h:37 `void handle(snort::DataEvent&, snort::Flow*) override;` —
    /// ground cc:63-118. Only the null-flow guard (cc:64-65) is reachable
    /// (walls 2-7 above); the session-dispatch body rides the companion
    /// free fns `cip_client_handler` / `cip_service_handler` (the
    /// ssh_version_handle_into posture, extractor_ssh.rs:1079-1086).
    fn handle(&mut self, _event: &mut dyn DataEvent, _flow: *mut std::ffi::c_void) {
        // cc:64-65 `if (!flow) return;`
        if _flow.is_null() {
            return;
        }
        // cc:67 `AppIdSession* asd = appid_api.get_appid_session(*flow);` — WALL
        // (wall 3: AppidApi is a bare stub; no session-lookup face). The
        // cc:69-70 null check + the cc:72-117 dispatch chain stay deferred.
    }

    /// data_bus.h:84 — the ground ctor's `DataHandler(MOD_NAME)` leg (h:34).
    fn module_name(&self) -> *const i8 {
        self.module_name
    }
}

/// Companion client face: ground cc:31-37
/// `void CipEventHandler::client_handler(AppIdSession& asd)` —
/// set_client_id(APP_ID_CIP); set_client_detected();
/// set_client_inferred_service_id(APP_ID_CIP);
pub fn cip_client_handler(asd: &mut AppIdSession) {
    asd.set_client_id(APP_ID_CIP);
    asd.set_client_detected();
    asd.set_client_inferred_service_id(APP_ID_CIP);
}

/// Companion service face: ground cc:39-61
/// `void CipEventHandler::service_handler(const snort::Packet& p, AppIdSession& asd)`.
/// Direction select: cc:44-48 from-client (dst ip, dp, egress group) vs
/// cc:50-55 from-server (src ip, sp, ingress group); then cc:57-59.
/// Wall 8 documented above: the unset-address (IAT_NONE) leg SKIPS the
/// cc:57 set_server_info call instead of the ground's raw-pointer deref UB.
pub fn cip_service_handler(p: &Packet, asd: &mut AppIdSession) {
    // cc:44 `if (p.is_from_client())`
    if p.is_from_client() {
        // cc:45-47 ip = p.ptrs.ip_api.get_dst(); port = p.ptrs.dp; group = p.get_egress_group();
        if let Some(ip) = p.ptrs.ip_api.get_dst() {
            asd.set_server_info(*ip, p.ptrs.dp, p.get_egress_group());
        }
    } else {
        // cc:51-53 ip = p.ptrs.ip_api.get_src(); port = p.ptrs.sp; group = p.get_ingress_group();
        if let Some(ip) = p.ptrs.ip_api.get_src() {
            asd.set_server_info(*ip, p.ptrs.sp, p.get_ingress_group());
        }
    }
    // cc:58 asd.set_service_id(APP_ID_CIP, asd.get_odp_ctxt()); — the port
    // set_service_id reads self.odp_ctxt internally (E0502 fold documented
    // at appid_session.rs:357-368; all 28 ground call sites pass the
    // session's own context).
    asd.set_service_id(APP_ID_CIP);
    // cc:59 asd.set_service_detected();
    asd.set_service_detected();
}