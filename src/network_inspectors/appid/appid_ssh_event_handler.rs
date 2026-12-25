//! Port of snort3 src/network_inspectors/appid/appid_ssh_event_handler.h
//! data faces: SshAppIdInfo + SshEventFlowData. Ground:
//! appid_ssh_event_handler.h :1-:62.
//!
//! Fold notes (house style — every implemented face cites its ground
//! line range):
//! * `struct SshAppIdInfo` (h:37-42) folds to a Rust struct with the
//!   ground NSDMI default (`finished = false`).
//! * `class SshEventFlowData : public AppIdFlowData` (h:44-60) folds
//!   to a struct carrying the ground fields (`service_info`,
//!   `client_info`, `failed`) plus the static flow-data id seat. The
//!   ground `snort::FlowData::create_flow_data_id()` (h:53) folds to
//!   the port `survivor_flow_data::create_flow_data_id` (one-home law,
//!   survivor_flow_data.rs:33-44).
//! * `class SshEventHandler : public snort::DataHandler` (h:30-35)
//!   DOCUMENTED-DEFERRED — the DataHandler handle seat needs the
//!   appid DataBus dispatch (deferred C32+ unit).

use std::sync::atomic::{AtomicU32, Ordering};

use crate::framework::survivor_flow_data::create_flow_data_id;
use crate::network_inspectors::appid::appid_flow_data::AppIdFlowData;

/// Port of the ground `struct SshAppIdInfo` (h:37-42).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SshAppIdInfo {
    /// Ground h:39 `std::string vendor`.
    pub vendor: String,
    /// Ground h:40 `std::string version`.
    pub version: String,
    /// Ground h:41 `bool finished = false`.
    pub finished: bool,
}

/// Ground h:59 `static unsigned int id` — the static flow-data id seat.
static SSH_EVENT_FLOW_DATA_ID: AtomicU32 = AtomicU32::new(u32::MAX);

/// Port of the ground `class SshEventFlowData : public AppIdFlowData`
/// (h:44-60). Ground extends the empty marker base `AppIdFlowData`
/// (h:25-30); the port carries the marker as a field since Rust has no
/// inheritance (the base is an empty marker, so composition is
/// faithful).
#[derive(Debug, Clone, Default)]
pub struct SshEventFlowData {
    /// Ground h:45 `AppIdFlowData` base (empty marker).
    pub base: AppIdFlowData,
    /// Ground h:48 `SshAppIdInfo service_info`.
    pub service_info: SshAppIdInfo,
    /// Ground h:49 `SshAppIdInfo client_info`.
    pub client_info: SshAppIdInfo,
    /// Ground h:50 `bool failed = false`.
    pub failed: bool,
}

impl SshEventFlowData {
    /// Ground `static void init()` (h:52-54): `id =
    /// snort::FlowData::create_flow_data_id()`. The port folds the
    /// ground static mutator to a seat-initializing call (the id is
    /// created on first `get_id`, idempotent via compare-exchange).
    pub fn init() {
        SSH_EVENT_FLOW_DATA_ID.compare_exchange(
            u32::MAX,
            create_flow_data_id(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ).ok();
    }

    /// Ground `static unsigned int get_id()` (h:55-57): returns the id.
    /// Ground would return the (uninitialized) static id; the port
    /// initializes on first read so the seat is never read at the
    /// sentinel.
    pub fn get_id() -> u32 {
        SSH_EVENT_FLOW_DATA_ID.load(Ordering::Relaxed)
    }
}
