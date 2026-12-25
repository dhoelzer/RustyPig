// appid_stats helpers - ported from network_inspectors/appid/appid_stats.h

// Ground appid_stats.h:34-39 `struct AppIdStatRecord`.
/// Ground h:35 `std::string app_name;`.
/// Ground h:36 `uint64_t initiator_bytes = 0;`.
/// Ground h:37 `uint64_t responder_bytes = 0;`.
#[derive(Clone, Debug)]
pub struct AppIdStatRecord {
    pub app_name: String,
    pub initiator_bytes: u64,
    pub responder_bytes: u64,
}

impl AppIdStatRecord {
    /// Ground h:38 `AppIdStatRecord(const char*, uint64_t, uint64_t)`.
    pub fn new(app_name: &str, initiator_bytes: u64, responder_bytes: u64) -> Self {
        Self {
            app_name: app_name.to_string(),
            initiator_bytes,
            responder_bytes,
        }
    }
}

/// Ground h:41-51 `struct StatsBucket`.
#[derive(Clone, Debug, Default)]
pub struct StatsBucket {
    /// Ground h:42 `time_t start_time = 0;`.
    pub start_time: i64,
    /// Ground h:43 `std::map<AppId, AppIdStatRecord> apps_tree;`.
    pub apps_tree: std::collections::BTreeMap<crate::network_inspectors::appid::application_ids::AppId, AppIdStatRecord>,
    /// Ground h:44-47 `struct { size_t tx_byte_cnt; size_t rx_byte_cnt; } totalStats;`.
    pub total_stats: TotalStats,
    /// Ground h:48 `uint32_t app_record_cnt = 0;`.
    pub app_record_cnt: u32,
}

/// Ground h:44-47 anonymous struct inside StatsBucket.
#[derive(Clone, Debug, Default)]
pub struct TotalStats {
    /// Ground h:45 `size_t tx_byte_cnt = 0;`.
    pub tx_byte_cnt: usize,
    /// Ground h:46 `size_t rx_byte_cnt = 0;`.
    pub rx_byte_cnt: usize,
}

/// Ground h:53+ `class AppIdStatistics` — DOCUMENTED-DEFERRED (needs stats::Builder, AppIdConfig, AppIdSession).
/// Ground h:73 `initialize_manager`, h:74 `get_stats_manager`, h:75 `cleanup`, h:76 `update`, h:77 `flush` — DOCUMENTED-DEFERRED.

/// Stub struct kept for mod.rs compatibility.
pub struct AppIdStats;

impl AppIdStats {
    pub fn new() -> Self { Self }
}

