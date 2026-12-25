// appid_cpu_profile_table helpers - ported from network_inspectors/appid/appid_cpu_profile_table.h

// Ground appid_cpu_profile_table.h:40-43 `enum AppidCPUProfilerOutputType`.
/// Ground h:41 `OUPUT_LOGFILE = 0` (ground spelling preserved).
pub const APPID_CPU_PROFILER_OUTPUT_LOGFILE: u8 = 0;
/// Ground h:42 `OUTPUT_CONSOLE`.
pub const APPID_CPU_PROFILER_OUTPUT_CONSOLE: u8 = 1;

// Ground appid_cpu_profile_table.h:44-45 constants.
/// Ground h:44 `APPID_CPU_PROFILER_DEFAULT_DISPLAY_ROWS 100`.
pub const APPID_CPU_PROFILER_DEFAULT_DISPLAY_ROWS: usize = 100;
/// Ground h:45 `APPID_CPU_PROFILER_MAX_DISPLAY_ROWS 2000`.
pub const APPID_CPU_PROFILER_MAX_DISPLAY_ROWS: usize = 2000;

// Ground appid_cpu_profile_table.h:47-51 `enum AppidCpuTableDisplayStatus`.
/// Ground h:48 `DISPLAY_SUCCESS = 0`.
pub const APPID_CPU_TABLE_DISPLAY_SUCCESS: u8 = 0;
/// Ground h:49 `DISPLAY_ERROR_TABLE_EMPTY`.
pub const APPID_CPU_TABLE_DISPLAY_ERROR_TABLE_EMPTY: u8 = 1;
/// Ground h:50 `DISPLAY_ERROR_APPID_PROFILER_RUNNING`.
pub const APPID_CPU_TABLE_DISPLAY_ERROR_APPID_PROFILER_RUNNING: u8 = 2;

// Ground appid_cpu_profile_table.h:52-62 `struct AppidCPUProfilerStats`.
/// Ground h:53 `std::string app_name;`.
/// Ground h:54 `uint64_t processing_time = 0;`.
/// Ground h:55 `uint64_t processed_packets = 0;`.
/// Ground h:56 `uint32_t per_appid_sessions = 0;`.
/// Ground h:57 `uint64_t max_processing_time_per_session = 0;`.
/// Ground h:58 `uint64_t max_processed_pkts_per_session = 0;`.
#[derive(Clone, Debug)]
pub struct AppidCPUProfilerStats {
    pub app_name: String,
    pub processing_time: u64,
    pub processed_packets: u64,
    pub per_appid_sessions: u32,
    pub max_processing_time_per_session: u64,
    pub max_processed_pkts_per_session: u64,
}

impl AppidCPUProfilerStats {
    /// Ground h:60-62 constructor.
    pub fn new(
        app_name: &str,
        processing_time: u64,
        processed_packets: u64,
        per_appid_sessions: u32,
    ) -> Self {
        Self {
            app_name: app_name.to_string(),
            processing_time,
            processed_packets,
            per_appid_sessions,
            max_processing_time_per_session: processing_time,
            max_processed_pkts_per_session: processed_packets,
        }
    }
}

// Ground appid_cpu_profile_table.h:64+ `class AppidCPUProfilingManager` — DOCUMENTED-DEFERRED (needs mutex, AppIdSession, OdpContext, ControlConn).
// Ground h:66 `AppidCPUProfilingTable = std::unordered_map<AppId, AppidCPUProfilerStats>` — DOCUMENTED-DEFERRED.
// Ground h:68 `AppidCPUProfilingManager()`, h:69 `void cleanup()` — DOCUMENTED-DEFERRED.

/// Stub struct kept for mod.rs compatibility.
pub struct AppIdCpuProfileTable;

impl AppIdCpuProfileTable {
    pub fn new() -> Self { Self }
}

