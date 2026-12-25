// appid_cpu_profile_table parity test — port of ground appid_cpu_profile_table.h data structures.
use snort3::network_inspectors::appid::appid_cpu_profile_table::{
    APPID_CPU_PROFILER_OUTPUT_LOGFILE, APPID_CPU_PROFILER_OUTPUT_CONSOLE,
    APPID_CPU_PROFILER_DEFAULT_DISPLAY_ROWS, APPID_CPU_PROFILER_MAX_DISPLAY_ROWS,
    APPID_CPU_TABLE_DISPLAY_SUCCESS, APPID_CPU_TABLE_DISPLAY_ERROR_TABLE_EMPTY,
    APPID_CPU_TABLE_DISPLAY_ERROR_APPID_PROFILER_RUNNING,
    AppidCPUProfilerStats,
};

#[test]
fn cpu_profile_constants() {
    assert_eq!(APPID_CPU_PROFILER_OUTPUT_LOGFILE, 0);
    assert_eq!(APPID_CPU_PROFILER_OUTPUT_CONSOLE, 1);
    assert_eq!(APPID_CPU_PROFILER_DEFAULT_DISPLAY_ROWS, 100);
    assert_eq!(APPID_CPU_PROFILER_MAX_DISPLAY_ROWS, 2000);
    assert_eq!(APPID_CPU_TABLE_DISPLAY_SUCCESS, 0);
    assert_eq!(APPID_CPU_TABLE_DISPLAY_ERROR_TABLE_EMPTY, 1);
    assert_eq!(APPID_CPU_TABLE_DISPLAY_ERROR_APPID_PROFILER_RUNNING, 2);
}

#[test]
fn cpu_profiler_stats_new() {
    let stats = AppidCPUProfilerStats::new("HTTP", 1000, 500, 10);
    assert_eq!(stats.app_name, "HTTP");
    assert_eq!(stats.processing_time, 1000);
    assert_eq!(stats.processed_packets, 500);
    assert_eq!(stats.per_appid_sessions, 10);
    assert_eq!(stats.max_processing_time_per_session, 1000);
    assert_eq!(stats.max_processed_pkts_per_session, 500);
}
