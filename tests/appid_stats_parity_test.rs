// appid_stats parity test — port of ground appid_stats.h data structures.
use snort3::network_inspectors::appid::appid_stats::{AppIdStatRecord, StatsBucket, TotalStats};

#[test]
fn stat_record_new() {
    let rec = AppIdStatRecord::new("HTTP", 100, 200);
    assert_eq!(rec.app_name, "HTTP");
    assert_eq!(rec.initiator_bytes, 100);
    assert_eq!(rec.responder_bytes, 200);
}

#[test]
fn stats_bucket_default() {
    let bucket = StatsBucket::default();
    assert_eq!(bucket.start_time, 0);
    assert_eq!(bucket.app_record_cnt, 0);
    assert_eq!(bucket.total_stats.tx_byte_cnt, 0);
    assert_eq!(bucket.total_stats.rx_byte_cnt, 0);
    assert!(bucket.apps_tree.is_empty());
}

#[test]
fn stats_bucket_with_records() {
    let mut bucket = StatsBucket::default();
    bucket.start_time = 1000;
    bucket.apps_tree.insert(676, AppIdStatRecord::new("HTTP", 50, 60));
    bucket.app_record_cnt = 1;
    assert_eq!(bucket.apps_tree.len(), 1);
    assert_eq!(bucket.app_record_cnt, 1);
}

#[test]
fn total_stats_default() {
    let ts = TotalStats::default();
    assert_eq!(ts.tx_byte_cnt, 0);
    assert_eq!(ts.rx_byte_cnt, 0);
}
