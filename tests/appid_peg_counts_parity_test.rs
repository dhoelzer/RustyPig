// appid_peg_counts parity test — port of ground appid_peg_counts.h/.cc.
use snort3::network_inspectors::appid::appid_peg_counts::{AppIdPegCounts, AppIdDynamicPeg, NUM_APPID_DETECTOR_PEGS};
use std::collections::HashMap;

#[test]
fn peg_counts_init_cleanup() {
    let mut peg_ids = HashMap::new();
    peg_ids.insert(676, "HTTP".to_string());
    peg_ids.insert(683, "IMAP".to_string());
    AppIdPegCounts::init_pegs(&peg_ids);
    // After init, inc should work without panic.
    AppIdPegCounts::inc_service_count(676);
    AppIdPegCounts::cleanup_pegs();
}

#[test]
fn peg_counts_inc_service() {
    let mut peg_ids = HashMap::new();
    peg_ids.insert(676, "HTTP".to_string());
    AppIdPegCounts::init_pegs(&peg_ids);
    AppIdPegCounts::inc_service_count(676);
    // Unknown app goes to unknown_appids_peg — no panic.
    AppIdPegCounts::inc_service_count(9999);
    AppIdPegCounts::cleanup_pegs();
}

#[test]
fn peg_counts_inc_all_types() {
    let mut peg_ids = HashMap::new();
    peg_ids.insert(676, "HTTP".to_string());
    AppIdPegCounts::init_pegs(&peg_ids);
    AppIdPegCounts::inc_service_count(676);
    AppIdPegCounts::inc_client_count(676);
    AppIdPegCounts::inc_payload_count(676);
    AppIdPegCounts::inc_user_count(676);
    AppIdPegCounts::inc_misc_count(676);
    AppIdPegCounts::inc_referred_count(676);
    AppIdPegCounts::cleanup_pegs();
}

#[test]
fn peg_counts_inc_without_init() {
    // No init — inc should be a no-op, not panic.
    AppIdPegCounts::inc_service_count(676);
    AppIdPegCounts::inc_client_count(676);
}

#[test]
fn dynamic_peg_default_and_zero() {
    let mut peg = AppIdDynamicPeg::default();
    assert!(peg.all_zeros());
    peg.stats[0] = 5;
    assert!(!peg.all_zeros());
    peg.zero_out();
    assert!(peg.all_zeros());
}
