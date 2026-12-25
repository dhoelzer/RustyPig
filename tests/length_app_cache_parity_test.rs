// length_app_cache LengthAppCache parity test — C36.
use snort3::network_inspectors::appid::length_app_cache::{
    LengthAppCache, LengthKey, LengthSequenceEntry, LENGTH_SEQUENCE_CNT_MAX,
};
use snort3::network_inspectors::appid::app_info_table::APP_ID_NONE;
use snort3::network_inspectors::appid::appid_types::AppIdSessionDirection;
use snort3::framework::codec::ip_protocol::{PROTO_NOT_SET, TCP};

#[test]
fn find_absent_returns_none() {
    // Ground length_app_cache.h:80-87.
    let cache = LengthAppCache::new();
    let key = LengthKey::default();
    assert_eq!(cache.find(&key), APP_ID_NONE);
}

#[test]
fn add_then_find() {
    // Ground length_app_cache.h:89-92 + 80-87.
    let mut cache = LengthAppCache::new();
    let mut key = LengthKey::default();
    key.proto = TCP;
    key.sequence[0] = LengthSequenceEntry {
        direction: AppIdSessionDirection::AppIdFromInitiator,
        length: 100,
    };
    key.sequence_cnt = 1;

    // First add returns true (newly inserted).
    assert!(cache.add(&key, 42));
    // Duplicate add returns false.
    assert!(!cache.add(&key, 99));
    assert_eq!(cache.find(&key), 42);
}

#[test]
fn different_keys_distinct() {
    // Ground map semantics: distinct keys -> distinct entries.
    let mut cache = LengthAppCache::new();
    let mut k1 = LengthKey::default();
    k1.proto = TCP;
    k1.sequence_cnt = 1;
    let mut k2 = LengthKey::default();
    k2.proto = TCP;
    k2.sequence_cnt = 2;

    assert!(cache.add(&k1, 10));
    assert!(cache.add(&k2, 20));
    assert_eq!(cache.find(&k1), 10);
    assert_eq!(cache.find(&k2), 20);
}

#[test]
fn length_key_default_proto_not_set() {
    // Ground length_app_cache.h:40 NSDMI.
    let key = LengthKey::default();
    assert_eq!(key.proto, PROTO_NOT_SET);
    assert_eq!(key.sequence_cnt, 0);
    assert_eq!(key.sequence.len(), LENGTH_SEQUENCE_CNT_MAX);
}
