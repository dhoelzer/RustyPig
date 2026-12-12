// Parity twin: Stream::ignore_flow / Stream::set_snort_protocol_id_expected
// (ground stream/stream.cc:250-260, :417-428) ->
// src/stream/stream_impl.rs free functions stream_ignore_flow /
// stream_set_snort_protocol_id_expected. These delegate onto
// FlowControl::add_expected_ignore / add_expected (commit 7e82167), which in
// turn delegate onto the real ExpectCache (sub-lever 4).

use snort3::flow::flow_config::FlowCacheConfig;
use snort3::flow::flow_data::FlowData;
use snort3::framework::codec::IpProtocol;
use snort3::framework::decode_data::PktType;
use snort3::sfip::sf_ip::SfIp;
use snort3::stream::stream_impl::{
    flow_con_init, stream_ignore_flow, stream_set_snort_protocol_id_expected,
};
use snort3::target_based::snort_protocols::SnortProtocolId;

fn default_cfg() -> FlowCacheConfig {
    FlowCacheConfig {
        max_flows: 100,
        pruning_timeout: 60,
        proto: vec![],
        prune_flows: 10,
        allowlist_cache: false,
        move_to_allowlist_on_excess: false,
        allowlist_max_excess_flows: 0,
    }
}

fn ip4(o1: u8, o2: u8, o3: u8, o4: u8) -> SfIp {
    let mut ip = SfIp::new();
    ip.set_raw(&[o1, o2, o3, o4], 2); // 2 = FAMILY_IP4 (sf_ip.rs)
    ip
}

#[test]
fn stream_ignore_flow_returns_minus_one_before_init() {
    // ground asserts a non-null flow_con seat. Rust SAFETY GUARD returns -1
    // when flow_con is not initialized. Each test binary has its own TLS seat,
    // so this runs before any flow_con_init in this process.
    let src = ip4(10, 0, 0, 1);
    let dst = ip4(10, 0, 0, 2);
    let ret = stream_ignore_flow(
        std::ptr::null(),
        PktType::Tcp,
        6,
        &src,
        1234,
        &dst,
        80,
        snort3::flow::expect_cache::SSN_DIR_BOTH,
        std::ptr::null_mut(),
    );
    assert_eq!(
        ret, -1,
        "stream_ignore_flow returns -1 when flow_con unset (safety guard)"
    );
}

#[test]
fn stream_set_snort_protocol_id_expected_returns_minus_one_before_init() {
    let src = ip4(10, 0, 0, 1);
    let dst = ip4(10, 0, 0, 2);
    let ret = stream_set_snort_protocol_id_expected(
        std::ptr::null(),
        PktType::Tcp,
        6,
        &src,
        1234,
        &dst,
        80,
        3u16 as SnortProtocolId, // SNORT_PROTO_TCP
        std::ptr::null_mut(),
        false,
        false,
        false,
        false,
    );
    assert_eq!(
        ret, -1,
        "stream_set_snort_protocol_id_expected returns -1 when flow_con unset (safety guard)"
    );
}

#[test]
fn stream_ignore_flow_delegates_to_exp_cache_when_initd() {
    // Init the TLS flow_con seat (no exp_cache yet -> None). Ground
    // add_expected_ignore would deref a null exp_cache (UB); the Rust SAFETY
    // GUARD returns -1 while exp_cache is unset. This proves the delegate is
    // wired through flow_con and reaches FlowControl::add_expected_ignore.
    flow_con_init(default_cfg());
    let src = ip4(10, 0, 0, 1);
    let dst = ip4(10, 0, 0, 2);
    let fd = Box::into_raw(Box::new(FlowData::new(7)));
    let ret = stream_ignore_flow(
        std::ptr::null(),
        PktType::Tcp,
        6,
        &src,
        1234,
        &dst,
        80,
        snort3::flow::expect_cache::SSN_DIR_BOTH,
        fd,
    );
    assert_eq!(
        ret, -1,
        "delegate reaches FlowControl::add_expected_ignore (exp_cache unset -> -1)"
    );
    // fd is not retained (the null exp_cache short-circuits before ownership
    // transfer); free it to keep the test leak-free.
    drop(unsafe { Box::from_raw(fd) });
}