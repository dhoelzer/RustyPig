//! snort3-rust: a functional, behavior-compatible Rust port of Snort 3
//! (https://github.com/snort3/snort3, C++).
//!
//! The module tree mirrors the original `src/` layout. Currently ported:
//!   helpers::{bitop, boyer_moore, base64_encoder, ring (RingLogic/Ring), utf}
//! See KNOWN DEVIATIONS.md for audited departures from the C++ original.

// The crate mirrors the original src/ layout, which includes a `main/` module
// (policy, config); rustc reserves that name for binary crates.
#![allow(special_module_name)]

pub mod codecs;
pub mod file_api;
pub mod framework;
pub mod hash;
pub mod helpers;
pub mod log;
pub mod lua;
pub mod mime;
pub mod parser;
pub mod packet_io;
pub mod ports;
pub mod sfip;
pub mod utils;
pub mod main;
pub mod detection;
pub mod target_based;
pub mod time;
pub mod ips_options;
pub mod filters;
pub mod flow;
pub mod tracer;
pub mod memory;
pub mod service_inspectors;  // row 72 — service_inspectors/dns/dns_config.cc (34 L) + .h (35 L)
pub mod pub_sub;  // row 75 — pub_sub/http_body_event.cc (32 L) + .h (49 L), md5 0abf9864ce769b90290323fd8bbe0700 / 3e14ceb1800350b254c62db4551e170c
pub mod policy_selectors;  // row 77 — policy_selectors/tenant_selector/tenant_selection.cc (40 L) + .h (40 L), md5 5c98acdfb85a1deeabdf686103336fbd / 5b9fcaab764fcc7b9505ba064e06dc38
pub mod network_inspectors;  // row 85 — network_inspectors/appid/detector_plugins/ssh_patterns.cc (50 L) + .h (51 L)
pub mod stream;  // row 90 — stream/tcp/tcp_stream_config.cc (76 L) + .h (69 L), opens stream/ + stream/tcp/
pub mod dump_config;  // row 104 — dump_config/config_output.cc (35 L) + .h (38 L), md5 ac2468cc8041848d5485b6d854f5d808 / b33e8da2c3bb3e5dde011400b8fbf9d4, opens dump_config/
pub mod mitigator;  // row 107 — mitigator/mitigator_context_processor.cc (90 L) + .h (51 L), md5 8de0b805df1ae1bd82e97e3343b35603 / 543dcf99b44b912c60566466d8554728, opens mitigator/
pub mod latency;  // row 115 — latency/latency_config.h (40 L) + packet_latency_config.h (45 L) + rule_latency_config.h (48 L), md5 7ea04cecad07d319e70c05f6bbdd2aaa / 507ad4cbffcdb5dd4498dbebd8f759be / 00c9aaebc8fa7ca46625f23801fcdcae, opens latency/

pub mod catch;
pub mod profiler;
pub mod actions;
pub mod connectors;  // row 130 — profiler/profiler_nodes.h (116 L), md5 bb08b173198fe9790361993a47acedf5, opens profiler/
pub mod decompress;
pub mod host_tracker;
pub mod js_norm;
pub mod loggers;
pub mod managers;
pub mod mp_transport;
pub mod mp_transport/mp_unix_transport;
pub mod network_inspectors/appid/appid_utils;
pub mod network_inspectors/appid/client_plugins;
pub mod network_inspectors/appid/service_plugins;
pub mod network_inspectors/arp_spoof;
pub mod network_inspectors/binder;
pub mod network_inspectors/packet_capture;
pub mod network_inspectors/port_scan;
pub mod network_inspectors/reputation;
pub mod network_inspectors/rna;
pub mod network_inspectors/snort_ml;
pub mod payload_injector;
pub mod protocols;
pub mod search_engines;
pub mod service_inspectors/cip;
pub mod service_inspectors/dnp3;
pub mod service_inspectors/ftp_telnet;
pub mod service_inspectors/gtp;
pub mod service_inspectors/iec104;
pub mod service_inspectors/imap;
pub mod service_inspectors/mms;
pub mod service_inspectors/mms/tpkt;
pub mod service_inspectors/modbus;
pub mod service_inspectors/netflow;
pub mod service_inspectors/opcua;
pub mod service_inspectors/pop;
pub mod service_inspectors/s7commplus;
pub mod service_inspectors/sip;
pub mod service_inspectors/smtp;
pub mod service_inspectors/socks;
pub mod service_inspectors/ssh;
pub mod service_inspectors/tlv_pdu;
pub mod sfrt;
pub mod side_channel;
pub mod stream/base;
pub mod stream/icmp;
pub mod stream/ip;
pub mod stream/user;
pub mod trace;
