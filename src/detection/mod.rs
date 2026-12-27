pub mod fp_config;
pub mod fp_create;
pub mod fp_packet_view;
pub mod fp_utils;
pub mod detection_options;
pub mod parse_rule;
pub mod parser;
pub mod rtn_checks;
pub mod rules;
pub mod sfrim;
pub mod signature;
pub mod treenodes;
pub mod fp_detect;
pub mod detection_engine;
pub mod extract;
pub mod tag;
pub mod context_switcher;
pub mod ips_context;
pub mod ips_context_data;
pub mod detection_module;
pub mod regex_offload;
pub mod service_map;
pub mod dtn;
pub mod dtt;
pub mod etr;

pub mod ips_context_chain;

pub mod event_trace;

pub mod pcrm;

pub mod detect;

pub mod detect_trace;

pub mod rule_option_types; // row 1033 — detection/rule_option_types.h (32 L)

pub mod detection_buf; // row 1034 — detection/detection_buf.h (70 L)

pub mod pattern_match_data; // row 1039 — detection/pattern_match_data.h (166 L)

pub mod matcher; // alert-fire fix — proto/port-only rule matcher leg
pub mod mpse_from_rules; // P2a — engine-from-rules compile seam (literal_contents_by_rule → AcfMpse)
