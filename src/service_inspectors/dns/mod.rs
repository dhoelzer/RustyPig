//! The `dns/` sub-chapter — ground `service_inspectors/dns/` faces.
//!
//! Rows: 72 = dns_config; 101 = dns_module.

pub mod dns_config;
pub mod dns_api;    // P3a — service_inspectors/dns/dns.cc:1383-:1422 dns_api record + sin_dns[] face
pub mod dns_module;  // row 101 — service_inspectors/dns/dns_module.{cc,h} (102 L + 94 L), md5 c2e91ce19783201b45d5ca6c115a6a89 / 48cc261d2e5b619cd2fd8005f9a9bfc3
pub mod dns_splitter;
pub mod dns;
pub mod dns_impl;
pub mod dns_payload_event_handler;
pub mod dns_payload_event_handler_impl;
pub mod dns_rr_decoder_impl;
pub mod dns_rr_decoder; // row 1115 — service_inspectors/dns/dns_rr_decoder.cc (586 L)
