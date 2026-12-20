//! `trace/trace_parser.h` (63 L, md5 `a6fef59666632163417c8e1bd23a3cd2`)
//! + `trace/trace_parser.cc` (365 L, md5 `d3e6d0718aff1f7737d893e6e9756aef`).
//!
//! Unit 24: TraceParser constraints face landed ground-faithful (cc:92-164
//! set_constraints, cc:166-170 finalize_constraints, cc:172-173 clear_traces,
//! cc:175-179 clear_constraints). The set_traces/configured-options face
//! (cc:50-90 set_traces, cc:189-207 init_configured_trace_options,
//! cc:181-187 reset_configured_trace_options) rides as a pinned DEFER seam:
//! it needs `Module::get_trace_options()` (the module-options registry; the
//! Rust plug map carries no options handle — same wall as TraceConfig's
//! set_trace seam).
//!
//! DEVIATIONS (CITED-DEV):
//! - `trace_config` is `Option<TraceConfig>` (ground `TraceConfig&` member).
//!   A safe-Rust alias can't share a `&mut TraceConfig` with the parser AND
//!   the owner, so the parser takes OWNERSHIP of the config at construction
//!   (`TraceModule::begin` ground cc:219-221 will move `*sc->trace_config`
//!   in); the owner reads the config back through the parser's faces. The
//!   None arm (config not yet loaded) makes every mutator a no-op.
//! - `s_configured_trace_options` (static map, cc:25) is not landed with the
//!   DEFER set_traces face; the ctor's init/reset dance (cc:41-49) is a
//!   documented no-op until the registry lands.
//! - `finalize_constraints` (cc:166-170): ground `new PacketConstraints(...)`
//!   raw ptr rides as `Some(Box::new(...))` (Option<Box> = ground nullptr
//!   face). The `!match or set_bits` guard is 1:1.

use crate::framework::codec::ip_protocol::IpProtocol;
use crate::framework::value::Value;
use crate::packet_io::packet_constraints::{set_bits, PacketConstraints};
use crate::sfip::sf_returns::SfIpRet;
use crate::trace::trace_config::TraceConfig;

/// `TraceParser` (trace_parser.h:35-62).
#[derive(Debug)]
pub struct TraceParser {
    /// h :56 `TraceConfig& trace_config;` — DEVIATION: owned Option (see module doc).
    trace_config: Option<TraceConfig>,
    /// h :57 `snort::PacketConstraints parsed_constraints{};` — NSDMI cold face.
    parsed_constraints: PacketConstraints,
    // h :59 `static std::map<std::string, std::map<std::string, bool>>
    //        s_configured_trace_options;` — DEFER seam (set_traces face).
}

impl TraceParser {
    /// cc:41-49 `TraceParser::TraceParser(TraceConfig& tc)`. Ground: first
    /// instance runs `init_configured_trace_options()`, later ones run
    /// `reset_configured_trace_options()`. Both touch the DEFER'd static map,
    /// so the ctor is the ownership transfer plus a documented no-op.
    pub fn new(trace_config: TraceConfig) -> Self {
        Self {
            trace_config: Some(trace_config),
            parsed_constraints: PacketConstraints::default(),
        }
    }

    /// cc:50-90 `set_traces(module_name, val)`. DEFER SEAM (CITED-DEV): needs
    /// `s_configured_trace_options` populated by `init_configured_trace_options`
    /// (cc:189-207), which walks `module->get_trace_options()` — the
    /// module-options registry Rust lacks (same wall as TraceConfig::set_trace).
    /// The only ground caller is TraceModule::set cc:239 (not landed in Rust).
    pub fn set_traces(&self, _module_name: &str, _val: &Value) -> bool {
        false
    }

    /// cc:92-164 `set_constraints(val)`. The seven option legs 1:1:
    /// ip_proto / src_port / dst_port / src_ip / dst_ip / match / tenants.
    pub fn set_constraints(&mut self, val: &Value) -> bool {
        if val.is("ip_proto") {
            self.parsed_constraints.ip_proto = val.get_uint8() as IpProtocol;
            self.parsed_constraints.set_bits |= set_bits::IP_PROTO;
        } else if val.is("src_port") {
            self.parsed_constraints.src_port = val.get_uint16();
            self.parsed_constraints.set_bits |= set_bits::SRC_PORT;
        } else if val.is("dst_port") {
            self.parsed_constraints.dst_port = val.get_uint16();
            self.parsed_constraints.set_bits |= set_bits::DST_PORT;
        } else if val.is("src_ip") {
            let s = String::from_utf8_lossy(val.get_string());
            if self.parsed_constraints.src_ip.set_str(&s) != SfIpRet::Success {
                return false;
            }
            self.parsed_constraints.set_bits |= set_bits::SRC_IP;
        } else if val.is("dst_ip") {
            let s = String::from_utf8_lossy(val.get_string());
            if self.parsed_constraints.dst_ip.set_str(&s) != SfIpRet::Success {
                return false;
            }
            self.parsed_constraints.set_bits |= set_bits::DST_IP;
        } else if val.is("match") {
            self.parsed_constraints.r#match = val.get_bool();
        } else if val.is("tenants") {
            let tenants_str = String::from_utf8_lossy(val.get_string()).into_owned();
            if tenants_str.is_empty() || tenants_str.starts_with(',') || tenants_str.ends_with(',') {
                return false;
            }
            let mut tenants: Vec<u32> = Vec::new();
            for token in tenants_str.split(',') {
                // C cc:143-146: find_first/last_not_of(" \t\n\r\f\v")
                let t = token.trim_matches(|c: char| {
                    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{c}' | '\u{b}')
                });
                if t.is_empty() {
                    return false; // cc:144-145 first == npos
                }
                // C std::from_chars(begin, end, tenant) with result==errc()
                // and ptr==end: full-string uint32 parse, no leading '+'/'-',
                // no partial consumption. "4294967296" overflows => false.
                if !t.bytes().all(|b| b.is_ascii_digit()) {
                    return false;
                }
                match t.parse::<u32>() {
                    Ok(v) => tenants.push(v),
                    Err(_) => return false,
                }
            }
            self.parsed_constraints.tenants = tenants; // cc:158 swap face
            self.parsed_constraints.set_bits |= set_bits::TENANT;
        } else {
            return false; // cc:161-162
        }
        true
    }

    /// cc:166-170 `finalize_constraints()`. Ground: `if (!match or set_bits)
    /// trace_config.constraints = new PacketConstraints(parsed_constraints);`
    pub fn finalize_constraints(&mut self) {
        if !self.parsed_constraints.r#match || self.parsed_constraints.set_bits != 0 {
            if let Some(tc) = self.trace_config.as_mut() {
                tc.constraints = Some(Box::new(self.parsed_constraints.clone()));
            }
        }
    }

    /// cc:172-173 `clear_traces()`. Ground: `trace_config.clear_traces()`.
    pub fn clear_traces(&mut self) {
        if let Some(tc) = self.trace_config.as_mut() {
            tc.clear_traces();
        }
    }

    /// cc:175-179 `clear_constraints()`. Ground: `delete trace_config.constraints;
    /// trace_config.constraints = nullptr;` — Rust Option drop is automatic.
    pub fn clear_constraints(&mut self) {
        if let Some(tc) = self.trace_config.as_mut() {
            tc.constraints = None;
        }
    }

    /// cc:181-187 `reset_configured_trace_options()` — DEFER seam (static map
    /// not landed with set_traces). Documented no-op.
    pub fn reset_configured_trace_options() {
        // DEFER: s_configured_trace_options rides the set_traces seam.
    }

    /// h :49-50 `TraceConfig& get_trace_config() const`. DEVIATION: returns
    /// Option<&TraceConfig> — None only pre-load (TraceModule::begin owns the
    /// move-in at ground cc:219-221; not landed in Rust yet).
    pub fn get_trace_config(&self) -> Option<&TraceConfig> {
        self.trace_config.as_ref()
    }

    /// h :52 `static void init_configured_trace_options()` — DEFER seam
    /// (cc:189-207 needs module->get_trace_options()). Documented no-op.
    fn _init_configured_trace_options() {
        // DEFER: needs the module-options registry.
    }
}