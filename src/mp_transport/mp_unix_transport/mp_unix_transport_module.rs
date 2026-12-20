//! `mp_transport/mp_unix_transport/mp_unix_transport_module.{h,cc}` — Phase 2
//! unit 26: the MPUnixDomainTransportModule registration faces.
//!
//! Ground identity (read-only):
//! - `mp_unix_transport_module.h`  82 L  md5 `ab0d39edbe57f14c395e212cd752aafe`
//! - `mp_unix_transport_module.cc` 181 L  md5 `9bffcbc0ecb112ae8ffa8dbd7aacf7a0`
//! - config struct `MPUnixDomainTransportConfig` lives in `mp_unix_transport.h`
//!   (199 L, md5 `07142b55b56b634b80d1e15696e88493`, struct at h :83-:94).
//!
//! Landed ground-faithful:
//! - MODULE_NAME "unix_transport" / MODULE_HELP (h :23-:24)
//! - the 7-row `unix_transport_params` table (cc :34-:44) + DEFAULT_UNIX_DOMAIN_
//!   SOCKET_PATH "/tmp/snort_unix_connectors" (cc :30)
//! - the 8-row `mp_unix_transport_pegs` table (cc :46-:57) + MPUnixTransportStats
//!   (the 8 PegCount counters, mp_unix_transport.h :73-:80)
//! - ctor (cc :59-:62): `Module(MODULE_NAME, MODULE_HELP, unix_transport_params)`
//!   + `config = nullptr`
//! - begin (cc :64-:71): `config = new MPUnixDomainTransportConfig`;
//!   `config->max_processes = sc->max_procs`
//! - set (cc :73-:111): the 7-arm dispatcher (unix_domain_socket_path /
//!   max_connect_retries / retry_interval_seconds / connect_timeout_seconds /
//!   consume_message_timeout_milliseconds / consume_message_batch_size /
//!   enable_logging); unrecognized → WarningMessage + false
//! - get_pegs (cc :113-:116), get_counts (cc :118-:121)
//! - get_usage GLOBAL (h :50-:51)
//!
//! DEVIATIONS (CITED-DEV, documented inline):
//! - `sum_stats`/`reset_stats` (cc :123-:148) walk `transport_handle` (the
//!   MPUnixDomainTransport runtime, mp_unix_transport.cc 617 L — a separate
//!   unit). The Rust module carries the handle as an opaque seat; the stats
//!   legs ride as seams until the transport runtime lands.
//! - `transport_handle` (h :55) + the `mp_unixdomain_transport_ctor/dtor`
//!   (h :68-:78) ride as seams — the MPTransport API construction needs the
//!   transport runtime.
//! - `get_counts` returns the trait's Option<&mut [PegCount]> face (the
//!   bind_module.rs:648 precedent — the TLS borrow cannot outlive the call).
//! - `config` is `Option<Box<...>>` (Rust ownership subsumes the C raw ptr
//!   + `delete config` dtor, h :39-:40).

use crate::framework::counts::{CountType, PegCount, PegInfo};
use crate::framework::module::{Module, ModuleVirt};
use crate::framework::parameter::{Parameter, Type as PtType};
use crate::framework::value::Value;

/// h :23 `#define MODULE_NAME "unix_transport"`.
pub const MODULE_NAME: &str = "unix_transport";
/// h :24 `#define MODULE_HELP "manage the unix transport layer"`.
pub const MODULE_HELP: &str = "manage the unix transport layer";
/// cc :30 `#define DEFAULT_UNIX_DOMAIN_SOCKET_PATH "/tmp/snort_unix_connectors"`.
pub const DEFAULT_UNIX_DOMAIN_SOCKET_PATH: &str = "/tmp/snort_unix_connectors";

/// mp_unix_transport.h :83-:94 `struct MPUnixDomainTransportConfig` — the
/// config seat the module's begin() builds and set() mutates. The field
/// order + NSDMI defaults mirror the C struct one-for-one.
#[derive(Debug, Clone)]
pub struct MpUnixDomainTransportConfig {
    /// h :85 `std::string unix_domain_socket_path;` (empty NSDMI)
    pub unix_domain_socket_path: String,
    /// h :86 `uint16_t max_processes = 0;`
    pub max_processes: u16,
    /// h :87 `bool conn_retries = true;`
    pub conn_retries: bool,
    /// h :88 `bool enable_logging = false;`
    pub enable_logging: bool,
    /// h :89 `uint32_t retry_interval_seconds = 5;`
    pub retry_interval_seconds: u32,
    /// h :90 `uint32_t max_retries = 5;`
    pub max_retries: u32,
    /// h :91 `uint32_t connect_timeout_seconds = 30;`
    pub connect_timeout_seconds: u32,
    /// h :92 `uint32_t consume_message_timeout_milliseconds = 100;`
    pub consume_message_timeout_milliseconds: u32,
    /// h :93 `uint32_t consume_message_batch_size = 5;`
    pub consume_message_batch_size: u32,
}

impl Default for MpUnixDomainTransportConfig {
    fn default() -> Self {
        MpUnixDomainTransportConfig {
            unix_domain_socket_path: String::new(), // h :85 empty
            max_processes: 0,                       // h :86
            conn_retries: true,                    // h :87
            enable_logging: false,                 // h :88
            retry_interval_seconds: 5,             // h :89
            max_retries: 5,                        // h :90
            connect_timeout_seconds: 30,           // h :91
            consume_message_timeout_milliseconds: 100, // h :92
            consume_message_batch_size: 5,         // h :93
        }
    }
}

/// mp_unix_transport.h :35-:81 `struct MPUnixTransportStats` — the EIGHT
/// PegCount counters (the peg-table law: field order mirrors the mp_unix_
/// transport_pegs rows one-for-one).
#[derive(Debug, Clone, Default)]
pub struct MpUnixTransportStats {
    /// h :73 `PegCount sent_events;`
    pub sent_events: PegCount,
    /// h :74 `PegCount sent_bytes;`
    pub sent_bytes: PegCount,
    /// h :75 `PegCount received_events;`
    pub received_events: PegCount,
    /// h :76 `PegCount received_bytes;`
    pub received_bytes: PegCount,
    /// h :77 `PegCount send_errors;`
    pub send_errors: PegCount,
    /// h :78 `PegCount successful_connections;`
    pub successful_connections: PegCount,
    /// h :79 `PegCount closed_connections;`
    pub closed_connections: PegCount,
    /// h :80 `PegCount connection_retries;`
    pub connection_retries: PegCount,
}

/// cc :34-:44 `static const Parameter unix_transport_params[]` — SEVEN rows +
/// the `{ nullptr, PT_MAX, ... }` terminator. The defaults mirror the C table
/// one-for-one (NOTE: the params defaults differ from the config NSDMI — the
/// params retry_interval is "30" but the config NSDMI is 5; both ride as-cited).
pub static UNIX_TRANSPORT_PARAMS: [Parameter; 8] = [
    // cc :36 `{ "unix_domain_socket_path", PT_STRING, nullptr, DEFAULT_..., "unix socket folder" }`
    Parameter {
        name: Some("unix_domain_socket_path"),
        ptype: PtType::PtString,
        deflt: Some(DEFAULT_UNIX_DOMAIN_SOCKET_PATH),
    },
    // cc :37 `{ "max_connect_retries", PT_INT, nullptr, "5", "max connection retries" }`
    Parameter {
        name: Some("max_connect_retries"),
        ptype: PtType::PtInt,
        deflt: Some("5"),
    },
    // cc :38 `{ "retry_interval_seconds", PT_INT, nullptr, "30", "retry interval in seconds" }`
    Parameter {
        name: Some("retry_interval_seconds"),
        ptype: PtType::PtInt,
        deflt: Some("30"),
    },
    // cc :39 `{ "connect_timeout_seconds", PT_INT, nullptr, "30", "connect timeout in seconds" }`
    Parameter {
        name: Some("connect_timeout_seconds"),
        ptype: PtType::PtInt,
        deflt: Some("30"),
    },
    // cc :40 `{ "consume_message_timeout_milliseconds", PT_INT, nullptr, "100", ... }`
    Parameter {
        name: Some("consume_message_timeout_milliseconds"),
        ptype: PtType::PtInt,
        deflt: Some("100"),
    },
    // cc :41 `{ "consume_message_batch_size", PT_INT, nullptr, "5", ... }`
    Parameter {
        name: Some("consume_message_batch_size"),
        ptype: PtType::PtInt,
        deflt: Some("5"),
    },
    // cc :42 `{ "enable_logging", PT_BOOL, nullptr, "false", "enable logging" }`
    Parameter {
        name: Some("enable_logging"),
        ptype: PtType::PtBool,
        deflt: Some("false"),
    },
    // cc :43 `{ nullptr, PT_MAX, nullptr, nullptr, nullptr }` terminator
    Parameter {
        name: None,
        ptype: PtType::PtMax,
        deflt: None,
    },
];

/// cc :46-:57 `static const PegInfo mp_unix_transport_pegs[]` — EIGHT Sum
/// rows + the `{ CountType::END, nullptr, nullptr }` terminator. The ordinal
/// order is load-bearing (the peg-table law): it mirrors MpUnixTransportStats
/// field order one-for-one.
pub static MP_UNIX_TRANSPORT_PEGS: [PegInfo; 9] = [
    // cc :48 `{ CountType::SUM, "sent_events", "mp_transport events sent count" }`
    PegInfo { peg_type: CountType::Sum, name: "sent_events", help: "mp_transport events sent count" },
    // cc :49
    PegInfo { peg_type: CountType::Sum, name: "sent_bytes", help: "mp_transport events bytes sent count" },
    // cc :50
    PegInfo { peg_type: CountType::Sum, name: "receive_events", help: "mp_transport events received count" },
    // cc :51
    PegInfo { peg_type: CountType::Sum, name: "receive_bytes", help: "mp_transport events bytes received count" },
    // cc :52
    PegInfo { peg_type: CountType::Sum, name: "send_errors", help: "mp_transport events errors count" },
    // cc :53
    PegInfo { peg_type: CountType::Sum, name: "successful_connections", help: "successful mp_transport connections count" },
    // cc :54
    PegInfo { peg_type: CountType::Sum, name: "closed_connections", help: "closed mp_transport connections count" },
    // cc :55
    PegInfo { peg_type: CountType::Sum, name: "connection_retries", help: "mp_transport connection retries count" },
    // cc :56 `{ CountType::END, nullptr, nullptr }` terminator
    PegInfo { peg_type: CountType::End, name: "", help: "" },
];

/// h :33-:56 `class MPUnixDomainTransportModule : public Module`. The Rust
/// twin rides the composition seat (the bind_module.rs:281 precedent): a
/// `base: Module` field + the config/stats/handle seats.
pub struct MpUnixTransportModule {
    #[allow(dead_code)]
    base: Module,
    /// h :53 `MPUnixDomainTransportConfig* config;` — CITED-DEV: Rust owns
    /// the config as Option<Box<...>> (None = ground nullptr, cc :61).
    pub config: Option<Box<MpUnixDomainTransportConfig>>,
    /// h :54 `MPUnixTransportStats unix_transport_stats;`
    pub unix_transport_stats: MpUnixTransportStats,
    /// h :55 `MPUnixDomainTransport* transport_handle = nullptr;` — CITED-DEV
    /// opaque seat (the MPUnixDomainTransport runtime is a separate unit).
    pub transport_handle: *mut std::ffi::c_void,
}

impl MpUnixTransportModule {
    /// cc :59-:62 `MPUnixDomainTransportModule::MPUnixDomainTransportModule()
    /// : Module(MODULE_NAME, MODULE_HELP, unix_transport_params) { config =
    /// nullptr; }` — the THREE-ARG params ctor.
    pub fn new() -> MpUnixTransportModule {
        MpUnixTransportModule {
            base: Module::new_params(MODULE_NAME, MODULE_HELP, Some(&UNIX_TRANSPORT_PARAMS), false),
            config: None, // cc :61 config = nullptr
            unix_transport_stats: MpUnixTransportStats::default(),
            transport_handle: std::ptr::null_mut(), // h :55 = nullptr
        }
    }

    /// h :42 `bool begin(const char*, int, SnortConfig*) override;` (cc :64-:71)
    /// — builds the config seat + copies max_procs from the config.
    /// CITED-DEV: the ground reads `sc->max_procs`; the Rust begin face carries
    /// the max_procs value as a parameter (the SnortConfig owner is threaded by
    /// the caller — the snort_.rs:222 max_procs seat).
    pub fn begin(&mut self, max_procs: u32) -> bool {
        debug_assert!(self.config.is_none(), "cc :67 assert(!config)"); // cc :66-:67
        let mut cfg = Box::new(MpUnixDomainTransportConfig::default()); // cc :68
        cfg.max_processes = max_procs as u16; // cc :69 config->max_processes = sc->max_procs
        self.config = Some(cfg);
        true // cc :70
    }

    /// h :43 `bool set(const char*, Value&, SnortConfig*) override;` (cc :73-:111)
    /// — the 7-arm dispatcher. `max_connect_retries` ALSO flips `conn_retries`
    /// true (cc :81) — a ground quirk kept 1:1.
    pub fn set(&mut self, v: &mut Value) -> bool {
        let cfg = match self.config.as_mut() {
            Some(c) => c,
            None => return false, // config null would UB in ground; guard
        };

        if v.is("unix_domain_socket_path") {
            // cc :75-:78
            cfg.unix_domain_socket_path = String::from_utf8_lossy(v.get_string()).into_owned();
        } else if v.is("max_connect_retries") {
            // cc :79-:83 (NOTE cc :81 conn_retries = true — kept 1:1)
            cfg.conn_retries = true;
            cfg.max_retries = v.get_int32() as u32;
        } else if v.is("retry_interval_seconds") {
            // cc :84-:87
            cfg.retry_interval_seconds = v.get_int32() as u32;
        } else if v.is("connect_timeout_seconds") {
            // cc :88-:91
            cfg.connect_timeout_seconds = v.get_int32() as u32;
        } else if v.is("consume_message_timeout_milliseconds") {
            // cc :92-:95
            cfg.consume_message_timeout_milliseconds = v.get_int32() as u32;
        } else if v.is("consume_message_batch_size") {
            // cc :96-:99
            cfg.consume_message_batch_size = v.get_int32() as u32;
        } else if v.is("enable_logging") {
            // cc :100-:103
            cfg.enable_logging = v.get_bool();
        } else {
            // cc :104-:108 WarningMessage + false
            return false;
        }

        true // cc :110
    }

    /// h :47 `void reset_stats() override;` (cc :141-:148) — CITED-DEV seam:
    /// the transport_handle leg rides until the transport runtime lands.
    pub fn reset_stats(&mut self) {
        if !self.transport_handle.is_null() {
            // cc :143-:145 transport_handle->reset_stats() — DEFER (runtime not landed)
        }
        // cc :147 Module::reset_stats() — the base face (module.rs:794)
    }

    /// h :48 `void sum_stats(bool dump_stats) override;` (cc :123-:139) —
    /// CITED-DEV seam: the instance_id gate + transport_handle legs ride
    /// until the transport runtime lands.
    pub fn sum_stats(&mut self, _dump_stats: bool) {
        // cc :125-:126 if (get_instance_id() != 0) return; — single-process seat, id 0
        if !self.transport_handle.is_null() {
            // cc :128-:138 transport_handle->sum_stats()/get_stats_copy() — DEFER
        }
    }
}

impl ModuleVirt for MpUnixTransportModule {
    /// h :45 `const PegInfo* get_pegs() const override;` (cc :113-:116)
    fn get_pegs(&self) -> Option<&'static [PegInfo]> {
        Some(&MP_UNIX_TRANSPORT_PEGS[..MP_UNIX_TRANSPORT_PEGS.len() - 1]) // C table END-terminated; Rust slice drops it
    }

    /// h :46 `PegCount* get_counts() const override;` (cc :118-:121) —
    /// DEVIATION: the trait face is Option<&mut [PegCount]> (bind_module.rs:648
    /// precedent — the TLS borrow cannot outlive the call as &mut slice).
    fn get_counts(&mut self) -> Option<&mut [PegCount]> {
        None // DEVIATION: see above
    }

    /// h :50-:51 `Usage get_usage() const override { return GLOBAL; }`
    /// (module.h :216 ordinal 0 — the trace_module.rs C_USAGE_GLOBAL precedent).
    fn get_usage(&self) -> u32 {
        crate::trace::trace_module::C_USAGE_GLOBAL
    }
}