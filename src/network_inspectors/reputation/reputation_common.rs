//! reputation_common — ported from network_inspectors/reputation/reputation_common.h
//! (25 L / 1,139 B, md5 b00597da741e92581c59b0e9dd83a7bf, re-measured read-only).
//!
//! GID_REPUTATION constant (reputation_common.h :23).
//!
//! DEVIATION (row 501): the ground reputation_peg_names table is defined in
//! reputation_inspect.cc:49-63 (extern-declared reputation_config.h:111); the
//! Rust twin lands it here as REPUTATION_PEGS because the module face's
//! get_pegs() (reputation_module.cc:117-118) is the only consumer in the landed
//! scope — the deferred inspector face will cite this home, never fork it.

use crate::framework::counts::{CountType, PegInfo};

/// GID_REPUTATION constant (reputation_common.h :23).
pub const GID_REPUTATION: u16 = 136;

/// reputation_inspect.cc:49-63 `const PegInfo reputation_peg_names[]` — ten SUM
/// faces + END sentinel. The ground table is defined in the inspect .cc but
/// consumed only by the module face's get_pegs() in the landed scope.
pub static REPUTATION_PEGS: [PegInfo; 11] = [
    // inspect.cc:51 { CountType::SUM, "packets", "total packets processed" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "packets",
        help: "total packets processed",
    },
    // inspect.cc:52 { CountType::SUM, "blocked", "number of packets blocked" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "blocked",
        help: "number of packets blocked",
    },
    // inspect.cc:53 { CountType::SUM, "trusted", "number of packets trusted" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "trusted",
        help: "number of packets trusted",
    },
    // inspect.cc:54 { CountType::SUM, "monitored", "number of packets monitored" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "monitored",
        help: "number of packets monitored",
    },
    // inspect.cc:55 { CountType::SUM, "memory_allocated", "total memory allocated" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "memory_allocated",
        help: "total memory allocated",
    },
    // inspect.cc:56 { CountType::SUM, "aux_ip_blocked", "number of auxiliary ip packets blocked" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "aux_ip_blocked",
        help: "number of auxiliary ip packets blocked",
    },
    // inspect.cc:57 { CountType::SUM, "aux_ip_trusted", "number of packets with auxiliary ip allowlist matches" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "aux_ip_trusted",
        help: "number of packets with auxiliary ip allowlist matches",
    },
    // inspect.cc:58 { CountType::SUM, "aux_ip_monitored", "number of auxiliary ip packets monitored" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "aux_ip_monitored",
        help: "number of auxiliary ip packets monitored",
    },
    // inspect.cc:59 { CountType::SUM, "do_not_block", "number of packets exempted from blocking" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "do_not_block",
        help: "number of packets exempted from blocking",
    },
    // inspect.cc:60-61 { CountType::SUM, "aux_ip_do_not_block", "number of auxiliary ip packets exempted from blocking" }
    PegInfo {
        peg_type: CountType::Sum,
        name: "aux_ip_do_not_block",
        help: "number of auxiliary ip packets exempted from blocking",
    },
    // inspect.cc:62 { CountType::END, nullptr, nullptr }
    PegInfo {
        peg_type: CountType::End,
        name: "",
        help: "",
    },
];